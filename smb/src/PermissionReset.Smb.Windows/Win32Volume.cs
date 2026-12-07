using System.ComponentModel;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.Marshalling;
using System.Runtime.Versioning;
using PermissionReset.Smb.Core;

namespace PermissionReset.Smb;

// Win32Volume reads the facts ProbeVolume compares for one UNC location (docs/plan-smb-gui.md, 7.8):
// the volume's label, maximum component length and serial (GetVolumeInformation), the file server's
// computer name (NetServerGetInfo level 101), the first component of the share's own path
// (NetShareGetInfo level 2) and, only when the name cannot be read, the SMB2 NEGOTIATE ServerGuid.
// Reads only; nothing here writes. The Win32 calls are checked on hardware, the decision on any OS.
[SupportedOSPlatform("windows")]
static partial class Win32Volume
{
    [LibraryImport("kernel32.dll", EntryPoint = "GetVolumeInformationW", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetVolumeInformation(string root, [Out, MarshalUsing(CountElementName = nameof(labelLen))] char[] label, uint labelLen,
        out uint serial, out uint maxComponent, out uint flags, [Out, MarshalUsing(CountElementName = nameof(fsNameLen))] char[] fsName, uint fsNameLen);

    [LibraryImport("netapi32.dll", EntryPoint = "NetServerGetInfo", StringMarshalling = StringMarshalling.Utf16)]
    private static partial int NetServerGetInfo(string server, int level, out IntPtr buf);

    [LibraryImport("netapi32.dll", EntryPoint = "NetShareGetInfo", StringMarshalling = StringMarshalling.Utf16)]
    private static partial int NetShareGetInfo(string server, string share, int level, out IntPtr buf);

    [LibraryImport("netapi32.dll")]
    private static partial int NetApiBufferFree(IntPtr buf);

    // SERVER_INFO_101 starts: DWORD platform id, then LPWSTR name.
    // SHARE_INFO_2: netname, type, remark, permissions, max_uses, current_uses, path, passwd.
    static readonly int PtrSize = IntPtr.Size;

    // Split returns the server and share of a UNC path, or throws for anything else: a drive-letter path
    // gives no server to ask, so its facts are "could not be read".
    public static (string Server, string Share) Split(string path)
    {
        var p = path.Replace('/', '\\');
        if (!p.StartsWith(@"\\", StringComparison.Ordinal) || p.StartsWith(@"\\?\", StringComparison.Ordinal))
            throw new InvalidOperationException($"{path} is not a UNC path (\\\\server\\share\\...)");
        var parts = p.Split('\\', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 2) throw new InvalidOperationException($"{path} names no share");
        return (parts[0], parts[1]);
    }

    public static VolumeFacts Read(string path)
    {
        var (server, share) = Split(path);
        var shareRoot = $@"\\{server}\{share}\";

        uint serial, maxComp, flags;
        var buf = new char[261];
        var fsBuf = new char[261];
        if (!GetVolumeInformation(shareRoot, buf, (uint)buf.Length, out serial, out maxComp, out flags, fsBuf, (uint)fsBuf.Length))
            throw new Win32Exception(Marshal.GetLastPInvokeError(), $"GetVolumeInformation {shareRoot}");
        var label = new string(buf, 0, Array.IndexOf(buf, (char)0) is var z and >= 0 ? z : buf.Length);
        var fsName = new string(fsBuf, 0, Array.IndexOf(fsBuf, (char)0) is var fz and >= 0 ? fz : fsBuf.Length);
        var kind = ProbeVolume.Classify(maxComp, label, fsName, flags);

        var name = ServerName(server);
        string? guid = name is null ? ServerGuid(server) : null;
        // The share path is read only where it is used (FlashArray); on FlashBlade a failed read is
        // "unavailable", not an error, so a failure here is never raised.
        string? first = kind == ArrayKind.FlashArray ? FirstComponent(server, share) : null;
        return new VolumeFacts(kind, name, guid, first, serial, maxComp, label, fsName);
    }

    static string? ServerName(string server)
    {
        IntPtr buf = IntPtr.Zero;
        try
        {
            if (NetServerGetInfo(server, 101, out buf) != 0 || buf == IntPtr.Zero) return null;
            var p = Marshal.ReadIntPtr(buf, PtrSize);                 // after the DWORD platform id, padded to a pointer
            var s = p == IntPtr.Zero ? null : Marshal.PtrToStringUni(p);
            return string.IsNullOrWhiteSpace(s) ? null : s;
        }
        finally { if (buf != IntPtr.Zero) NetApiBufferFree(buf); }
    }

    static string? FirstComponent(string server, string share)
    {
        IntPtr buf = IntPtr.Zero;
        try
        {
            if (NetShareGetInfo(server, share, 2, out buf) != 0 || buf == IntPtr.Zero) return null;
            int pathOffset = SharePathOffset();
            var p = Marshal.ReadIntPtr(buf, pathOffset);
            return p == IntPtr.Zero ? null : ProbeVolume.FirstComponent(Marshal.PtrToStringUni(p));
        }
        finally { if (buf != IntPtr.Zero) NetApiBufferFree(buf); }
    }

    // Offsets in SHARE_INFO_2 (LPWSTR netname; DWORD type; LPWSTR remark; DWORD permissions, max_uses,
    // current_uses; LPWSTR path; LPWSTR passwd), with natural alignment.
    static int SharePathOffset()
    {
        int off = PtrSize;                       // netname
        off += 4; off = Align(off);              // type
        off += PtrSize;                          // remark
        off += 12; off = Align(off);             // permissions, max_uses, current_uses
        return off;                              // path
    }

    static int Align(int off) => (off + PtrSize - 1) / PtrSize * PtrSize;

    // ServerGuid asks the server for its SMB2 NEGOTIATE response and returns the ServerGuid, or null if
    // the server cannot be reached or answers with something else. A short timeout bounds it.
    static string? ServerGuid(string server)
    {
        try
        {
            using var client = new TcpClient { ReceiveTimeout = 5000, SendTimeout = 5000 };
            if (!client.ConnectAsync(server, 445).Wait(5000)) return null;
            var stream = client.GetStream();
            var req = Smb2Negotiate.BuildRequest(Guid.NewGuid());
            stream.Write(req);
            var len = new byte[4];
            if (!ReadFull(stream, len)) return null;
            int n = (len[1] << 16) | (len[2] << 8) | len[3];
            if (n < 88 || n > 4096) return null;
            var body = new byte[n];
            if (!ReadFull(stream, body)) return null;
            return Smb2Negotiate.ParseServerGuid(body)?.ToString();
        }
        catch (Exception e) when (e is SocketException or IOException or AggregateException or ObjectDisposedException) { return null; }
    }

    static bool ReadFull(Stream s, byte[] buf)
    {
        int got = 0;
        while (got < buf.Length)
        {
            int r = s.Read(buf, got, buf.Length - got);
            if (r <= 0) return false;
            got += r;
        }
        return true;
    }
}

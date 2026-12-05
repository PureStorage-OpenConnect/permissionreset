using System.Buffers.Binary;

namespace PermissionReset.Smb.Core;

// Smb2Negotiate builds an SMB2 NEGOTIATE request and reads the ServerGuid out of its response
// (MS-SMB2 2.2.3 and 2.2.4). It is the fallback identity of a file server when its computer name
// cannot be read (ProbeVolume). Bytes only, no socket: the Windows layer sends them.
public static class Smb2Negotiate
{
    // The request, with the 4-byte direct-TCP length prefix. It offers dialects 2.0.2 and 2.1 only, so
    // the response needs no negotiate contexts; the ServerGuid is in every dialect's response.
    public static byte[] BuildRequest(Guid clientGuid)
    {
        ushort[] dialects = [0x0202, 0x0210];
        var body = new byte[36 + dialects.Length * 2];
        BinaryPrimitives.WriteUInt16LittleEndian(body.AsSpan(0), 36);                  // StructureSize
        BinaryPrimitives.WriteUInt16LittleEndian(body.AsSpan(2), (ushort)dialects.Length);
        BinaryPrimitives.WriteUInt16LittleEndian(body.AsSpan(4), 1);                   // SecurityMode: signing enabled
        clientGuid.TryWriteBytes(body.AsSpan(12));
        for (int i = 0; i < dialects.Length; i++) BinaryPrimitives.WriteUInt16LittleEndian(body.AsSpan(36 + i * 2), dialects[i]);

        var header = new byte[64];
        header[0] = 0xFE; header[1] = (byte)'S'; header[2] = (byte)'M'; header[3] = (byte)'B';
        BinaryPrimitives.WriteUInt16LittleEndian(header.AsSpan(4), 64);                // StructureSize
        // Command 0 (NEGOTIATE), CreditRequest 1, no flags, message id 0.
        BinaryPrimitives.WriteUInt16LittleEndian(header.AsSpan(14), 1);

        var msg = new byte[4 + header.Length + body.Length];
        int len = header.Length + body.Length;
        msg[1] = (byte)(len >> 16); msg[2] = (byte)(len >> 8); msg[3] = (byte)len;
        header.CopyTo(msg, 4);
        body.CopyTo(msg, 4 + header.Length);
        return msg;
    }

    // The response body after the 4-byte length: a 64-byte header, then StructureSize 65, SecurityMode,
    // DialectRevision, a reserved word and the 16-byte ServerGuid. Null when the bytes are not a
    // successful NEGOTIATE response.
    public static Guid? ParseServerGuid(ReadOnlySpan<byte> response)
    {
        if (response.Length < 64 + 24) return null;
        if (response[0] != 0xFE || response[1] != (byte)'S' || response[2] != (byte)'M' || response[3] != (byte)'B') return null;
        if (BinaryPrimitives.ReadUInt32LittleEndian(response[8..]) != 0) return null;           // Status
        if (BinaryPrimitives.ReadUInt16LittleEndian(response[12..]) != 0) return null;          // Command: NEGOTIATE
        if (BinaryPrimitives.ReadUInt16LittleEndian(response[64..]) != 65) return null;         // StructureSize
        return new Guid(response.Slice(64 + 8, 16));
    }
}

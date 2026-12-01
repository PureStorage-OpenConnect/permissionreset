using System.IO;
using System.Diagnostics;

namespace PermissionReset.Smb.Gui.Services;

public static class ToolVersion
{
    // ReadAsync runs "permissionreset-smb version" and returns its first line, or null when it
    // cannot run or does not answer in time. The output is one short line, so reading it through a
    // pipe cannot fill the pipe; runs, which are long and chatty, use files (CmdProcessHost).
    public static async Task<string?> ReadAsync(ToolPaths tools)
    {
        try
        {
            var psi = new ProcessStartInfo(tools.Cli, "version")
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
            };
            using var p = Process.Start(psi);
            if (p is null) return null;
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            var stderr = p.StandardError.ReadToEndAsync(cts.Token);
            var line = await p.StandardOutput.ReadLineAsync(cts.Token);
            await p.WaitForExitAsync(cts.Token);
            await stderr;
            return p.ExitCode == 0 ? line : null;
        }
        catch (Exception e) when (e is System.ComponentModel.Win32Exception or InvalidOperationException or OperationCanceledException or IOException)
        {
            return null;
        }
    }
}

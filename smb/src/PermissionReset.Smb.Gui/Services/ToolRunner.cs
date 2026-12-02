using System.Diagnostics;
using System.Text;

namespace PermissionReset.Smb.Gui.Services;

// ToolResult is what a short tool call printed. Exit code and both streams are kept whole: the
// callers show a failure's stderr verbatim and never reinterpret it.
public sealed record ToolResult(int ExitCode, string Stdout, string Stderr);

// IToolRunner runs one short child process to the end and returns what it printed. It is for the
// read-only calls of the Explore tab (inspect, build-spec): bounded output, a minute at most.
// Runs of a plan (check, apply) are long and chatty and go through IProcessHost's files instead.
public interface IToolRunner
{
    Task<ToolResult> RunAsync(CommandLine command, CancellationToken ct = default);
}

// PipeToolRunner reads stdout and stderr through pipes, both drained at once so neither can fill
// and stall the child (the same reason ToolVersion reads its own single line the way it does).
public sealed class PipeToolRunner : IToolRunner
{
    public async Task<ToolResult> RunAsync(CommandLine command, CancellationToken ct = default)
    {
        var psi = new ProcessStartInfo(command.Exe)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        };
        foreach (var a in command.Args) psi.ArgumentList.Add(a);
        using var p = Process.Start(psi) ?? throw new InvalidOperationException($"{command.Exe} did not start");
        try
        {
            var stdout = p.StandardOutput.ReadToEndAsync(ct);
            var stderr = p.StandardError.ReadToEndAsync(ct);
            await p.WaitForExitAsync(ct);
            return new ToolResult(p.ExitCode, await stdout, await stderr);
        }
        catch (OperationCanceledException)
        {
            try { p.Kill(entireProcessTree: true); } catch (InvalidOperationException) { }
            throw;
        }
    }
}

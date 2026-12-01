using System.IO;
using System.ComponentModel;
using System.Diagnostics;

namespace PermissionReset.Smb.Gui.Services;

public interface IRunningProcess
{
    int Id { get; }
    // Exited completes with the process's exit code (cmd.exe passes the child's code through).
    Task<int> Exited { get; }
    // Kill ends the process and everything it started. It is the only way the console stops a run
    // (force stop: the next resume repeats the work since the last checkpoint).
    void Kill();
}

public interface IProcessHost
{
    // Start launches command with its standard output in stdoutPath and standard error in stderrPath
    // (the same path means both go to one file). The files belong to the child: the console never
    // holds a pipe, so a console that is slow, frozen or closed cannot block the CLI on a full pipe,
    // and a run keeps going after the console exits.
    IRunningProcess Start(CommandLine command, string stdoutPath, string stderrPath);

    // IsAlive says whether pid is still the process that started at startUtc. The same rule as the
    // CLI's own resume check (a start time within a minute), so a reused pid is not mistaken for it.
    bool IsAlive(int pid, DateTime startUtc);

    // Attach follows a process this console did not start in this window (a run left going when the
    // console closed, or started by an earlier window): the same Exited and Kill as a started one.
    // It returns null when that process is gone. It starts nothing and writes nothing.
    IRunningProcess? Attach(int pid, DateTime startUtc);

    // IsAnyRunning says whether any process with this image name (no extension) runs on this machine.
    // It is how a run with no record of its process is told apart from one that is still going: if
    // the CLI is not running at all, none of its runs is.
    bool IsAnyRunning(string imageName);
}

// CmdProcessHost starts the child through cmd.exe, which opens the redirect files and hands the
// handles to the child. No job object is used, so the child outlives this process.
public sealed class CmdProcessHost : IProcessHost
{
    public IRunningProcess Start(CommandLine command, string stdoutPath, string stderrPath)
    {
        if (command.ShellProblem() is { } problem) throw new InvalidOperationException(problem);
        foreach (var p in new[] { stdoutPath, stderrPath })
            if (p.Contains('%') || p.Contains('"')) throw new InvalidOperationException($"the log path \"{p}\" cannot be used");
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(stdoutPath))!);
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(stderrPath))!);

        var redirect = string.Equals(stdoutPath, stderrPath, StringComparison.OrdinalIgnoreCase)
            ? $"> \"{stdoutPath}\" 2>&1"
            : $"> \"{stdoutPath}\" 2> \"{stderrPath}\"";
        var psi = new ProcessStartInfo
        {
            FileName = Path.Combine(Environment.SystemDirectory, "cmd.exe"),
            // /s strips exactly the outer quotes, so the inner command keeps its own.
            Arguments = $"/d /s /c \"{command.Display} {redirect}\"",
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        Process process;
        try { process = Process.Start(psi) ?? throw new InvalidOperationException("cmd.exe did not start"); }
        catch (Win32Exception e) { throw new InvalidOperationException($"{e.Message} (Win32 error {e.NativeErrorCode})", e); }
        return new Running(process);
    }

    public bool IsAlive(int pid, DateTime startUtc)
    {
        try
        {
            using var p = Process.GetProcessById(pid);
            return !p.HasExited && Math.Abs((p.StartTime.ToUniversalTime() - startUtc).TotalSeconds) < 60;
        }
        catch (Exception e) when (e is ArgumentException or InvalidOperationException or Win32Exception or NotSupportedException) { return false; }
    }

    public bool IsAnyRunning(string imageName)
    {
        var all = Process.GetProcessesByName(imageName);
        try { return all.Any(p => { try { return !p.HasExited; } catch (Exception e) when (e is InvalidOperationException or Win32Exception) { return false; } }); }
        finally { foreach (var p in all) p.Dispose(); }
    }

    public IRunningProcess? Attach(int pid, DateTime startUtc)
    {
        if (!IsAlive(pid, startUtc)) return null;
        try { return new Running(Process.GetProcessById(pid)); }
        catch (Exception e) when (e is ArgumentException or InvalidOperationException or Win32Exception) { return null; }
    }

    sealed class Running : IRunningProcess
    {
        readonly Process process;
        public int Id { get; }
        public Task<int> Exited { get; }

        public Running(Process process)
        {
            this.process = process;
            Id = process.Id;
            var done = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
            process.EnableRaisingEvents = true;
            process.Exited += (_, _) => done.TrySetResult(SafeExitCode(process));
            if (process.HasExited) done.TrySetResult(SafeExitCode(process));   // exited before the handler hooked
            Exited = done.Task;
        }

        static int SafeExitCode(Process p)
        {
            try { return p.ExitCode; }
            catch (InvalidOperationException) { return -1; }
        }

        public void Kill()
        {
            try { process.Kill(entireProcessTree: true); }
            catch (InvalidOperationException) { }   // already gone
            catch (Win32Exception) { }              // exiting
        }
    }
}

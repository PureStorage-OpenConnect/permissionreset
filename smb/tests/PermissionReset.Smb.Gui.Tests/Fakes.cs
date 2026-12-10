using PermissionReset.Smb.Gui.Services;
using PermissionReset.Smb.Gui.ViewModels;

namespace PermissionReset.Smb.Gui.Tests;

// A scratch directory per test class instance, deleted when the test ends.
public abstract class TempDirTests : IDisposable
{
    public string Temp { get; } = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "prsmb-gui-" + Guid.NewGuid().ToString("N"))).FullName;

    public void Dispose()
    {
        try { Directory.Delete(Temp, recursive: true); } catch (IOException) { }
        GC.SuppressFinalize(this);
    }
}

public sealed class FakeProcess(int id = 4242) : IRunningProcess
{
    readonly TaskCompletionSource<int> done = new(TaskCreationOptions.RunContinuationsAsynchronously);
    public int Id => id;
    public Task<int> Exited => done.Task;
    public bool Killed { get; private set; }
    public void Complete(int exit) => done.TrySetResult(exit);
    public void Kill() { Killed = true; done.TrySetResult(1); }
}

public sealed record Started(CommandLine Command, string Stdout, string Stderr, FakeProcess Process)
{
    // The tool and its first argument, e.g. "permissionreset-smb check" or "build-spec --smb-plan".
    public string Name => $"{Path.GetFileNameWithoutExtension(Command.Exe)} {Command.Args[0]}";
}

// FakeHost stands in for the CLI. A script gets each command and the files it would write, does what
// the real tool would (write plan.json, a state dir, records), and returns its exit code; returning
// null leaves the process running until the test completes or kills it.
public sealed class FakeHost : IProcessHost
{
    public Func<Started, int?> Script { get; set; } = _ => 0;
    public List<Started> Calls { get; } = [];
    public Exception? FailToStart { get; set; }

    public IRunningProcess Start(CommandLine command, string stdoutPath, string stderrPath)
    {
        if (FailToStart is not null) throw FailToStart;
        var p = new FakeProcess();
        var s = new Started(command, stdoutPath, stderrPath, p);
        Calls.Add(s);
        if (Script(s) is { } exit) p.Complete(exit);
        return p;
    }

    public IEnumerable<string> Names => Calls.Select(c => c.Name);

    // Processes that are "alive" for the run catalog and for Attach: a test names the pids it wants
    // to be running. Attach hands back the FakeProcess registered for that pid.
    public Dictionary<int, FakeProcess> Alive { get; } = [];
    public List<int> Attached { get; } = [];

    // Image names that "run" on the machine, for the apply of an older console that kept no pid.
    public HashSet<string> RunningImages { get; } = [];
    public bool IsAnyRunning(string imageName) => RunningImages.Contains(imageName);

    public bool IsAlive(int pid, DateTime startUtc) => Alive.TryGetValue(pid, out var p) && !p.Exited.IsCompleted;

    public IRunningProcess? Attach(int pid, DateTime startUtc)
    {
        if (!IsAlive(pid, startUtc)) return null;
        Attached.Add(pid);
        return Alive[pid];
    }
}

// FakeCli is the script of a CLI that behaves as the real one does on a good tree. Counts are what
// the fake check reports in status.json.
public sealed class FakeCli(string schema = "2")
{
    public long Write { get; set; } = 3;
    public long Ok { get; set; } = 7;
    public long Error { get; set; }
    public int CheckExit { get; set; }
    public int ApplyExit { get; set; }
    public int ValidateExit { get; set; }
    public bool ApplyStaysRunning { get; set; }
    public bool CheckStaysRunning { get; set; }

    // When set, the plan build-spec writes is this body (a real plan, for the cards); otherwise a stub.
    public string? PlanBody { get; set; }

    // What a schema 3 check writes into status.json (plan 7.8, 3 and 5): the probe result and the CLI's reading of
    // the target. A schema 2 check writes neither.
    public bool ProbePassed { get; set; } = true;
    public bool WriteProbe { get; set; } = true;
    public string ProbeLocation { get; set; } = @"C:\data\eng";
    public string TargetArray { get; set; } = "flasharray";
    public bool WriteTarget { get; set; } = true;

    public int? Run(Started s)
    {
        var args = s.Command.Args;
        switch (s.Name)
        {
            case "build-spec --smb-plan":
                File.WriteAllText(s.Stdout, PlanBody ?? $"{{\"schema\":{schema},\"rules\":[]}}");
                return 0;
            case "permissionreset-smb plan":
                File.WriteAllText(s.Stdout, "plan schema 2, source spec.yaml, 1 rule(s) plus default");
                return 0;
            case "permissionreset-smb check":
            {
                var validate = args.Contains("--validate");
                var dir = args[args.ToList().IndexOf("--state-dir") + 1];
                Directory.CreateDirectory(dir);                        // the real CLI makes its state dir first thing
                if (!validate && CheckStaysRunning) { File.WriteAllText(s.Stdout, "check: started"); return null; }
                var write = validate ? 0 : Write;
                var ok = validate ? Ok + Write : Ok;
                var g2 = schema == "3" && !validate
                    ? (WriteProbe ? $",\"probe\":{{\"passed\":{(ProbePassed ? "true" : "false")},\"detail\":\"{(ProbePassed ? "wrote, read back and removed the probe" : "the probe could not be removed")}\",\"location\":\"{ProbeLocation.Replace("\\", "\\\\")}\"}}" : "")
                      + (WriteTarget ? $",\"target\":{{\"array\":\"{TargetArray}\",\"basis\":\"maximum name length 1040, volume label empty, file system NTFS\"}}" : "")
                    : "";
                File.WriteAllText(Path.Combine(dir, "status.json"),
                    $"{{\"state\":\"completed\",\"objects\":{write + ok + Error},\"rate_per_sec\":10,\"outcomes\":{{\"ok\":{ok},\"write\":{write},\"follows\":0,\"keep\":0,\"excluded\":0,\"reparse\":0,\"error\":{Error}}},\"not_processed\":0,\"dirs_queued\":1,\"dirs_done\":1,\"current\":[]{g2}}}");
                File.WriteAllText(Path.Combine(dir, "records.jsonl"),
                    "{\"path\":\"C:\\\\data\\\\a\",\"is_dir\":true,\"rule\":\"default\",\"form\":\"inherits\",\"outcome\":\"" + (write > 0 ? "write" : "ok") + "\",\"detail\":\"stored ACL has 3 ACE(s), want 1\""
                    + (schema == "3"
                        ? ",\"dacl_outcome\":\"" + (write > 0 ? "write" : "ok") + "\",\"sacl_outcome\":\"write\",\"sacl_change\":{\"protected\":{\"from\":false,\"to\":true},\"entries\":["
                          + "{\"op\":\"add\",\"index\":0,\"ace\":\"AU;OICISAFA;0x1f01ff;;;S-1-1-0\",\"inherited\":false},"
                          + "{\"op\":\"remove\",\"index\":0,\"ace\":\"AU;IDSA;0x1;;;S-1-5-32-545\",\"inherited\":true}]}"
                        : "")
                    + "}\n");
                File.WriteAllText(s.Stdout, "check: done");
                if (schema == "3" && !validate && WriteProbe && !ProbePassed) return 1;      // the CLI exits 1 when the probe did not pass
                return validate ? ValidateExit : CheckExit;
            }
            case "permissionreset-smb apply":
            {
                var records = args[args.ToList().IndexOf("--records") + 1];
                File.AppendAllText(records, "{\"path\":\"C:\\\\data\\\\a\",\"is_dir\":true,\"rule\":\"default\",\"form\":\"inherits\",\"outcome\":\"written\",\"detail\":\"dacl\"}\n");
                File.WriteAllText(s.Stdout, "apply: done");
                return ApplyStaysRunning ? null : ApplyExit;
            }
            default:
                throw new InvalidOperationException($"unexpected command {s.Name}");
        }
    }
}

public sealed class Rig : TempDirTests
{
    public FakeHost Host { get; } = new();
    public FakeCli Cli { get; }
    public MainViewModel Vm { get; }
    public string Spec { get; }
    public string RunRoot => Path.Combine(Temp, "runs");
    public string DataRoot => Path.Combine(Temp, "data", "eng");
    public string GuiVersion => "0.4.0";

    public Rig(string planSchema = "2", bool elevated = true, string cliVersionLine = "permissionreset-smb 0.4.0 (.NET 10.0.15)", bool toolsPresent = true, ExploreViewModel? explore = null, PrivilegeStatus? privilege = null)
    {
        Cli = new FakeCli(planSchema);
        Host.Script = Cli.Run;
        var bin = Directory.CreateDirectory(Path.Combine(Temp, "bin")).FullName;
        if (toolsPresent)
        {
            File.WriteAllText(Path.Combine(bin, ToolPaths.CliName), "");
            File.WriteAllText(Path.Combine(bin, ToolPaths.BuildSpecName), "");
        }
        Spec = Path.Combine(Temp, "spec.yaml");
        File.WriteAllText(Spec, "protocol: nfsv4\ndefault:\n  acl: [\"A:fd:EVERYONE@:rxtncy\"]\n");
        Vm = new MainViewModel(Host, ToolPaths.In(bin), () => RunFolder.Create(RunRoot, DateTime.UtcNow), elevated,
            "EXAMPLE\\alice", GuiVersion, _ => Task.FromResult<string?>(cliVersionLine), explore, privilege)
        {
            PollInterval = TimeSpan.FromMilliseconds(5),
            RunsRoot = RunRoot,
        };
        Vm.SpecPath = Spec;
        Vm.Root = DataRoot;
    }

    public async Task<Rig> ReadyAsync()
    {
        await Vm.InitializeAsync();
        return this;
    }

    public async Task<Rig> WithPlanAsync()
    {
        await ReadyAsync();
        await Vm.BuildPlanAsync();
        return this;
    }

    public async Task<Rig> WithCheckAsync()
    {
        await WithPlanAsync();
        await Vm.CheckAsync();
        return this;
    }

    // Waits until a started process is running, so a test can act on it mid-run.
    public async Task<Started> WaitForCallAsync(string name)
    {
        for (var i = 0; i < 400; i++)
        {
            if (Host.Calls.FirstOrDefault(c => c.Name == name) is { } c) return c;
            await Task.Delay(5);
        }
        throw new TimeoutException($"{name} never started");
    }
}

using System.Text.Json;
using PermissionReset.Smb.Gui.Services;
using PermissionReset.Smb.Gui.ViewModels;

namespace PermissionReset.Smb.Gui.Tests;

// Run folders as an earlier window, an earlier console or the CLI left them. Each helper writes
// what the real thing writes, so the tests read the same files the console reads in use.
static class OnDisk
{
    public static string Run(Rig rig, string name = "20261201T100000Z", bool meta = true, string? root = null, bool plan = true)
    {
        var dir = Directory.CreateDirectory(Path.Combine(rig.RunRoot, name)).FullName;
        File.WriteAllText(Path.Combine(dir, "spec.yaml"), "protocol: nfsv4\n");
        if (plan)
        {
            File.WriteAllText(Path.Combine(dir, "plan.json"), "{\"schema\":2,\"rules\":[]}");
            File.WriteAllText(Path.Combine(dir, "plan-summary.log"), "plan schema 2, source spec.yaml, 1 rule(s) plus default");
            File.WriteAllText(Path.Combine(dir, "build-spec.log"), "");
        }
        if (meta)
            new RunMeta(1, root ?? rig.DataRoot, 16, "s", plan ? RunFolder.Sha256(Path.Combine(dir, "plan.json")) : "", "2026-12-01T10:00:00Z")
                .Write(Path.Combine(dir, "gui-run.json"));
        return dir;
    }

    // The CLI's run.json for a check or validate state dir, with one segment.
    public static string StateDir(string run, string name, string state, string? end, int? exit, int pid, string? root = null, string? planSha = null)
    {
        var dir = Directory.CreateDirectory(Path.Combine(run, name)).FullName;
        var manifest = new Dictionary<string, object?>
        {
            ["schema"] = 1, ["run_id"] = "r", ["command"] = "check", ["tool_version"] = "0.2.0", ["runtime"] = ".NET 10",
            ["plan_path"] = Path.Combine(run, "plan.json"),
            ["plan_sha256"] = planSha ?? RunFolder.Sha256(Path.Combine(run, "plan.json")),
            ["root"] = root ?? "", ["workers"] = 16, ["identity"] = "EXAMPLE\\alice", ["elevated"] = true,
            ["privileges"] = Array.Empty<string>(),
            ["segments"] = new[] { new Dictionary<string, object?> { ["n"] = 1, ["started"] = "2026-12-01T10:00:00Z", ["ended"] = end is null ? null : "2026-12-01T10:05:00Z",
                ["end"] = end, ["exit"] = exit, ["pid"] = pid, ["process_start"] = "2026-12-01T10:00:00.000Z" } },
            ["state"] = state,
        };
        File.WriteAllText(Path.Combine(dir, "run.json"), JsonSerializer.Serialize(manifest));
        return dir;
    }

    public static void Status(string stateDir, long write, long ok, string state = "completed") =>
        File.WriteAllText(Path.Combine(stateDir, "status.json"),
            $"{{\"state\":\"{state}\",\"objects\":{write + ok},\"rate_per_sec\":10,\"outcomes\":{{\"ok\":{ok},\"write\":{write},\"follows\":0,\"keep\":0,\"excluded\":0,\"reparse\":0,\"error\":0}},\"not_processed\":0,\"dirs_queued\":1,\"dirs_done\":1,\"current\":[]}}");

    public static void Journal(string run, string ev, string step, int pid, int? exit = null, bool killed = false) =>
        File.AppendAllText(Path.Combine(run, "gui-steps.jsonl"),
            JournalEntry.Line(new JournalEntry(ev, step, pid, "2026-12-01T10:10:00.000Z", exit, killed)));

    public static void ApplyFiles(string run, string lastLine)
    {
        File.WriteAllText(Path.Combine(run, "apply.checkpoint"), "");
        File.WriteAllText(Path.Combine(run, "apply.records.jsonl"),
            "{\"path\":\"C:\\\\data\\\\a\",\"is_dir\":true,\"rule\":\"default\",\"form\":\"inherits\",\"outcome\":\"written\",\"detail\":\"dacl\"}\n");
        File.WriteAllText(Path.Combine(run, "apply.log"), "apply: records: x\n" + lastLine);
    }
}

public sealed class RunCatalogTests : IDisposable
{
    readonly Rig rig = new();
    public void Dispose() => rig.Dispose();

    static Func<int, DateTime, bool> Dead => (_, _) => false;
    static Func<int, DateTime, bool> AliveAre(params int[] pids) => (p, _) => pids.Contains(p);

    RunSummary Inspect(string run, Func<int, DateTime, bool>? alive = null) => RunCatalog.Inspect(run, alive ?? Dead);

    [Fact]
    public void ARunJson_LeftRunning_ByADeadSegment_IsInterruptedAndResumable()
    {
        var run = OnDisk.Run(rig);
        OnDisk.StateDir(run, "check-1", "running", end: null, exit: null, pid: 9001);
        var s = Inspect(run);
        var check = s.Step(StepKind.Check);
        Assert.Equal(StepState.Stopped, check.State);
        Assert.True(check.Resumable);
        Assert.Null(check.Live);
        Assert.Contains("process is gone", check.Note);
        Assert.Equal("check interrupted, can resume", s.Headline);
        Assert.True(s.CanOpen);
    }

    [Fact]
    public void ARunJson_StoppingWithADeadSegment_IsTheSame()
    {
        var run = OnDisk.Run(rig);
        OnDisk.StateDir(run, "check-1", "stopping", end: null, exit: null, pid: 9001);
        Assert.Equal(StepState.Stopped, Inspect(run).Step(StepKind.Check).State);
    }

    [Fact]
    public void ARunJson_Running_WithALiveProcess_IsRunning_NotInterrupted()
    {
        var run = OnDisk.Run(rig);
        OnDisk.StateDir(run, "check-1", "running", null, null, pid: 9001);
        var check = Inspect(run, AliveAre(9001)).Step(StepKind.Check);
        Assert.Equal(StepState.Running, check.State);
        Assert.Equal(9001, check.Live!.Pid);
        Assert.False(check.Resumable);
    }

    [Fact]
    public void ARunJson_WithAnEndedSegmentThatWasNeverClosedOut_DoesNotCountAsAlive()
    {
        // A pid that is alive but whose segment has an end is a reused pid, not the CLI.
        var run = OnDisk.Run(rig);
        OnDisk.StateDir(run, "check-1", "running", end: "failed", exit: 1, pid: 9001);
        Assert.Equal(StepState.Stopped, Inspect(run, AliveAre(9001)).Step(StepKind.Check).State);
    }

    [Theory]
    [InlineData("completed", "completed", 0, StepState.Succeeded)]
    [InlineData("failed", "failed", 1, StepState.Failed)]
    [InlineData("stopped", "stopped", 3, StepState.Stopped)]
    public void TheClisOwnStates_AreShownAsTheyAre(string state, string end, int exit, StepState expected)
    {
        var run = OnDisk.Run(rig);
        OnDisk.StateDir(run, "check-1", state, end, exit, pid: 9001);
        var check = Inspect(run).Step(StepKind.Check);
        Assert.Equal(expected, check.State);
        Assert.Equal(exit, check.ExitCode);
    }

    [Fact]
    public void TheNewestStateDir_IsTheOneThatCounts()
    {
        var run = OnDisk.Run(rig);
        OnDisk.StateDir(run, "check-1", "failed", "failed", 1, 9001);
        OnDisk.StateDir(run, "check-2", "completed", "completed", 0, 9002);
        OnDisk.StateDir(run, "check-10", "running", null, null, 9003);
        Assert.EndsWith("check-10", Inspect(run).Step(StepKind.Check).Dir);
    }

    [Fact]
    public void AStateDir_WithNoRunJson_IsAFailedStart_NotAResume()
    {
        var run = OnDisk.Run(rig);
        Directory.CreateDirectory(Path.Combine(run, "check-1"));
        var check = Inspect(run).Step(StepKind.Check);
        Assert.Equal(StepState.Failed, check.State);
        Assert.False(check.Resumable);
    }

    [Fact]
    public void Apply_JournalEnd_Zero_IsDone_AndNonZero_IsFailed_AndKilled_IsStopped()
    {
        var run = OnDisk.Run(rig);
        OnDisk.ApplyFiles(run, "apply: complete\n");
        OnDisk.Journal(run, "start", "apply", 500);
        OnDisk.Journal(run, "end", "apply", 500, exit: 0);
        Assert.Equal(StepState.Succeeded, Inspect(run).Step(StepKind.Apply).State);

        var failed = OnDisk.Run(rig, "20261201T100001Z");
        OnDisk.ApplyFiles(failed, "apply: incomplete\n");
        OnDisk.Journal(failed, "start", "apply", 500);
        OnDisk.Journal(failed, "end", "apply", 500, exit: 1);
        var f = Inspect(failed).Step(StepKind.Apply);
        Assert.Equal(StepState.Failed, f.State);
        Assert.Equal(1, f.ExitCode);

        var killed = OnDisk.Run(rig, "20261201T100002Z");
        OnDisk.ApplyFiles(killed, "apply: records: x\n");
        OnDisk.Journal(killed, "start", "apply", 500);
        OnDisk.Journal(killed, "end", "apply", 500, exit: 1, killed: true);
        Assert.True(Inspect(killed).Step(StepKind.Apply).Resumable);
    }

    [Fact]
    public void Apply_StartWithNoEnd_AndADeadProcess_IsInterrupted_UnlessItsLogClosedOut()
    {
        var run = OnDisk.Run(rig);
        OnDisk.ApplyFiles(run, "apply: dir x\n");
        OnDisk.Journal(run, "start", "apply", 500);
        var a = Inspect(run).Step(StepKind.Apply);
        Assert.Equal(StepState.Stopped, a.State);
        Assert.True(a.Resumable);

        // The console was closed while it ran, and the CLI got to the end before anyone looked.
        var done = OnDisk.Run(rig, "20261201T100001Z");
        OnDisk.ApplyFiles(done, "apply: complete\n");
        OnDisk.Journal(done, "start", "apply", 500);
        Assert.Equal(StepState.Succeeded, Inspect(done).Step(StepKind.Apply).State);
    }

    [Fact]
    public void Apply_StartWithNoEnd_AndALiveProcess_IsRunning()
    {
        var run = OnDisk.Run(rig);
        OnDisk.ApplyFiles(run, "apply: dir x\n");
        OnDisk.Journal(run, "start", "apply", 500);
        var a = Inspect(run, AliveAre(500)).Step(StepKind.Apply);
        Assert.Equal(StepState.Running, a.State);
        Assert.Equal(500, a.Live!.Pid);
    }

    [Fact]
    public void Apply_OfAnOlderConsole_WithNoJournal_CannotBeResumedBlind()
    {
        var run = OnDisk.Run(rig);
        OnDisk.ApplyFiles(run, "apply: dir x\n");
        var a = Inspect(run).Step(StepKind.Apply);
        Assert.Equal(StepState.Stopped, a.State);
        Assert.False(a.Resumable);
        Assert.Contains("Task Manager", a.ResumeBlocked);

        // With a probe, it is told apart: no CLI anywhere means it is not still going; a CLI means unknown.
        var gone = RunCatalog.Inspect(run, Dead, () => false).Step(StepKind.Apply);
        Assert.True(gone.Resumable);
        Assert.Contains("no permissionreset-smb.exe is running", gone.Note);
        var maybe = RunCatalog.Inspect(run, Dead, () => true).Step(StepKind.Apply);
        Assert.False(maybe.Resumable);
        Assert.Contains("running on this machine", maybe.ResumeBlocked);

        // Its closing line still settles it when there is one.
        File.AppendAllText(Path.Combine(run, "apply.log"), "apply: complete\n");
        Assert.Equal(StepState.Succeeded, Inspect(run).Step(StepKind.Apply).State);
    }

    [Fact]
    public void AFolderWithNoRoot_ANeverFinishedPlan_OrAChangedPlan_CannotBeOpened()
    {
        var noRoot = OnDisk.Run(rig, "20261201T100000Z", meta: false);
        Assert.Contains("root", Inspect(noRoot).Problem);

        var noPlan = OnDisk.Run(rig, "20261201T100001Z", plan: false);
        Assert.Contains("plan", Inspect(noPlan).Problem);

        var changed = OnDisk.Run(rig, "20261201T100002Z");
        File.WriteAllText(Path.Combine(changed, "plan.json"), "{\"schema\":2,\"rules\":[{}]}");
        Assert.Contains("hash differs", Inspect(changed).Problem);

        var sacl = OnDisk.Run(rig, "20261201T100003Z", meta: false);
        OnDisk.StateDir(sacl, "check-1", "completed", "completed", 0, 1, root: rig.DataRoot);
        File.WriteAllText(Path.Combine(sacl, "plan.json"), "{\"schema\":3}");
        Assert.NotNull(Inspect(sacl).Problem);
    }

    [Fact]
    public void ARunOfAnOlderConsole_WithNoGuiRunJson_TakesItsRootFromTheClisRunJson()
    {
        var run = OnDisk.Run(rig, meta: false);
        OnDisk.StateDir(run, "check-1", "running", null, null, 9001, root: rig.DataRoot);
        var s = Inspect(run);
        Assert.Equal(rig.DataRoot, s.Root);
        Assert.True(s.CanOpen);
    }

    [Fact]
    public void List_IsNewestFirst_AndSurvivesAMissingRoot()
    {
        OnDisk.Run(rig, "20261201T100000Z");
        OnDisk.Run(rig, "20261201T120000Z");
        Assert.Equal(["20261201T120000Z", "20261201T100000Z"], RunCatalog.List(rig.RunRoot, Dead).Select(r => r.Name));
        Assert.Empty(RunCatalog.List(Path.Combine(rig.Temp, "nope"), Dead));
    }
}

public sealed class OpenRunTests : IDisposable
{
    readonly Rig rig = new();
    public void Dispose() => rig.Dispose();

    MainViewModel Vm => rig.Vm;

    async Task OpenAsync(string run)
    {
        Vm.RefreshRuns();
        Vm.SelectedRun = Vm.Runs.Single(r => r.Path == run);
        await Vm.OpenRunAsync();
    }

    [Fact]
    public async Task AnInterruptedCheck_IsOpened_AndResumedFromItsOwnStateDir()
    {
        var run = OnDisk.Run(rig);
        var dir = OnDisk.StateDir(run, "check-1", "running", null, null, 9001);   // run.json left "running" by a dead segment
        await rig.ReadyAsync();
        await OpenAsync(run);

        Assert.Equal(run, Vm.RunFolderPath);
        Assert.Equal(rig.DataRoot, Vm.Root);
        Assert.True(Vm.PlanReady);
        Assert.Equal(StepState.Stopped, Vm.Step(StepKind.Check).State);
        Assert.True(Vm.CanResume);
        Assert.False(Vm.CanEditInputs);

        rig.Cli.Write = 5;
        await Vm.ResumeAsync();
        var call = rig.Host.Calls.Last();
        Assert.Equal("permissionreset-smb check", call.Name);
        Assert.Contains("--resume", call.Command.Args);
        Assert.Equal(dir, call.Command.Args[call.Command.Args.ToList().IndexOf("--state-dir") + 1]);
        Assert.Equal(rig.DataRoot, call.Command.Args[^1]);
        Assert.Equal(Path.Combine(run, "check-1.resume-1.log"), call.Stdout);        // a new log, none overwritten
        Assert.Equal(StepState.Succeeded, Vm.Step(StepKind.Check).State);
        Assert.Equal(5, Vm.CheckResult!.Write);
        Assert.False(Vm.CanResume);
    }

    [Fact]
    public async Task AFreshCheck_AfterOpeningARun_GetsTheNextStateDir_AndTheNextResumeLog()
    {
        var run = OnDisk.Run(rig);
        OnDisk.StateDir(run, "check-1", "failed", "failed", 1, 9001);
        File.WriteAllText(Path.Combine(run, "check-1.resume-1.log"), "");
        await rig.ReadyAsync();
        await OpenAsync(run);

        await Vm.CheckAsync();
        Assert.EndsWith("check-2", rig.Host.Calls.Last().Command.Args[rig.Host.Calls.Last().Command.Args.ToList().IndexOf("--state-dir") + 1]);

        var folder = RunFolder.Open(run);
        Assert.Equal(Path.Combine(run, "check-1.resume-2.log"), folder.ResumeLog(Path.Combine(run, "check-1")));
    }

    [Fact]
    public async Task AnInterruptedApply_IsResumedWithItsOwnCheckpointAndRecords()
    {
        var run = OnDisk.Run(rig);
        var check = OnDisk.StateDir(run, "check-1", "completed", "completed", 0, 9001);
        OnDisk.Status(check, write: 3, ok: 7);
        OnDisk.ApplyFiles(run, "apply: dir x\n");
        OnDisk.Journal(run, "start", "apply", 500);          // no end: the console closed, or the machine restarted
        await rig.ReadyAsync();
        await OpenAsync(run);

        Assert.Equal(StepState.Succeeded, Vm.Step(StepKind.Check).State);
        Assert.Equal(StepState.Stopped, Vm.Step(StepKind.Apply).State);
        Assert.True(Vm.CanResume);
        Assert.False(Vm.CanApply);                           // a fresh apply over a half-done one is never offered
        Assert.Contains("did not finish", Vm.ApplyBlockedReason);

        rig.Vm.AutoValidateAfterApply = false;
        await Vm.ResumeAsync();
        var call = rig.Host.Calls.Last();
        Assert.Equal("permissionreset-smb apply", call.Name);
        var args = call.Command.Args;
        Assert.Contains("--resume", args);
        Assert.Equal(Path.Combine(run, "apply.checkpoint"), args[args.ToList().IndexOf("--checkpoint") + 1]);
        Assert.Equal(Path.Combine(run, "apply.records.jsonl"), args[args.ToList().IndexOf("--records") + 1]);
        Assert.Equal(Path.Combine(run, "apply.resume-1.log"), call.Stdout);
        Assert.Equal(StepState.Succeeded, Vm.Step(StepKind.Apply).State);
    }

    [Fact]
    public async Task AnApplyOfAnOlderConsole_WhileACliRuns_IsOpenedButNotResumed_AndSaysWhy()
    {
        var run = OnDisk.Run(rig);
        OnDisk.StateDir(run, "check-1", "completed", "completed", 0, 9001);
        OnDisk.ApplyFiles(run, "apply: dir x\n");
        rig.Host.RunningImages.Add("permissionreset-smb");      // some CLI runs here, and nothing says it is not this apply
        await rig.ReadyAsync();
        await OpenAsync(run);

        Assert.Equal(StepState.Stopped, Vm.Step(StepKind.Apply).State);
        Assert.False(Vm.CanResume);
        Assert.Contains("running on this machine", Vm.Step(StepKind.Apply).Note);
        Assert.Empty(rig.Host.Calls);

        // Once it is gone, opening the run again lets it resume.
        rig.Host.RunningImages.Clear();
        Vm.SelectedRun = Vm.Runs.Single();
        await Vm.OpenRunAsync();
        Assert.True(Vm.CanResume);
    }

    [Fact]
    public async Task AnApplyOfAnOlderConsole_WithNoCliRunningAnywhere_IsInterrupted_AndResumes()
    {
        // The L4 run from the lab: an apply with records and a checkpoint, no closing line, no journal.
        var run = OnDisk.Run(rig);
        OnDisk.StateDir(run, "check-1", "completed", "completed", 0, 9001);
        OnDisk.Status(Path.Combine(run, "check-1"), 3, 7);
        OnDisk.ApplyFiles(run, "apply: dir x\n");
        await rig.ReadyAsync();
        await OpenAsync(run);

        Assert.Equal(StepState.Stopped, Vm.Step(StepKind.Apply).State);
        Assert.True(Vm.CanResume);
        Assert.Contains("no permissionreset-smb.exe is running", Vm.Step(StepKind.Apply).Note);

        Vm.AutoValidateAfterApply = false;
        await Vm.ResumeAsync();
        var call = rig.Host.Calls.Single();
        Assert.Equal("permissionreset-smb apply", call.Name);
        Assert.Contains("--resume", call.Command.Args);
        Assert.Equal(Path.Combine(run, "apply.checkpoint"), call.Command.Args[call.Command.Args.ToList().IndexOf("--checkpoint") + 1]);
        Assert.Equal(StepState.Succeeded, Vm.Step(StepKind.Apply).State);
    }

    [Fact]
    public async Task TheRunsList_IsClosedUntilAskedFor_AndClosesWhenARunIsOpened()
    {
        var run = OnDisk.Run(rig);
        OnDisk.StateDir(run, "check-1", "running", null, null, 9001);
        await rig.ReadyAsync();
        Assert.False(Vm.RunsOpen);

        Vm.ToggleRuns();
        Assert.True(Vm.RunsOpen);
        Assert.Single(Vm.Runs);
        Assert.False(Vm.HasNoRuns);

        Vm.SelectedRun = Vm.Runs[0];
        await Vm.OpenRunAsync();
        Assert.False(Vm.RunsOpen);
        Assert.Equal(run, Vm.RunFolderPath);

        Vm.ToggleRuns();
        Vm.ToggleRuns();
        Assert.False(Vm.RunsOpen);
    }

    [Fact]
    public async Task WithNoEarlierRuns_TheListSaysSo()
    {
        await rig.ReadyAsync();
        Vm.ToggleRuns();
        Assert.True(Vm.HasNoRuns);
    }

    [Fact]
    public async Task ARunStillGoing_IsFollowed_NotRestarted_AndForceStopEndsIt()
    {
        var run = OnDisk.Run(rig);
        var dir = OnDisk.StateDir(run, "check-1", "running", null, null, 9001);
        OnDisk.Status(dir, 40, 60, state: "running");
        var proc = rig.Host.Alive[9001] = new FakeProcess(9001);
        await rig.ReadyAsync();
        await OpenAsync(run);

        Assert.Equal([9001], rig.Host.Attached);
        Assert.Empty(rig.Host.Calls);                       // nothing was started
        Assert.True(Vm.IsBusy);
        Assert.True(Vm.HasRunningProcess);
        Assert.Equal(StepState.Running, Vm.Step(StepKind.Check).State);
        Assert.False(Vm.CanResume);
        Assert.False(Vm.CanNewRun);                          // not while a process is being followed
        Assert.True(Vm.CanForceStop);
        Assert.Equal(100, Vm.Live.Objects);                  // read from the state dir the CLI writes

        Vm.ForceStop();
        await Vm.Following;
        Assert.True(proc.Killed);
        Assert.False(Vm.IsBusy);
        Assert.Equal(StepState.Stopped, Vm.Step(StepKind.Check).State);   // its run.json still says running; the process is gone
        Assert.True(Vm.CanResume);
    }

    [Fact]
    public async Task AFollowedRun_ThatFinishes_IsShownAsTheCliSaysItEnded()
    {
        var run = OnDisk.Run(rig);
        var dir = OnDisk.StateDir(run, "check-1", "running", null, null, 9001);
        var proc = rig.Host.Alive[9001] = new FakeProcess(9001);
        await rig.ReadyAsync();
        await OpenAsync(run);
        Assert.True(Vm.IsBusy);

        OnDisk.StateDir(run, "check-1", "completed", "completed", 0, 9001);   // the CLI closes its run.json
        OnDisk.Status(dir, 3, 7);
        proc.Complete(-1);                                                    // the exit code of a process that is not our child is not trusted
        await Vm.Following;

        Assert.False(Vm.IsBusy);
        Assert.Equal(StepState.Succeeded, Vm.Step(StepKind.Check).State);
        Assert.Equal(3, Vm.CheckResult!.Write);
        Assert.False(Vm.CanApply);                                            // still needs the typed confirmation
        Vm.ConfirmText = rig.DataRoot.Split('\\', '/').Last();
        Assert.True(Vm.CanApply);
    }

    [Fact]
    public async Task AnApplyStillGoing_IsFollowed_ThroughItsJournal_AndJournalsItsEnd()
    {
        var run = OnDisk.Run(rig);
        OnDisk.StateDir(run, "check-1", "completed", "completed", 0, 9001);
        OnDisk.ApplyFiles(run, "apply: dir x\n");
        OnDisk.Journal(run, "start", "apply", 500);
        var proc = rig.Host.Alive[500] = new FakeProcess(500);
        await rig.ReadyAsync();
        await OpenAsync(run);
        Assert.Equal(StepState.Running, Vm.Step(StepKind.Apply).State);

        File.AppendAllText(Path.Combine(run, "apply.log"), "apply: complete\n");
        proc.Complete(0);
        await Vm.Following;
        Assert.Equal(StepState.Succeeded, Vm.Step(StepKind.Apply).State);
        Assert.Equal("end", JournalEntry.Read(run)[^1].Event);
        Assert.True(Vm.CanValidate);
    }

    [Fact]
    public async Task ARunWithAProblem_IsNotOpened()
    {
        var run = OnDisk.Run(rig, meta: false);
        await rig.ReadyAsync();
        Vm.RefreshRuns();
        Vm.SelectedRun = Vm.Runs.Single();
        Assert.False(Vm.CanOpenRun);
        await Vm.OpenRunAsync();
        Assert.Equal("", Vm.RunFolderPath);
        Assert.Equal(StepState.Pending, Vm.Step(StepKind.Plan).State);
        Assert.DoesNotContain(run, Vm.RunFolderPath);
    }

    [Fact]
    public async Task TheConsoleWritesItsOwnNotes_WhenItBuildsAPlanAndRunsAStep()
    {
        await rig.WithCheckAsync();
        var run = Vm.RunFolderPath;
        var meta = RunMeta.Read(run)!;
        Assert.Equal(rig.DataRoot, meta.Root);
        Assert.Equal(16, meta.Workers);
        Assert.Equal(Vm.PlanSha256, meta.PlanSha256);
        var journal = JournalEntry.Read(run);
        Assert.Contains(journal, e => e is { Event: "start", Step: "check" });
        Assert.Contains(journal, e => e is { Event: "end", Step: "check", Exit: 0 });
        Assert.True(RunCatalog.Inspect(run, (_, _) => false).CanOpen);
    }

    [Fact]
    public async Task ARunTheConsoleMade_CanBeReopenedByAnotherWindow_AfterAForceStop()
    {
        rig.Cli.CheckStaysRunning = true;
        await rig.WithPlanAsync();
        var checking = Vm.CheckAsync();
        await rig.WaitForCallAsync("permissionreset-smb check");
        Vm.ForceStop();
        await checking;
        var run = Vm.RunFolderPath;

        // What a new console sees: only the folder. (The fake CLI left no run.json for the killed check, as a real
        // one killed before it opened its state dir would not either, so only the plan and the notes are there.)
        var other = new Rig();
        try
        {
            CopyDir(run, Path.Combine(other.RunRoot, Path.GetFileName(run)));
            await other.ReadyAsync();
            other.Vm.RefreshRuns();
            Assert.Single(other.Vm.Runs);
            Assert.Equal(rig.DataRoot, other.Vm.Runs[0].Root);
        }
        finally { other.Dispose(); }
    }

    static void CopyDir(string from, string to)
    {
        Directory.CreateDirectory(to);
        foreach (var f in Directory.GetFiles(from)) File.Copy(f, Path.Combine(to, Path.GetFileName(f)));
        foreach (var d in Directory.GetDirectories(from)) CopyDir(d, Path.Combine(to, Path.GetFileName(d)));
    }
}

public sealed class LeaveRunTests : IDisposable
{
    readonly Rig rig = new();
    public void Dispose() => rig.Dispose();

    MainViewModel Vm => rig.Vm;

    async Task StopACheckAsync()
    {
        rig.Cli.CheckStaysRunning = true;
        await rig.WithPlanAsync();
        var checking = Vm.CheckAsync();
        await rig.WaitForCallAsync("permissionreset-smb check");
        Vm.ForceStop();
        await checking;
    }

    [Fact]
    public async Task NewRun_OverAStoppedStep_WarnsAndWaitsForAConfirm()
    {
        await StopACheckAsync();
        var run = Vm.RunFolderPath;

        Vm.NewRun();
        Assert.Contains("was stopped and can still be resumed", Vm.LeaveWarning);
        Assert.Contains(run, Vm.LeaveWarning);
        Assert.Equal(run, Vm.RunFolderPath);                       // nothing changed yet
        Assert.Equal(StepState.Stopped, Vm.Step(StepKind.Check).State);
        Assert.True(Vm.CanResume);

        await Vm.ConfirmLeaveAsync();
        Assert.Equal("", Vm.LeaveWarning);
        Assert.Equal("", Vm.RunFolderPath);
        Assert.False(Vm.PlanReady);
        Assert.True(Directory.Exists(run));                        // the run's folder is never touched
        Assert.Contains(Vm.Runs, r => r.Path == run);              // and it is listed to open again
    }

    [Fact]
    public async Task NewRun_CanBeCancelled_AndTheRunStaysResumable()
    {
        await StopACheckAsync();
        Vm.NewRun();
        Vm.StayHere();
        Assert.Equal("", Vm.LeaveWarning);
        Assert.True(Vm.PlanReady);
        Assert.True(Vm.CanResume);
        await Vm.ConfirmLeaveAsync();                              // nothing pending: does nothing
        Assert.True(Vm.PlanReady);
    }

    [Fact]
    public async Task NewRun_OverAnAppliedButUnvalidatedRun_Warns()
    {
        Vm.AutoValidateAfterApply = false;
        await rig.WithCheckAsync();
        Vm.ConfirmText = rig.DataRoot.Split('\\', '/').Last();
        await Vm.ApplyAsync();
        Assert.Equal(StepState.Succeeded, Vm.Step(StepKind.Apply).State);

        Vm.NewRun();
        Assert.Contains("not been validated", Vm.LeaveWarning);
    }

    [Fact]
    public async Task NewRun_OverAFailedApply_Warns()
    {
        rig.Cli.ApplyExit = 1;
        await rig.WithCheckAsync();
        Vm.ConfirmText = rig.DataRoot.Split('\\', '/').Last();
        await Vm.ApplyAsync();
        Vm.NewRun();
        Assert.Contains("(Review and apply) failed (exit 1)", Vm.LeaveWarning);
    }

    [Fact]
    public async Task NewRun_OverAFinishedRun_DoesNotAsk()
    {
        await rig.WithCheckAsync();                                // a clean check that nobody applied: nothing is lost
        Vm.NewRun();
        Assert.Equal("", Vm.LeaveWarning);
        Assert.Equal("", Vm.RunFolderPath);

        // And a run that went all the way through, validated.
        rig.Cli.Write = 3;
        await rig.WithCheckAsync();
        Vm.ConfirmText = rig.DataRoot.Split('\\', '/').Last();
        await Vm.ApplyAsync();                                     // auto-validates
        Assert.Equal(StepState.Succeeded, Vm.Step(StepKind.Validate).State);
        Vm.NewRun();
        Assert.Equal("", Vm.LeaveWarning);
        Assert.False(Vm.PlanReady);
    }

    [Fact]
    public async Task OpeningAnotherRun_OverAnUnfinishedOne_AsksToo_AndTheSameRunDoesNot()
    {
        await StopACheckAsync();
        var current = Vm.RunFolderPath;
        var other = OnDisk.Run(rig, "20261130T090000Z");
        OnDisk.StateDir(other, "check-1", "completed", "completed", 0, 1);

        Vm.RefreshRuns();
        Vm.SelectedRun = Vm.Runs.Single(r => r.Path == other);
        await Vm.OpenRunAsync();
        Assert.NotEqual("", Vm.LeaveWarning);
        Assert.Equal(current, Vm.RunFolderPath);

        await Vm.ConfirmLeaveAsync();
        Assert.Equal(other, Vm.RunFolderPath);
        Assert.Equal(StepState.Succeeded, Vm.Step(StepKind.Check).State);

        // Back to the first one. The run now in the window is finished (a clean check), so leaving it asks nothing.
        Vm.SelectedRun = Vm.Runs.Single(r => r.Path == current);
        await Vm.OpenRunAsync();
        Assert.Equal("", Vm.LeaveWarning);
        Assert.Equal(current, Vm.RunFolderPath);
    }

    [Fact]
    public async Task OpeningTheRunAlreadyInTheWindow_ReadsItsFilesAgain_WithoutAsking()
    {
        await StopACheckAsync();
        Vm.RefreshRuns();
        Vm.SelectedRun = Vm.Runs.Single(r => r.Path == Vm.RunFolderPath);
        await Vm.OpenRunAsync();
        Assert.Equal("", Vm.LeaveWarning);
    }
}

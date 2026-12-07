using System.Collections.ObjectModel;
using System.Globalization;
using System.IO;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using PermissionReset.Smb.Gui.Services;

namespace PermissionReset.Smb.Gui.ViewModels;

// Runs: the folders under gui-runs, opening one, following one that is still going, and the guard
// that stops "New run" or "Open" from dropping a run that is not finished. The window never owned
// a run's process for good: the CLI keeps going if the console closes, and a run can be left
// half done, so a new window must be able to pick one up. It does that from the files only
// (RunCatalog), and what it then offers is what it always offered: Resume is the CLI's own
// --resume, and the console writes no ACL.
public sealed partial class MainViewModel
{
    public ObservableCollection<RunSummary> Runs { get; } = [];

    // Where the run folders are. The default is %LOCALAPPDATA%\permissionreset-smb\gui-runs.
    public string RunsRoot { get; set; } = RunFolder.DefaultRoot();

    [ObservableProperty] RunSummary? selectedRun;

    // LeaveWarning is non-empty while the console waits for the operator to say whether to leave the
    // run in the window (for a new run, or another run) or stay with it.
    [ObservableProperty] string leaveWarning = "";

    // The task that follows a run this window did not start, until that run ends. A test waits on it.
    public Task Following { get; private set; } = Task.CompletedTask;

    Func<Task>? pendingLeave;

    // The earlier runs are an exception to the flow, so the list is behind a button (Run control)
    // and closed until asked for.
    [ObservableProperty] bool runsOpen;

    public bool HasNoRuns => Runs.Count == 0;

    public void ToggleRuns()
    {
        RunsOpen = !RunsOpen;
        if (RunsOpen) RefreshRuns();
    }

    partial void OnSelectedRunChanged(RunSummary? value) => OpenRunCommand.NotifyCanExecuteChanged();

    public bool CanOpenRun => Idle && SelectedRun is { CanOpen: true };

    // Is any permissionreset-smb process running on this machine? It settles only a run that kept no
    // record of its own process.
    bool CliRunning() => host.IsAnyRunning(Path.GetFileNameWithoutExtension(ToolPaths.CliName));

    public void RefreshRuns()
    {
        var keep = SelectedRun?.Path;
        Runs.Clear();
        foreach (var r in RunCatalog.List(RunsRoot, host.IsAlive, CliRunning)) Runs.Add(r);
        SelectedRun = keep is null ? null : Runs.FirstOrDefault(r => string.Equals(r.Path, keep, StringComparison.OrdinalIgnoreCase));
        OnPropertyChanged(nameof(HasNoRuns));
    }

    // ----- leaving a run -----

    // UnfinishedRunWarning says what would be left behind if the window dropped its run now, or is
    // empty when nothing would: a stopped step that can be resumed, an apply that failed, an apply
    // that was never validated, a failed validation. It reads the step states, nothing else.
    public string UnfinishedRunWarning()
    {
        if (folder is null) return "";
        var left = new List<string>();
        foreach (var s in Steps)
        {
            if (s.Kind == StepKind.Plan) continue;
            if (s.State == StepState.Stopped) left.Add($"step {s.Number} ({s.Title}) was stopped and can still be resumed");
            else if (s.State == StepState.Failed && s.Kind is StepKind.Apply or StepKind.Validate)
                left.Add($"step {s.Number} ({s.Title}) failed (exit {s.ExitCode?.ToString(CultureInfo.InvariantCulture) ?? "unknown"})");
        }
        if (Step(StepKind.Apply).State == StepState.Succeeded && Step(StepKind.Validate).State != StepState.Succeeded)
            left.Add("the apply finished but has not been validated");
        if (left.Count == 0) return "";
        return $"This run is not finished: {string.Join("; ", left)}. Its folder ({folder.Path}) is kept, and you can open it again from Runs and resume it. Leave it?";
    }

    Task RequestLeaveAsync(Func<Task> go)
    {
        var warning = UnfinishedRunWarning();
        if (warning.Length == 0) { pendingLeave = null; LeaveWarning = ""; return go(); }
        pendingLeave = go;
        LeaveWarning = warning;
        return Task.CompletedTask;
    }

    public async Task ConfirmLeaveAsync()
    {
        var go = pendingLeave;
        pendingLeave = null;
        LeaveWarning = "";
        if (go is not null && Idle) await go();
    }

    public void StayHere()
    {
        pendingLeave = null;
        LeaveWarning = "";
    }

    // ----- opening a run -----

    public async Task OpenRunAsync()
    {
        if (!CanOpenRun || SelectedRun is not { } run) return;
        var path = run.Path;
        if (folder is not null && string.Equals(folder.Path, path, StringComparison.OrdinalIgnoreCase))
        {
            await AdoptAsync(path);      // the same run: read its files again, nothing is left behind
            return;
        }
        await RequestLeaveAsync(() => AdoptAsync(path));
    }

    // AdoptAsync makes the window hold the run in a folder: its inputs, its steps as the files say
    // they stand, and, when a step's process is still alive, a follower on that process.
    async Task AdoptAsync(string path)
    {
        var summary = RunCatalog.Inspect(path, host.IsAlive, CliRunning);
        if (!summary.CanOpen) { InputError = summary.Problem!; return; }

        ResetRun();
        folder = RunFolder.Open(path);
        RunFolderPath = path;
        Root = summary.Root;
        WorkersText = summary.Workers.ToString(CultureInfo.InvariantCulture);
        commands = new CommandBuilder(tools, summary.Workers);
        SpecPath = File.Exists(folder.SpecCopy) ? folder.SpecCopy : "";
        SpecSha256 = SpecPath.Length > 0 ? RunFolder.Sha256(SpecPath) : "";
        PlanSha256 = RunFolder.Sha256(folder.Plan);
        PlanSummary = File.Exists(folder.PlanSummaryLog) ? File.ReadAllText(folder.PlanSummaryLog).Trim() : "";
        // The G-2 choices the run recorded. The ticks are never restored: each session confirms them again.
        planInfo = PlanInfo.Read(folder.Plan);
        var meta = RunMeta.Read(path);
        ProbeFolder = meta?.ProbeDir ?? "";
        ForceRootSaclProtected = meta?.RootSaclProtected ?? false;
        PlanReady = true;
        RunsOpen = false;
        await ShowSummaryAsync(summary);
        RefreshRuns();
    }

    async Task ShowSummaryAsync(RunSummary s)
    {
        foreach (var st in s.Steps)
        {
            var vm = Step(st.Kind);
            vm.State = st.State;
            vm.ExitCode = st.ExitCode;
            vm.Note = st.ResumeBlocked is null ? st.Note : $"{st.Note} {st.ResumeBlocked}".Trim();
        }
        var check = s.Step(StepKind.Check);
        var apply = s.Step(StepKind.Apply);
        var validate = s.Step(StepKind.Validate);

        checkPaths = check.Dir is null ? null : new StepPaths(check.Dir, check.Dir + ".log");
        validatePaths = validate.Dir is null ? null : new StepPaths(validate.Dir, validate.Dir + ".log");
        resumable = null;
        foreach (var st in new[] { validate, apply, check })
            if (st.Resumable) { resumable = Step(st.Kind); break; }

        // The commands a started step ran, as they would be written again (a resumed segment adds
        // --resume to the same line).
        if (check.Dir is not null) Step(StepKind.Check).Command = commands!.Check(folder!.Plan, Root, check.Dir).Display;
        if (apply.State != StepState.Pending) Step(StepKind.Apply).Command = commands!.Apply(folder!.Plan, Root, folder.ApplyCheckpoint, folder.ApplyRecords).Display;
        if (validate.Dir is not null) Step(StepKind.Validate).Command = commands!.Validate(folder!.Plan, Root, validate.Dir).Display;

        CheckResult = check.State == StepState.Succeeded && check.Dir is not null ? ReadResult(check.Dir) : null;
        if (check.Dir is not null && check.State != StepState.Pending)
        {
            ReadProbeAndTarget(check.Dir, Step(StepKind.Check), check.Dir + ".log");
            if (RunMeta.Read(folder!.Path)?.OperatorTarget is { Length: > 0 } chosen) TargetChoice = chosen;
        }
        if (CheckResult is { } r) Step(StepKind.Check).Note = r.Text;
        // An earlier run's check records go to Results too, so a run opened later can be reviewed and applied.
        if (check.Dir is not null) await Results.LoadAsync(Path.Combine(check.Dir, "records.jsonl")); else Results.Clear();
        ConfirmText = "";
        ValidateVerdict = validate.State switch
        {
            StepState.Succeeded => ValidatePassText,
            StepState.Failed => $"Validation failed (exit {validate.ExitCode?.ToString(CultureInfo.InvariantCulture) ?? "unknown"}).",
            _ => "",
        };
        if (validate.State == StepState.Succeeded && validate.Dir is not null && ReadResult(validate.Dir) is { } vr)
            Step(StepKind.Validate).Note = vr.Text;

        RefreshPreviews();

        // The live panes show the step that matters most: one that is running, or else the last one
        // that started. A finished step shows its final counts and its last records, and stops.
        var show = s.LiveStep ?? (validate.State != StepState.Pending ? validate : apply.State != StepState.Pending ? apply : check);
        switch (show.Kind)
        {
            case StepKind.Apply: Live.Begin(null, folder!.ApplyRecords, LatestLog(folder.Path, "apply")); break;
            case StepKind.Validate: Live.Begin(validate.Dir, null, LatestLog(folder!.Path, Path.GetFileName(validate.Dir!))); break;
            default: Live.Begin(check.Dir, null, check.Dir is null ? null : LatestLog(folder!.Path, Path.GetFileName(check.Dir))); break;
        }
        await Live.PollAsync(final: true);

        if (s.LiveStep is { Live: { } lp } live && StartFollowing(Step(live.Kind), lp)) { NotifyCommands(); return; }
        Live.End();
        NotifyCommands();
    }

    // The newest log of a step: its first segment's, or the newest resumed segment's.
    static string? LatestLog(string folder, string name)
    {
        var logs = Directory.EnumerateFiles(folder, name + ".log").Concat(Directory.EnumerateFiles(folder, name + ".resume-*.log")).ToList();
        return logs.OrderByDescending(File.GetLastWriteTimeUtc).FirstOrDefault();
    }

    // StartFollowing watches a process this window did not start. It writes nothing and starts
    // nothing; Force stop ends it like any other, and when it exits the window re-reads the folder
    // to see how the step ended (the exit code of a process that is not our child is not trusted).
    bool StartFollowing(StepViewModel step, LiveProcess lp)
    {
        var proc = host.Attach(lp.Pid, lp.StartUtc);
        if (proc is null) return false;
        running = proc;
        killRequested = false;
        IsBusy = true;
        step.State = StepState.Running;
        Following = FollowAsync(proc, step.Kind);
        return true;
    }

    async Task FollowAsync(IRunningProcess proc, StepKind kind)
    {
        var exited = proc.Exited;
        while (!exited.IsCompleted)
        {
            await Task.WhenAny(exited, Task.Delay(PollInterval));
            await Live.PollAsync();
        }
        int? exit = await exited;
        if (exit < 0) exit = null;
        await Live.PollAsync(final: true);
        Live.End();
        if (kind == StepKind.Apply) folder?.Journal("end", "apply", proc.Id, killRequested ? null : exit, killRequested);
        running = null;
        IsBusy = false;
        killRequested = false;
        if (folder is not null) await ShowSummaryAsync(RunCatalog.Inspect(folder.Path, host.IsAlive, CliRunning));
        RefreshRuns();
    }
}

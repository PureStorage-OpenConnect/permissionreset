using System.IO;
using System.Globalization;
using PermissionReset.Smb.Gui.Services;

namespace PermissionReset.Smb.Gui.ViewModels;

public sealed partial class MainViewModel
{
    // ----- previews (what each step will run, shown before it does) -----

    // RefreshPreviews fills the Command of the steps that have not run, so the operator reads the
    // exact line before pressing the button. The state dir names are the ones the step will use.
    void RefreshPreviews()
    {
        if (folder is null || commands is null) return;
        var check = Step(StepKind.Check);
        if (check.State == StepState.Pending)
            check.Command = commands.Check(folder.Plan, Root, folder.PeekStep("check").Dir, sacl: SaclPreview(StepKind.Check)).Display;
        var apply = Step(StepKind.Apply);
        if (apply.State == StepState.Pending)
            apply.Command = commands.Apply(folder.Plan, Root, folder.ApplyCheckpoint, folder.ApplyRecords, sacl: SaclPreview(StepKind.Apply)).Display;
        var validate = Step(StepKind.Validate);
        if (validate.State == StepState.Pending)
            validate.Command = commands.Validate(folder.Plan, Root, folder.PeekStep("validate").Dir, sacl: SaclPreview(StepKind.Validate)).Display;
    }

    // ----- steps -----

    bool TryReadInputs()
    {
        InputError = "";
        SpecPath = SpecPath.Trim().Trim('"');
        Root = Root.Trim().Trim('"');
        if (SpecPath.Length == 0 || !File.Exists(SpecPath)) { InputError = "Choose the approved spec file (it must exist)."; return false; }
        if (Root.Length == 0) { InputError = "Enter the root to reset (a local folder or \\\\server\\share path)."; return false; }
        if (!Path.IsPathFullyQualified(Root)) { InputError = "The root must be a full path (C:\\folder or \\\\server\\share\\folder)."; return false; }
        if (!int.TryParse(WorkersText, NumberStyles.None, CultureInfo.InvariantCulture, out var w) || w is < 1 or > 256)
        { InputError = "Workers must be a whole number from 1 to 256."; return false; }
        return true;
    }

    public async Task BuildPlanAsync()
    {
        if (!CanBuildPlan || !TryReadInputs()) return;
        var step = Step(StepKind.Plan);
        folder ??= newRunFolder();
        RunFolderPath = folder.Path;
        commands = new CommandBuilder(tools, int.Parse(WorkersText, CultureInfo.InvariantCulture));
        try
        {
            File.Copy(SpecPath, folder.SpecCopy, overwrite: true);
            SpecSha256 = RunFolder.Sha256(folder.SpecCopy);
        }
        catch (IOException e) { Fail(step, null, $"Could not copy the spec into the run folder: {e.Message}"); return; }
        WriteMeta();

        // build-spec gets the run's own copy of the spec, so the run keeps exactly what it used.
        var build = commands.BuildPlan(folder.SpecCopy);
        var show = commands.PlanSummary(folder.Plan);
        step.Command = $"{build.Display}{Environment.NewLine}{show.Display}";
        step.State = StepState.Running;
        Live.Begin(null, null, folder.PlanLog);
        var exit = await RunProcessAsync(step, build, folder.Plan, folder.PlanLog, final: false);
        if (step.State != StepState.Running) return;      // failed to start, or stopped, or exited non-zero: already settled
        planInfo = PlanInfo.Read(folder.Plan);
        if (planInfo.Refusal is { } refusal) { planInfo = null; Fail(step, exit, refusal); return; }
        PlanSha256 = RunFolder.Sha256(folder.Plan);
        WriteMeta();

        // permissionreset-smb plan validates the plan and summarizes it, in the CLI's own words.
        Live.Begin(null, null, folder.PlanSummaryLog);
        exit = await RunProcessAsync(step, show, folder.PlanSummaryLog, folder.PlanSummaryLog, final: true);
        PlanSummary = File.Exists(folder.PlanSummaryLog) ? File.ReadAllText(folder.PlanSummaryLog).Trim() : "";
        if (step.State != StepState.Succeeded) { step.Note = $"permissionreset-smb plan refused the plan (exit {exit}): {PlanSummary}"; return; }
        step.Note = "The plan is valid.";
        PlanReady = true;
        RefreshPreviews();
        NotifyCommands();
    }

    public async Task CheckAsync()
    {
        if (!CanCheck || folder is null || commands is null) return;
        var step = Step(StepKind.Check);
        if (!await PrivilegeAllowsAsync(step)) return;
        checkPaths = folder.NextStep("check");
        CheckResult = null;
        ConfirmText = "";
        ClearProbeAndTarget();
        await RunStateDirStepAsync(step, commands.Check(folder.Plan, Root, checkPaths.Dir, sacl: SaclFor()), checkPaths);
        await FinishCheckAsync(step);
    }

    async Task FinishCheckAsync(StepViewModel step)
    {
        CheckResult = ReadResult(checkPaths!.Dir);
        ReadProbeAndTarget(checkPaths.Dir, step, checkPaths.Log);
        // Every record of the check goes to the Results view, not a tail.
        await Results.LoadAsync(System.IO.Path.Combine(checkPaths.Dir, "records.jsonl"));
        if (step.State == StepState.Succeeded && CheckResult is { } r) step.Note = r.Text;
        else if (step.State == StepState.Failed)
            step.Note = $"The check exited {step.ExitCode}; it did not finish cleanly.{Said(checkPaths!.Log)} The Log tab has the full text. Run it again.";
        RefreshPreviews();
        NotifyCommands();
    }

    public async Task ApplyAsync()
    {
        if (!CanApply || folder is null || commands is null) return;
        await RunApplyAsync(resume: false);
    }

    async Task RunApplyAsync(bool resume)
    {
        var step = Step(StepKind.Apply);
        await Privilege.RefreshAsync();
        WriteMeta();
        var cmd = commands!.Apply(folder!.Plan, Root, folder.ApplyCheckpoint, folder.ApplyRecords, resume, SaclFor());
        var log = resume ? folder.ApplyResumeLog() : folder.ApplyLog;
        Live.Begin(null, folder.ApplyRecords, log);
        await RunProcessAsync(step, cmd, log, log, final: true);
        if (step.State == StepState.Succeeded)
        {
            step.Note = "Apply exited 0. The CLI's summary is in the Log tab. Validate next.";
            NoteOrderRule(step);
            NotifyCommands();
            if (AutoValidateAfterApply) await ValidateAsync();
        }
        else if (step.State == StepState.Failed)
            step.Note = $"The apply exited {step.ExitCode}. It may have stopped on a guard or an error.{Said(log)} The Log tab has the full text. Nothing is retried for you.";
        NotifyCommands();
    }

    // Said is the CLI's own last words from a step's log, for a failed step's note ("" when none).
    static string Said(string logPath) => LogReason.Last(logPath) is { Length: > 0 } s ? $" The CLI said: {s}" : "";

    public async Task ValidateAsync()
    {
        if (!CanValidate || folder is null || commands is null) return;
        var step = Step(StepKind.Validate);
        if (!await PrivilegeAllowsAsync(step)) return;
        validatePaths = folder.NextStep("validate");
        ValidateVerdict = "";
        await RunStateDirStepAsync(step, commands.Validate(folder.Plan, Root, validatePaths.Dir, sacl: SaclFor()), validatePaths);
        FinishValidate(step);
    }

    long validateDiffer;       // the objects a failed validation says still differ from the plan, from the CLI's own counts

    void FinishValidate(StepViewModel step)
    {
        var result = ReadResult(validatePaths!.Dir);
        validateDiffer = result?.Write ?? 0;
        if (step.State == StepState.Succeeded)
        {
            ValidateVerdict = ValidatePassText;
            step.Note = result?.Text ?? "";
        }
        else if (step.State == StepState.Failed)
            ValidateVerdict = $"Validation failed (exit {step.ExitCode}): {(result is null ? "the CLI gave no counts." : validateDiffer > 0 ? string.Create(CultureInfo.InvariantCulture, $"{validateDiffer:N0} {(validateDiffer == 1 ? "object differs" : "objects differ")}.") : result.Text)}";
        NotifyCommands();
    }

    public async Task ResumeAsync()
    {
        if (!CanResume || resumable is not { } step || folder is null || commands is null) return;
        resumable = null;
        switch (step.Kind)
        {
            case StepKind.Check:
            {
                var paths = checkPaths!;
                await RunStateDirStepAsync(step, commands.Check(folder.Plan, Root, paths.Dir, resume: true, sacl: SaclFor()), paths with { Log = folder.ResumeLog(paths.Dir) });
                await FinishCheckAsync(step);
                break;
            }
            case StepKind.Apply:
                await RunApplyAsync(resume: true);
                break;
            case StepKind.Validate:
            {
                var paths = validatePaths!;
                await RunStateDirStepAsync(step, commands.Validate(folder.Plan, Root, paths.Dir, resume: true, sacl: SaclFor()), paths with { Log = folder.ResumeLog(paths.Dir) });
                FinishValidate(step);
                break;
            }
        }
        NotifyCommands();
    }

    const string ValidatePassText = "Every object checked reads right against the plan.";

    // What a pass does not prove, kept narrow and shown as a tooltip on the one-line verdict (7.9.3).
    public const string ValidateLimitText = "The CLI's check --validate exited 0. That is structural DACL agreement as the CLI read it; it does not prove effective access or SMB inheritance fidelity.";
    public string ValidateLimit => ValidateLimitText;

    // gui-run.json: the root and inputs of this run, so a later window can open the folder and
    // resume (an apply keeps no run.json that names its root).
    void WriteMeta()
    {
        if (folder is null) return;
        _ = new RunMeta(1, Root, int.Parse(WorkersText, CultureInfo.InvariantCulture), SpecSha256, PlanSha256,
            DateTime.UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture),
            planInfo?.Schema, IsSaclPlan && ProbeFolder.Trim().Length > 0 ? ProbeFolder.Trim() : null, IsSaclPlan && ForceRootSaclProtected,
            Target?.Array, Target?.Basis, TargetChoice.Length > 0 ? TargetChoice : null,
            IsSaclPlan && EffectiveTarget == TargetReading.FlashBlade && AcceptNotQualified,
            IsSaclPlan && OrderAcknowledged ? DateTime.UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture) : null).Write(folder.MetaFile);
    }

    static CheckResult? ReadResult(string stateDir) => RunStatus.Read(stateDir) is { } s ? CheckResult.From(s) : null;

    async Task RunStateDirStepAsync(StepViewModel step, CommandLine cmd, StepPaths paths)
    {
        Live.Begin(paths.Dir, null, paths.Log);
        await RunProcessAsync(step, cmd, paths.Log, paths.Log, final: true);
    }

    // RunProcessAsync starts one child and follows it until it exits. Everything that changes a
    // step's state happens here, so the rules are in one place: killed by the operator is Stopped
    // and resumable (the plan step is not: it just failed), exit 0 is Succeeded, any other exit or a
    // failure to start is Failed. With final false a clean exit leaves the step Running for the
    // next process of the same step (the plan step runs two).
    async Task<int?> RunProcessAsync(StepViewModel step, CommandLine cmd, string stdout, string stderr, bool final)
    {
        if (step.Kind != StepKind.Plan) step.Command = cmd.Display;    // the plan step shows both of its commands
        step.State = StepState.Running;
        step.ExitCode = null;
        step.Note = "";
        IsBusy = true;
        killRequested = false;
        pauseRequested = false;
        try { running = host.Start(cmd, stdout, stderr); }
        catch (InvalidOperationException e)
        {
            running = null;
            Fail(step, null, $"Could not start: {e.Message}");
            return null;
        }
        folder?.Journal("start", JournalName(step.Kind), running.Id);
        NotifyCommands();
        var exited = running.Exited;
        while (!exited.IsCompleted)
        {
            await Task.WhenAny(exited, Task.Delay(PollInterval));
            await Live.PollAsync();
        }
        var exit = await exited;
        await Live.PollAsync(final: true);         // what the child wrote last
        Live.End();
        folder?.Journal("end", JournalName(step.Kind), running.Id, exit, killRequested);
        running = null;
        var paused = pauseRequested;
        pauseRequested = false;
        step.ExitCode = exit;
        if (killRequested)
        {
            if (step.Kind == StepKind.Plan) { Fail(step, exit, "Stopped before the plan was finished. Build the plan again."); return exit; }
            IsBusy = false;
            step.State = StepState.Stopped;
            step.Note = "Force stopped. Resume continues from the CLI's checkpoint and repeats the work since it.";
            resumable = step;
        }
        else if (paused && exit == 3 && step.Kind is StepKind.Check or StepKind.Validate)
        {
            // A clean stop the operator asked for through the STOP file: resumable, nothing is lost.
            IsBusy = false;
            step.State = StepState.Stopped;
            step.Note = "Paused. Resume continues from the CLI's checkpoint.";
            resumable = step;
        }
        else if (exit != 0) Fail(step, exit, "");
        else if (final) { IsBusy = false; step.State = StepState.Succeeded; }
        RefreshRuns();
        NotifyCommands();
        return exit;
    }

    static string JournalName(StepKind kind) => kind switch
    {
        StepKind.Plan => "plan", StepKind.Check => "check", StepKind.Apply => "apply", _ => "validate",
    };

    void Fail(StepViewModel step, int? exit, string note)
    {
        IsBusy = false;
        step.ExitCode = exit;
        step.State = StepState.Failed;
        if (note.Length > 0 || step.Note.Length == 0) step.Note = note.Length > 0 ? note : $"The process exited {exit}. Its message is in the Log tab.";
        NotifyCommands();
    }

    public void ForceStop()
    {
        if (running is null) return;
        killRequested = true;
        running.Kill();
    }

    // NewRun leaves the run in the window, which may be unfinished: a stopped step, a failed apply, an
    // apply nobody validated. It then asks first (LeaveWarning), and ConfirmLeaveAsync does it. The
    // run's folder is never touched either way; it is listed under Runs and can be opened again.
    public void NewRun()
    {
        if (!CanNewRun) return;
        _ = RequestLeaveAsync(() => { StartFresh(); return Task.CompletedTask; });
    }

    // UseSpecFromExploreAsync is the hand-off from the "Copy permissions from…" tab: a fresh run on the
    // spec the copy-permissions flow made and the target the operator chose. It goes through the same
    // unfinished-run guard as New run, so an unfinished run is never dropped without asking. The run
    // tab is shown first so that the guard's question is visible; nothing starts by itself: the
    // operator still builds the plan, checks, confirms and applies there.
    public Task UseSpecFromExploreAsync(string spec, string target, bool checkNow = false)
    {
        if (!Idle) return Task.CompletedTask;
        SelectedTab = 1;
        return RequestLeaveAsync(() =>
        {
            StartFresh();
            SpecPath = spec;
            Root = target;
            NotifyCommands();
            return checkNow ? PlanAndCheckAsync() : Task.CompletedTask;
        });
    }

    // Builds the plan and, when that went well, runs the check: neither writes to the tree (a schema 3 check creates and removes one probe object).
    async Task PlanAndCheckAsync()
    {
        await BuildPlanAsync();
        if (Step(StepKind.Plan).State == StepState.Succeeded) await CheckAsync();
    }

    void StartFresh()
    {
        ResetRun();
        RefreshRuns();
        NotifyCommands();
    }

    void ResetRun()
    {
        folder = null;
        commands = null;
        resumable = null;
        checkPaths = validatePaths = null;
        foreach (var s in Steps) { s.State = StepState.Pending; s.ExitCode = null; s.Note = ""; s.Command = ""; }
        PlanReady = false;
        planInfo = null;
        ProbeFolder = "";
        ForceRootSaclProtected = false;
        ClearProbeAndTarget();
        CheckResult = null;
        Results.Clear();
        ConfirmText = "";
        PlanSummary = "";
        SpecSha256 = PlanSha256 = RunFolderPath = ValidateVerdict = "";
        InputError = "";
        Live.Begin(null, null, null);
    }
}

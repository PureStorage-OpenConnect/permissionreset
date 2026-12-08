using System.IO;
using System.Globalization;
using CommunityToolkit.Mvvm.Input;
using PermissionReset.Smb.Gui.Services;

namespace PermissionReset.Smb.Gui.ViewModels;

public enum PrimaryActionKind { None, BuildPlan, Check, Pause, Pausing, ForceStop, Resume, Review, Validate, NewRun }

// What the run header shows (G-1.1, Next 3): one primary action for the state the run is in, a stepper
// with a line per step, and the pause that asks the CLI for a clean stop. Everything here reads the
// state the step logic already keeps; it decides nothing about the tree.
public sealed partial class MainViewModel
{
    // pauseRequested is true from the moment the STOP file is written until the process ends.
    bool pauseRequested;

    public StepViewModel? RunningStep => Steps.FirstOrDefault(s => s.State == StepState.Running);
    public bool HasStarted => Steps.Any(s => s.State != StepState.Pending);

    // ----- pause -----

    // Pause is for `check` and `validate`, which stop cleanly through the STOP file in their state dir
    // and exit 3. An `apply` has no clean stop yet (open question 8), so it keeps Force stop only.
    public bool CanPause => running is not null && !pauseRequested && RunningStep is { Kind: StepKind.Check or StepKind.Validate };

    public void Pause()
    {
        if (!CanPause || RunningStep is not { } step) return;
        var dir = step.Kind == StepKind.Check ? checkPaths?.Dir : validatePaths?.Dir;
        if (dir is null) return;
        try { File.WriteAllText(Path.Combine(dir, "STOP"), ""); }
        catch (IOException e) { step.Note = $"Could not ask for a pause: {e.Message}"; return; }
        pauseRequested = true;
        step.Note = "Pausing: it finishes the object it is on, then stops. Resume continues from the checkpoint.";
        NotifyCommands();
    }

    // ----- the primary action -----

    public PrimaryActionKind PrimaryKind
    {
        get
        {
            if (RunningStep is { } r)
                return r.Kind is StepKind.Check or StepKind.Validate ? (pauseRequested ? PrimaryActionKind.Pausing : PrimaryActionKind.Pause) : PrimaryActionKind.ForceStop;
            if (CanResume) return PrimaryActionKind.Resume;
            if (!PlanReady) return CanBuildPlan ? PrimaryActionKind.BuildPlan : PrimaryActionKind.None;
            var check = Step(StepKind.Check);
            var apply = Step(StepKind.Apply);
            var validate = Step(StepKind.Validate);
            if (validate.State is StepState.Succeeded or StepState.Failed) return PrimaryActionKind.NewRun;
            if (apply.State != StepState.Pending) return CanValidate ? PrimaryActionKind.Validate : PrimaryActionKind.NewRun;
            if (check.State == StepState.Succeeded) return PrimaryActionKind.None;     // after a clean check the apply bar is the next action (7.9.1)
            return CanCheck ? PrimaryActionKind.Check : PrimaryActionKind.None;
        }
    }

    public string PrimaryLabel => PrimaryKind switch
    {
        PrimaryActionKind.BuildPlan => "Build plan",
        PrimaryActionKind.Check => "Run check",
        PrimaryActionKind.Pause => "Pause",
        PrimaryActionKind.Pausing => "Pausing…",
        PrimaryActionKind.ForceStop => "Force stop",
        PrimaryActionKind.Resume => "Resume",
        PrimaryActionKind.Review => "Review results",
        PrimaryActionKind.Validate => "Validate",
        PrimaryActionKind.NewRun => "New run",
        _ => "Nothing to do",
    };

    public bool CanRunPrimary => PrimaryKind is not (PrimaryActionKind.None or PrimaryActionKind.Pausing);
    public bool HasPrimary => PrimaryKind != PrimaryActionKind.None;

    async Task RunPrimaryAsync()
    {
        switch (PrimaryKind)
        {
            case PrimaryActionKind.BuildPlan: await BuildPlanAsync(); break;
            case PrimaryActionKind.Check: await CheckAsync(); break;
            case PrimaryActionKind.Pause: Pause(); break;
            case PrimaryActionKind.ForceStop: ForceStop(); break;
            case PrimaryActionKind.Resume: await ResumeAsync(); break;
            case PrimaryActionKind.Review: break;
            case PrimaryActionKind.Validate: await ValidateAsync(); break;
            case PrimaryActionKind.NewRun: NewRun(); break;
        }
    }

    public IAsyncRelayCommand PrimaryCommand { get; private set; } = null!;
    public IRelayCommand PauseCommand { get; private set; } = null!;
    public IRelayCommand<string> ShowResultsCommand { get; private set; } = null!;
    public IAsyncRelayCommand<ResultRecord> OpenInExploreCommand { get; private set; } = null!;

    void InitRunView()
    {
        PrimaryCommand = new AsyncRelayCommand(RunPrimaryAsync, () => CanRunPrimary);
        ShowResultsCommand = new RelayCommand<string>(ShowResults);
        OpenInExploreCommand = new AsyncRelayCommand<ResultRecord>(r => r is null ? Task.CompletedTask : OpenInExploreAsync(r));
        PauseCommand = new RelayCommand(Pause, () => CanPause);
    }

    // ----- results -----

    // The apply bar under the results: what Apply would write, and where.
    public string ApplyBarText => CheckResult is { } c ? string.Create(CultureInfo.InvariantCulture, $"Apply {c.Write:N0} writes to {Root.Trim()}") : "";

    // The bar shows under every tab as soon as a check has finished, so the confirmation is where the
    // operator is, not only on Results.
    public bool HasApplyBar => CheckResult is not null && !ApplyStarted;

    public bool HasCheckErrors => CheckResult is { Error: > 0 };
    public string ShowErrorsText => CheckResult is { Error: > 0 } c ? string.Create(CultureInfo.InvariantCulture, $"Show the {c.Error:N0} error{(c.Error == 1 ? "" : "s")}") : "";

    // A click on a tile, or on the link in the apply bar, opens Results filtered to that outcome.
    public void ShowResults(string? outcome)
    {
        SelectedTab = 2;
        if (outcome is { Length: > 0 }) Results.ShowOnly(outcome);
    }

    // The link back to Explore: the folder that holds the record, opened in the first tab.
    public async Task OpenInExploreAsync(ResultRecord record)
    {
        if (Explore is null) return;
        SelectedTab = 0;
        Explore.ShareRoot = record.IsDir ? record.Path : record.Folder;
        await Explore.LoadRootCommand.ExecuteAsync(null);
    }

    // ----- the header and the stepper -----

    public string RunName => RunFolderPath.Length == 0 ? "No run yet" : Path.GetFileName(RunFolderPath.TrimEnd('\\', '/'));
    public string RunTarget => Root.Trim().Length == 0 ? "" : Root.Trim();
    public string RunSources => SpecSha256.Length == 0 ? "" : $"Spec {SpecSha256[..Math.Min(12, SpecSha256.Length)]} · {WorkersText} workers";

    public string RunState
    {
        get
        {
            if (RunningStep is { } r) return PrimaryKind == PrimaryActionKind.Pausing ? "Pausing" : r.Kind == StepKind.Plan ? "Planning" : "Running";
            if (resumable is { } s) return s.Note.StartsWith("Paused") ? "Paused" : "Stopped";
            if (Step(StepKind.Validate).State == StepState.Succeeded) return "Done";
            if (Steps.Any(x => x.State == StepState.Failed)) return "Failed";
            return HasStarted ? "Ready" : "Not started";
        }
    }

    // One line of state per step, in plain words (Next 3).
    // "3 rules · valid": how many rules the plan has, from Core's Plan; plain "Valid" when the cards are not built.
    string PlanLine()
    {
        if (PlanCards is not { } cards) return "Valid";
        var n = cards.Rules.Count;
        return string.Create(CultureInfo.InvariantCulture, $"{n} {(n == 1 ? "rule" : "rules")} · valid");
    }

    void RefreshStepper()
    {
        string Line(StepKind kind) => kind switch
        {
            StepKind.Plan => Step(kind).State switch
            {
                StepState.Pending => "Not built",
                StepState.Running => "Building…",
                StepState.Succeeded => PlanLine(),
                _ => "Refused",
            },
            StepKind.Check => Step(kind).State switch
            {
                StepState.Pending => IsSaclPlan ? $"Writes only a temporary probe in {ProbeLocation}" : "Writes nothing",
                StepState.Running => IsSaclPlan ? $"Running · writes only a temporary probe in {ProbeLocation}" : "Running · writes nothing",
                StepState.Succeeded => CheckResult is { } c
                    ? string.Create(CultureInfo.InvariantCulture, $"{c.Write:N0} would write · {c.Error:N0} errors") : "Done",
                StepState.Stopped => "Paused",
                _ => "Did not finish",
            },
            StepKind.Apply => Step(kind).State switch
            {
                StepState.Pending => Step(StepKind.Check).State == StepState.Succeeded ? "Ready to review" : "After a clean check",
                StepState.Running => IsSaclPlan ? "Writing DACLs and audit entries" : "Writing DACLs",
                StepState.Succeeded => "Applied",
                StepState.Stopped => "Stopped",
                _ => "Failed",
            },
            _ => Step(kind).State switch
            {
                StepState.Pending => Step(StepKind.Apply).State == StepState.Succeeded ? "Next" : "Starts after apply",
                StepState.Running => IsSaclPlan ? $"Reading, and a temporary probe in {ProbeLocation}" : "Reading only",
                StepState.Succeeded => "Agrees with the plan",
                StepState.Stopped => "Paused",
                _ => validateDiffer > 0 ? string.Create(CultureInfo.InvariantCulture, $"{validateDiffer:N0} {(validateDiffer == 1 ? "object differs" : "objects differ")}") : "Differs",
            },
        };
        foreach (var s in Steps) s.Line = Line(s.Kind);
    }

    void NotifyRunView()
    {
        RefreshStepper();
        foreach (var n in new[] { nameof(RunningStep), nameof(HasStarted), nameof(CanPause), nameof(PrimaryKind), nameof(PrimaryLabel),
                     nameof(CanRunPrimary), nameof(HasPrimary), nameof(RunName), nameof(RunTarget), nameof(RunSources), nameof(RunState), nameof(ApplyBarText), nameof(HasApplyBar), nameof(HasCheckErrors), nameof(ShowErrorsText), nameof(InputsLine), nameof(PlanOneLine), nameof(ShowDetails) })
            OnPropertyChanged(n);
        PrimaryCommand?.NotifyCanExecuteChanged();
        PauseCommand?.NotifyCanExecuteChanged();
    }
}

// 7.9.1: the inputs as one line once the plan exists, the plan as one line with a link to the Plan tab, and when
// the details panel (Plan, Latest changes, Log, Commands) is shown.
public sealed partial class MainViewModel
{
    // Before the plan the inputs are a form; after it they are fixed and are this one line.
    public string InputsLine
    {
        get
        {
            var parts = new List<string>();
            if (Root.Trim().Length > 0) parts.Add($"Root {Root.Trim()}");
            if (SpecPath.Trim().Length > 0) parts.Add($"Spec {Path.GetFileName(SpecPath.Trim())}");
            parts.Add($"{WorkersText.Trim()} workers");
            if (IsSaclPlan)
            {
                if (ProbeFolder.Trim().Length > 0) parts.Add($"Probe folder {ProbeFolder.Trim()}");
                if (ForceRootSaclProtected) parts.Add("Root: block inherited audit entries");
            }
            return string.Join(" · ", parts);
        }
    }

    // "3 rules, a default, 2 excludes · access and audit entries"
    public string PlanOneLine
    {
        get
        {
            if (PlanCards is not { } c) return "";
            string N(int n, string one, string many) => string.Create(CultureInfo.InvariantCulture, $"{n} {(n == 1 ? one : many)}");
            var parts = new List<string> { N(c.Rules.Count, "rule", "rules"), "a default" };
            if (c.ExcludeCount > 0) parts.Add(N(c.ExcludeCount, "exclude", "excludes"));
            return string.Join(", ", parts) + (c.HasAuditRules ? " · access and audit entries" : " · access entries");
        }
    }

    public bool ShowDetails => HasStarted || PlanCards is not null;
}

using System.IO;
using System.Collections.ObjectModel;
using System.Globalization;
using System.Text.RegularExpressions;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using PermissionReset.Smb.Gui.Services;

namespace PermissionReset.Smb.Gui.ViewModels;

public enum StepKind { Plan, Check, Apply, Validate }

public enum StepState { Pending, Running, Succeeded, Failed, Stopped }

public sealed partial class StepViewModel(StepKind kind, int number, string title) : ObservableObject
{
    public StepKind Kind { get; } = kind;
    public int Number { get; } = number;
    public string Title { get; } = title;

    [ObservableProperty, NotifyPropertyChangedFor(nameof(StateLabel))] StepState state = StepState.Pending;
    // The stepper's one-line state ("Running · writes nothing"), kept by the run view.
    [ObservableProperty] string line = "";
    [ObservableProperty] int? exitCode;
    [ObservableProperty] string note = "";
    // The exact command the step started, or will start (Display of the CommandLine).
    [ObservableProperty] string command = "";

    public string StateLabel => State switch
    {
        StepState.Pending => "not run",
        StepState.Running => "running",
        StepState.Succeeded => "done",
        StepState.Failed => "failed",
        StepState.Stopped => "stopped",
        _ => "",
    };
}

// CheckResult is the check's final counts, read from the status.json the CLI wrote. The apply gate
// reads these; they are the CLI's numbers, not the console's.
public sealed record CheckResult(long Objects, long Ok, long Write, long Follows, long Keep, long Excluded, long Reparse, long Error)
{
    public static CheckResult From(RunStatus s) => new(s.Objects, s.Count("ok"), s.Count("write"), s.Count("follows"),
        s.Count("keep"), s.Count("excluded"), s.Count("reparse"), s.Count("error"));

    public string Text => string.Create(CultureInfo.InvariantCulture,
        $"{Objects:N0} objects checked: {Write:N0} need their own write, {Follows:N0} follow a parent's write, {Ok:N0} already right, " +
        $"{Keep:N0} kept, {Excluded:N0} excluded, {Reparse:N0} reparse points not followed, {Error:N0} errors.");
}

// MainViewModel is the whole console: one spec, one root, four steps in order:
//   build-spec --smb-plan  ->  check  ->  (confirm)  ->  apply  ->  check --validate
// It starts child processes and reads the files they write. It never writes an ACL, reads a
// descriptor, parses the spec, or decides an outcome (plan 3.1 rule 2): a gate here reads the CLI's
// own exit code and counts. Stopping is a force stop only; the next start of that step is
// --resume against the checkpoint the CLI keeps.
public sealed partial class MainViewModel : ObservableObject
{
    // The step logic is in MainViewModel.Steps.cs.
    readonly IProcessHost host;
    readonly ToolPaths tools;
    readonly Func<RunFolder> newRunFolder;
    readonly Func<ToolPaths, Task<string?>> cliVersion;
    readonly string guiVersion;
    readonly bool isElevated;
    readonly string identity;

    RunFolder? folder;
    CommandBuilder? commands;
    IRunningProcess? running;
    volatile bool killRequested;
    bool toolsChecked;
    StepViewModel? resumable;
    StepPaths? checkPaths, validatePaths;

    public MainViewModel(IProcessHost host, ToolPaths tools, Func<RunFolder> newRunFolder, bool isElevated, string identity,
        string guiVersion, Func<ToolPaths, Task<string?>> cliVersion, ExploreViewModel? explore = null, PrivilegeStatus? privilege = null)
    {
        Privilege = privilege ?? new PrivilegeStatus();
        explore?.UsePrivilege(Privilege);
        this.host = host;
        this.tools = tools;
        this.newRunFolder = newRunFolder;
        this.isElevated = isElevated;
        this.identity = identity;
        this.guiVersion = guiVersion;
        this.cliVersion = cliVersion;
        Explore = explore;
        explore?.SetHandoff(UseSpecFromExploreAsync);
        Steps = [new(StepKind.Plan, 1, "Plan"), new(StepKind.Check, 2, "Check"),
                 new(StepKind.Apply, 3, "Review and apply"), new(StepKind.Validate, 4, "Validate")];
        BuildPlanCommand = new AsyncRelayCommand(BuildPlanAsync, () => CanBuildPlan);
        CheckCommand = new AsyncRelayCommand(CheckAsync, () => CanCheck);
        ApplyCommand = new AsyncRelayCommand(ApplyAsync, () => CanApply);
        ValidateCommand = new AsyncRelayCommand(ValidateAsync, () => CanValidate);
        ResumeCommand = new AsyncRelayCommand(ResumeAsync, () => CanResume);
        ForceStopCommand = new RelayCommand(ForceStop, () => CanForceStop);
        NewRunCommand = new RelayCommand(NewRun, () => CanNewRun);
        OpenRunCommand = new AsyncRelayCommand(OpenRunAsync, () => CanOpenRun);
        RefreshRunsCommand = new RelayCommand(RefreshRuns);
        ToggleRunsCommand = new RelayCommand(ToggleRuns);
        ConfirmLeaveCommand = new AsyncRelayCommand(ConfirmLeaveAsync);
        StayCommand = new RelayCommand(StayHere);
        InitRunView();
    }

    public IAsyncRelayCommand OpenRunCommand { get; }
    public IRelayCommand RefreshRunsCommand { get; }
    public IRelayCommand ToggleRunsCommand { get; }
    public IAsyncRelayCommand ConfirmLeaveCommand { get; }
    public IRelayCommand StayCommand { get; }

    // The "Copy permissions from…" tab (null in tests that only drive the run console).
    public ExploreViewModel? Explore { get; }
    // 0 = Copy permissions from…, 1 = Run, 2 = Results.
    [ObservableProperty] int selectedTab;

    public ObservableCollection<StepViewModel> Steps { get; }
    public LiveRunViewModel Live { get; } = new();
    public ResultsViewModel Results { get; } = new();
    public ObservableCollection<string> Banners { get; } = [];

    public IAsyncRelayCommand BuildPlanCommand { get; }
    public IAsyncRelayCommand CheckCommand { get; }
    public IAsyncRelayCommand ApplyCommand { get; }
    public IAsyncRelayCommand ValidateCommand { get; }
    public IAsyncRelayCommand ResumeCommand { get; }
    public IRelayCommand ForceStopCommand { get; }
    public IRelayCommand NewRunCommand { get; }

    // How often a running step's files are read. A test sets it small.
    public TimeSpan PollInterval { get; set; } = TimeSpan.FromMilliseconds(500);
    // After a clean apply the fresh check --validate starts by itself: it only reads. A failed or
    // stopped apply never starts it by itself.
    public bool AutoValidateAfterApply { get; set; } = true;

    public string Identity => identity;
    public bool IsElevated => isElevated;
    public string ElevationText => isElevated ? "elevated" : "not elevated";

    [ObservableProperty, NotifyPropertyChangedFor(nameof(CanEditInputs))] string specPath = "";
    [ObservableProperty, NotifyPropertyChangedFor(nameof(CanEditInputs)), NotifyPropertyChangedFor(nameof(ConfirmationPhrase))] string root = "";
    [ObservableProperty] string workersText = "16";
    [ObservableProperty] string confirmText = "";
    [ObservableProperty] string planSummary = "";
    [ObservableProperty] string specSha256 = "";
    [ObservableProperty] string planSha256 = "";
    [ObservableProperty] string runFolderPath = "";
    [ObservableProperty] string inputError = "";
    [ObservableProperty] CheckResult? checkResult;
    [ObservableProperty] string validateVerdict = "";

    [ObservableProperty, NotifyPropertyChangedFor(nameof(CanEditInputs))] bool isBusy;
    [ObservableProperty, NotifyPropertyChangedFor(nameof(CanEditInputs))] bool planReady;

    partial void OnConfirmTextChanged(string value) { OnPropertyChanged(nameof(ApplyBlockedReason)); NotifyCommands(); }
    partial void OnCheckResultChanged(CheckResult? value) { OnPropertyChanged(nameof(ApplyBlockedReason)); NotifyCommands(); }

    public StepViewModel Step(StepKind kind) => Steps[(int)kind];

    // Inputs are fixed once a plan exists: the check, the confirmation and the apply must all be
    // about the plan and root the operator saw. New run starts over.
    public bool CanEditInputs => !IsBusy && !PlanReady;
    public bool HasRunningProcess => running is not null;
    public string ConfirmationPhrase => string.IsNullOrWhiteSpace(Root) ? "" : CommandBuilder.ConfirmationPhrase(Root);

    // ToolsOk is false when a tool is missing or the CLI's version differs from the console's, in
    // which case nothing starts (plan 10, "CLI not found or wrong version").
    public bool ToolsOk { get; private set; }

    public async Task InitializeAsync()
    {
        Banners.Clear();
        ToolsOk = false;
        var missing = tools.Missing();
        foreach (var m in missing) Banners.Add(m);
        if (missing.Count == 0)
        {
            var v = await cliVersion(tools);
            var m = v is null ? null : Regex.Match(v, @"^permissionreset-smb (\d+\.\d+\.\d+)");
            if (m is null || !m.Success) Banners.Add($"{ToolPaths.CliName} did not report its version; it cannot be used with this console.");
            else if (m.Groups[1].Value != guiVersion)
                Banners.Add($"{ToolPaths.CliName} is version {m.Groups[1].Value} but this console is {guiVersion}. Use the two from the same release.");
            else ToolsOk = true;
        }
        if (!isElevated)
            Banners.Add("This console is not elevated. The CLI needs SeBackupPrivilege and SeSecurityPrivilege, which a standard token does not hold; runs will fail until it is restarted as administrator.");
        if (ToolsOk) await Privilege.RefreshAsync();
        toolsChecked = true;
        RefreshRuns();
        NotifyCommands();
    }

    // ----- gates -----

    bool Idle => !IsBusy;
    public bool CanBuildPlan => Idle && toolsChecked && ToolsOk && !PlanReady;
    public bool CanCheck => Idle && ToolsOk && PlanReady && Step(StepKind.Check).State != StepState.Stopped;
    public bool CanValidate => Idle && ToolsOk && PlanReady && Step(StepKind.Apply).State is StepState.Succeeded or StepState.Failed or StepState.Stopped
        && Step(StepKind.Validate).State != StepState.Stopped;
    public bool CanApply => Idle && ApplyBlockedReason.Length == 0;
    public bool CanResume => Idle && ToolsOk && resumable is not null;
    public bool CanForceStop => running is not null;
    public bool CanNewRun => Idle && (folder is not null || PlanReady || Step(StepKind.Plan).State != StepState.Pending);

    // ApplyBlockedReason is empty only when an apply may start: the plan is built, the last check
    // ran to the end with exit 0 and no errors, it found something to write, an apply is not
    // already half done, and the operator typed the name of the root.
    public string ApplyBlockedReason
    {
        get
        {
            var check = Step(StepKind.Check);
            var apply = Step(StepKind.Apply);
            if (!ToolsOk || !PlanReady) return "Build the plan first.";
            if (check.State != StepState.Succeeded || CheckResult is null) return "Run the check first. Apply is offered only after a check that finished with exit 0.";
            if (CheckResult.Error > 0) return $"The check recorded {CheckResult.Error:N0} error(s). Fix their cause and run the check again.";
            if (CheckResult.Write == 0) return "Nothing to write: every object is already right or follows a parent's write.";
            if (apply.State is StepState.Succeeded) return "The apply finished. Run the validation, or start a new run.";
            if (apply.State is StepState.Failed or StepState.Stopped) return "The apply did not finish. Resume it, or start a new run.";
            if (SaclBlockedReason() is { Length: > 0 } saclReason) return saclReason;
            var phrase = ConfirmationPhrase;
            if (!string.Equals(ConfirmText.Trim(), phrase, StringComparison.OrdinalIgnoreCase))
                return $"Type \"{phrase}\" to confirm that you are writing to it.";
            return "";
        }
    }

    void NotifyCommands()
    {
        OnPropertyChanged(nameof(CanBuildPlan));
        OnPropertyChanged(nameof(CanCheck));
        OnPropertyChanged(nameof(CanApply));
        OnPropertyChanged(nameof(CanValidate));
        OnPropertyChanged(nameof(CanResume));
        OnPropertyChanged(nameof(CanForceStop));
        OnPropertyChanged(nameof(CanNewRun));
        OnPropertyChanged(nameof(CanOpenRun));
        OnPropertyChanged(nameof(ApplyBlockedReason));
        OnPropertyChanged(nameof(HasRunningProcess));
        NotifyRunView();
        NotifySacl();
        BuildPlanCommand.NotifyCanExecuteChanged();
        CheckCommand.NotifyCanExecuteChanged();
        ApplyCommand.NotifyCanExecuteChanged();
        ValidateCommand.NotifyCanExecuteChanged();
        ResumeCommand.NotifyCanExecuteChanged();
        ForceStopCommand.NotifyCanExecuteChanged();
        NewRunCommand.NotifyCanExecuteChanged();
        OpenRunCommand.NotifyCanExecuteChanged();
    }
}


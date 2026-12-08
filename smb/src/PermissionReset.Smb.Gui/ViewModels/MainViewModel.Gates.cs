using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using PermissionReset.Smb.Gui.Services;

namespace PermissionReset.Smb.Gui.ViewModels;

// Which control an open gate row carries (plan 7.9.2). None: the row is a fact the CLI wrote.
public enum GateControl { None, Target, Order, Root }

// One gate of the apply: a key and a value, whether it is done, and the reason it gives when it is not.
// The reason is the text ApplyBlockedReason has always given for this gate.
public sealed record GateRow(string Key, string Value, bool Done, string Reason, GateControl Control = GateControl.None)
{
    public bool HasTarget => Control == GateControl.Target;
    public bool HasOrder => Control == GateControl.Order;
    public bool HasRoot => Control == GateControl.Root;
    // An open row with no control of its own says what to do about it.
    public string Hint => Control == GateControl.None ? Reason : "";
    // The word the summary line uses for a done gate.
    public string Short => Key switch { "Writes found" => "writes", "Audit-safe write" => "audit-safe", _ => Key.ToLowerInvariant() == "nfs order" ? "NFS order" : Key.ToLowerInvariant() };
}

// G-1.2, 7.9.2: the apply checklist. Every gate is one row, all at once. ApplyBlockedReason is the first row
// that is not done, so it stays the one source of truth for CanApply, and the order of the tests cannot hide
// a later one: the checklist shows them all. The rows read facts the CLI wrote and the operator's own answers;
// nothing here is new and nothing writes.
public sealed partial class MainViewModel
{
    // Open by default once a check has finished: the operator sees what is left without asking.
    [ObservableProperty] bool checklistOpen = true;

    IRelayCommand? toggleChecklist;
    public IRelayCommand ToggleChecklistCommand => toggleChecklist ??= new RelayCommand(() => ChecklistOpen = !ChecklistOpen);

    public IReadOnlyList<GateRow> ApplyGates
    {
        get
        {
            var check = Step(StepKind.Check);
            var apply = Step(StepKind.Apply);
            var rows = new List<GateRow>();

            var checkDone = ToolsOk && PlanReady && check.State == StepState.Succeeded && CheckResult is not null;
            rows.Add(new GateRow("Check", checkDone ? "Finished, exit 0" : "Not finished", checkDone,
                !ToolsOk || !PlanReady ? "Build the plan first." : "Run the check first. Apply is offered only after a check that finished with exit 0."));

            var errors = CheckResult?.Error ?? 0;
            rows.Add(new GateRow("Errors", CheckResult is null ? "Not known yet" : errors == 0 ? "None" : $"{errors:N0}", CheckResult is not null && errors == 0,
                $"The check recorded {errors:N0} error(s). Fix their cause and run the check again."));

            var writes = CheckResult?.Write ?? 0;
            rows.Add(new GateRow("Writes found", CheckResult is null ? "Not known yet" : $"{writes:N0}", CheckResult is not null && writes > 0,
                "Nothing to write: every object is already right or follows a parent's write."));

            if (IsSaclPlan)
            {
                rows.Add(new GateRow("Audit-safe write", ProbeKind == ProbeKind.Proven ? "Proven by this check" : "Not proven", ProbeKind == ProbeKind.Proven,
                    "The audit bypass was not proven on this target. Fix the cause and run the check again."));

                var target = EffectiveTarget;
                var blade = target == TargetReading.FlashBlade;
                var targetDone = target is not null && (!blade || AcceptNotQualified);
                rows.Add(new GateRow("Target type", target is null ? "Not chosen" : Label(target), targetDone,
                    target is null ? "Choose what this target is: FlashArray or FlashBlade." : "Tick that you accept SACL writes on FlashBlade are not qualified.", GateControl.Target));

                rows.Add(new GateRow("NFS order", OrderAcknowledged ? "Confirmed" : "Not confirmed", OrderAcknowledged,
                    "Confirm that no NFS permission reset runs on this tree after this.", GateControl.Order));
            }

            var phrase = ConfirmationPhrase;
            var rootDone = string.Equals(ConfirmText.Trim(), phrase, StringComparison.OrdinalIgnoreCase);
            rows.Add(new GateRow("Root name", rootDone ? phrase : "Not typed", rootDone, $"Type \"{phrase}\" to confirm that you are writing to it.", GateControl.Root));
            return rows;
        }
    }

    // The apply is the button, not a row. Once it has started (finished, failed or stopped), a second start is refused,
    // and the next action is the validation, or the resume: the checklist is gone.
    public bool ApplyStarted => Step(StepKind.Apply).State is StepState.Succeeded or StepState.Failed or StepState.Stopped;

    public int GatesDone => ApplyGates.Count(r => r.Done);
    public int GatesTotal => ApplyGates.Count;
    public int GatesLeft => GatesTotal - GatesDone;

    public string ChecklistTitle => $"Before apply · {GatesDone} of {GatesTotal} done";
    public string ApplyButtonText => GatesLeft == 0 ? "Apply…" : $"Apply ({GatesLeft} left)";
    public string ChecklistToggleText => ChecklistOpen ? "Hide checklist" : "Show checklist";
    public bool ShowChecklist => HasApplyBar && ChecklistOpen && !IsBusy && !ApplyStarted;
    public bool ChecklistClosed => HasApplyBar && !ShowChecklist;
    // The bar repeats the first open gate only when the checklist, which lists it, is closed.
    public string BarReason => ShowChecklist ? "" : ApplyBlockedReason;

    // 7.9.2: a done gate is a word in one summary line, an open gate is a full row.
    public IReadOnlyList<GateRow> OpenGates => ApplyGates.Where(g => !g.Done).ToList();
    public string DoneSummary
    {
        get
        {
            var done = ApplyGates.Where(g => g.Done).Select(g => g.Short).ToList();
            return done.Count == 0 ? "" : $"{done.Count} done: {string.Join(", ", done)}";
        }
    }
    public bool HasDoneSummary => DoneSummary.Length > 0;

    // The checklist closes while a step runs and after the apply, and opens again only when an open gate needs the
    // operator (a choice or a tick or the root name); the operator can still toggle it by hand.
    bool wasQuiet = true;
    void AutoChecklist()
    {
        var quiet = !IsBusy && !ApplyStarted;
        if (!quiet) ChecklistOpen = false;
        else if (!wasQuiet) ChecklistOpen = ApplyGates.Any(g => !g.Done && g.Control != GateControl.None);
        wasQuiet = quiet;
    }

    partial void OnChecklistOpenChanged(bool value)
    {
        OnPropertyChanged(nameof(ChecklistToggleText));
        OnPropertyChanged(nameof(ShowChecklist));
        OnPropertyChanged(nameof(ChecklistClosed));
        OnPropertyChanged(nameof(BarReason));
    }

    void NotifyGates()
    {
        foreach (var n in new[] { nameof(ApplyGates), nameof(GatesDone), nameof(GatesTotal), nameof(GatesLeft), nameof(ChecklistTitle),
                     nameof(ApplyButtonText), nameof(ShowChecklist), nameof(ChecklistClosed), nameof(BarReason), nameof(OpenGates), nameof(DoneSummary), nameof(HasDoneSummary), nameof(ApplyStarted) })
            OnPropertyChanged(n);
        AutoChecklist();
    }
}

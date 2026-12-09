using System.Globalization;
using System.IO;
using CommunityToolkit.Mvvm.ComponentModel;
using PermissionReset.Smb.Gui.Services;

namespace PermissionReset.Smb.Gui.ViewModels;

public enum ProbeKind { NotProven, Proven, Failed }

// G-2, the SACL console (docs/plan-smb-gui.md, 7.8). Everything here is a fact the CLI wrote (the privilege
// lines, the probe and target in status.json) or a choice the operator makes and the run records. The console
// still decides nothing about the tree: a gate reads the CLI's own record, and the write path is untouched.
public sealed partial class MainViewModel
{
    // What plan.json said about itself when the plan was built.
    PlanInfo? planInfo;

    // The privilege chip: always shown, read at start and before each run.
    public PrivilegeStatus Privilege { get; }

    // A schema 3 plan has `sacl:` rules. Only then do the Probe folder, the root choice, the target card and
    // the order tick appear, and only then is the privilege a reason to refuse a check.
    public bool IsSaclPlan => PlanReady && planInfo?.HasSacl == true;

    // What the built plan will do, one card per rule, from Core's Plan. Shown from plan-ready on, before any check.
    public PlanPreview? PlanCards => PlanReady ? planInfo?.Preview : null;

    [ObservableProperty] string probeFolder = "";
    [ObservableProperty] bool forceRootSaclProtected;

    // The probe's folder and the root choice are settled before the first check and fixed after it: the check
    // proves the audit-safe write in that folder, and the apply must be about what was proven.
    public bool CanEditSaclOptions => IsSaclPlan && !IsBusy && Step(StepKind.Check).State == StepState.Pending;

    // Where the probe will be made: the Probe folder, or ROOT when it is empty.
    public string ProbeLocation => ProbeFolder.Trim().Length > 0 ? ProbeFolder.Trim() : Root.Trim();

    partial void OnProbeFolderChanged(string value) { OnPropertyChanged(nameof(ProbeLocation)); RefreshPreviews(); NotifyCommands(); }
    partial void OnForceRootSaclProtectedChanged(bool value) { OnPropertyChanged(nameof(ApplyBarNotes)); RefreshPreviews(); NotifyCommands(); }

    // ----- the probe chip (3) -----

    ProbeResult? probe;                 // from the latest check's status.json, and from nothing else
    string probeFailure = "";           // a check that failed before the CLI wrote a probe record: what the CLI said
    string probeSource = "";            // the check that wrote it

    public ProbeKind ProbeKind => probe is { Passed: true } ? ProbeKind.Proven
        : probe is not null || probeFailure.Length > 0 ? ProbeKind.Failed : ProbeKind.NotProven;

    public string ProbeText => ProbeKind switch
    {
        ProbeKind.Proven => "Audit-safe write: proven",
        ProbeKind.Failed => $"Audit-safe write: failed. {(probe is { Detail.Length: > 0 } ? probe.Detail : probeFailure)}".TrimEnd(),
        _ => "Audit-safe write: not proven",
    };

    public string ProbeTooltip => ProbeKind switch
    {
        ProbeKind.Proven => $"{probe!.Detail} Probe made in {(probe.Location.Length > 0 ? probe.Location : ProbeLocation)}, by the CLI's {probeSource} of {RunName}.".Trim(),
        ProbeKind.Failed => probe is not null ? $"The CLI's probe in {probe.Location} did not pass." : "The check ended before the CLI wrote a probe result.",
        _ => "No check of this plan on this root has finished. The console says proven only from the CLI's own probe record.",
    };

    void ClearProbeAndTarget()
    {
        probe = null; probeFailure = ""; probeSource = "";
        Target = null;
        AcceptNotQualified = false;
        OrderAcknowledged = false;
        TargetChoice = "";
    }

    // After a check ended: read what the CLI wrote into its status.json. A schema 2 plan has neither.
    void ReadProbeAndTarget(string stateDir, StepViewModel check, string log)
    {
        if (!IsSaclPlan) return;
        var s = RunStatus.Read(stateDir);
        probe = s?.Probe;
        Target = s?.Target;
        probeSource = Path.GetFileName(stateDir);
        probeFailure = probe is null && check.State == StepState.Failed ? (LogReason.Last(log) is { Length: > 0 } said ? said : "The check did not finish.") : "";
        WriteMeta();
    }

    // ----- the target (5) -----

    [ObservableProperty] TargetReading? target;
    // The operator's own answer, when the CLI could not tell or the operator knows it is wrong: "", flasharray, flashblade.
    [ObservableProperty] string targetChoice = "";
    [ObservableProperty] bool acceptNotQualified;
    [ObservableProperty] bool orderAcknowledged;

    partial void OnTargetChanged(TargetReading? value) => NotifyCommands();
    partial void OnTargetChoiceChanged(string value) { OnPropertyChanged(nameof(TargetIsFlashArray)); OnPropertyChanged(nameof(TargetIsFlashBlade)); NotifyCommands(); }
    partial void OnAcceptNotQualifiedChanged(bool value) => NotifyCommands();
    partial void OnOrderAcknowledgedChanged(bool value) => NotifyCommands();

    public bool TargetIsFlashArray
    {
        get => TargetChoice == TargetReading.FlashArray;
        set { if (value) TargetChoice = TargetReading.FlashArray; }
    }

    public bool TargetIsFlashBlade
    {
        get => TargetChoice == TargetReading.FlashBlade;
        set { if (value) TargetChoice = TargetReading.FlashBlade; }
    }

    // The operator's choice wins; else a FlashArray or FlashBlade reading; an unknown or missing one is no answer.
    public string? EffectiveTarget => TargetChoice.Length > 0 ? TargetChoice
        : Target is { Array: TargetReading.FlashArray or TargetReading.FlashBlade } t ? t.Array : null;

    public bool HasSaclGate => IsSaclPlan && CheckResult is not null;
    public bool TargetNeedsChoice => HasSaclGate && EffectiveTarget is null;
    public bool ShowFlashBladeWarning => HasSaclGate && EffectiveTarget == TargetReading.FlashBlade;

    public string TargetReadingText => Target switch
    {
        null => "The CLI gave no reading of the target.",
        { Array: TargetReading.FlashArray } t => $"The CLI reads this target as a FlashArray ({t.Basis}). This is a hint, not proof.",
        { Array: TargetReading.FlashBlade } t => $"The CLI reads this target as a FlashBlade ({t.Basis}). This is a hint, not proof.",
        var t => $"The CLI could not recognize this target as a FlashArray or a FlashBlade ({t.Basis}).",
    };

    // 7.9.3: the reading as key and value pairs. "A hint, not proof" is the key's tooltip, not a sentence on the screen.
    public string TargetReadingValue => Target switch
    {
        null => "No reading given",
        { Array: TargetReading.FlashArray } => "FlashArray",
        { Array: TargetReading.FlashBlade } => "FlashBlade",
        _ => "Not recognized",
    };
    public string TargetBasisValue => Target is { Basis.Length: > 0 } t ? t.Basis : "None given";
    public string TargetReadingHint => "This is the CLI's hint from the target, not proof. Choose what the target is.";

    public string TargetChoiceNote => TargetChoice.Length == 0 ? ""
        : Target is null || Target.Array != TargetChoice
            ? $"You chose {Label(TargetChoice)}; the CLI's reading was {(Target is null ? "not given" : Label(Target.Array))}. Both are recorded with the run."
            : $"You chose {Label(TargetChoice)}, as the CLI read it.";

    static string Label(string array) => array switch
    {
        TargetReading.FlashArray => "FlashArray",
        TargetReading.FlashBlade => "FlashBlade",
        _ => "unknown",
    };

    public const string FlashBladeWarning = "SACL writes on FlashBlade SMB are not qualified. Do not run this on data you cannot restore.";

    // What the confirmation repeats when the operator chose it (plan 7.8, 1).
    public string ApplyBarNotes => ForceRootSaclProtected && IsSaclPlan ? "The root's audit entries are forced to protected." : "";

    // ----- the gate (3, 5, 6) -----

    // The audit gates of a schema 3 apply (the probe record, the target, the order tick) are rows of the
    // checklist in MainViewModel.Gates.cs, which ApplyBlockedReason reads.

    public const string OrderRuleDone = "A later NFS acl: run on this tree removes these audit entries; run this pass again afterwards.";

    // ----- options a schema 3 command carries -----

    // The flags of a schema 3 run, with the next evidence directory (the CLI wants a new one for every process
    // that writes evidence). ahead counts the processes of earlier steps that have not started, for the preview line.
    SaclOptions? SaclFor(bool peek = false, int ahead = 0)
    {
        if (!IsSaclPlan || folder is null) return null;
        var evidence = peek
            ? Path.Combine(folder.Path, $"evidence-{ahead + 1}")
            : folder.NextEvidence();
        return new SaclOptions(ProbeFolder.Trim().Length > 0 ? ProbeFolder.Trim() : null, ForceRootSaclProtected, evidence);
    }

    // The previews of the steps that have not run: the evidence directories they will use, in order.
    SaclOptions? SaclPreview(StepKind kind)
    {
        if (!IsSaclPlan || folder is null) return null;
        var ahead = Steps.Where(s => s.Kind is StepKind.Check or StepKind.Apply or StepKind.Validate && (int)s.Kind < (int)kind && s.State == StepState.Pending).Count();
        var started = folder.PeekEvidence();     // the next one the folder will hand out
        var n = int.Parse(Path.GetFileName(started)["evidence-".Length..], CultureInfo.InvariantCulture);
        return new SaclOptions(ProbeFolder.Trim().Length > 0 ? ProbeFolder.Trim() : null, ForceRootSaclProtected,
            Path.Combine(folder.Path, $"evidence-{n + ahead}"));
    }

    // Reads the privilege again before a run, and refuses a schema 3 plan when SeSecurityPrivilege is not enabled.
    // A plan with no sacl: rule is never blocked by it. Returns true when the step may start.
    async Task<bool> PrivilegeAllowsAsync(StepViewModel step)
    {
        await Privilege.RefreshAsync();
        if (!IsSaclPlan || !Privilege.ShouldRefuse) return true;
        Fail(step, null, PrivilegeStatus.RefusalMessage);
        return false;
    }

    // ----- the Done sentence (6) -----

    void NoteOrderRule(StepViewModel apply)
    {
        if (IsSaclPlan) apply.Note = $"{apply.Note} {OrderRuleDone}".Trim();
    }

    void NotifySacl()
    {
        foreach (var n in new[] { nameof(IsSaclPlan), nameof(CanEditSaclOptions), nameof(ProbeLocation), nameof(ProbeKind), nameof(ProbeText), nameof(ProbeTooltip),
                     nameof(EffectiveTarget), nameof(HasSaclGate), nameof(TargetNeedsChoice), nameof(ShowFlashBladeWarning), nameof(TargetReadingText), nameof(TargetReadingValue), nameof(TargetBasisValue),
                     nameof(TargetChoiceNote), nameof(ApplyBarNotes), nameof(PlanCards), nameof(InputsLine), nameof(PlanOneLine), nameof(ShowDetails) })
            OnPropertyChanged(n);
    }
}

using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using PermissionReset.Smb.Core;
using TargetReading = PermissionReset.Smb.Gui.Services.TargetReading;
using PermissionReset.Smb.Gui.Services;
using PermissionReset.Smb.Gui.ViewModels;

namespace PermissionReset.Smb.Gui.Tests;

// G-2, the SACL console (docs/plan-smb-gui.md, 7.8), with a fake CLI. Nothing here reads a token, an array or
// a share: it proves the console asks the CLI, reads the files the CLI wrote, starts the right commands and
// opens the apply only when the CLI's own records and the operator's choices say so.

static class G2
{
    public static PrivilegeReading Both(bool security = true, bool backup = true, string error = "") => new(
        [new PrivilegeLine("SeBackupPrivilege", backup, backup, ""), new PrivilegeLine("SeSecurityPrivilege", security, security, security ? "" : error)], "");

    public static PrivilegeStatus Status(PrivilegeReading reading) => new(() => Task.FromResult(reading));
}

public class PrivilegeTests
{
    [Fact]
    public void BothEnabled_ReadsTwoBooleansPerLine()
    {
        var r = PrivilegeReading.Parse("{\"privilege\":\"SeBackupPrivilege\",\"held\":true,\"enabled\":true}\n{\"privilege\":\"SeSecurityPrivilege\",\"held\":true,\"enabled\":true}\n");
        Assert.True(r.SecurityEnabled);
        Assert.True(r.BackupEnabled);
        Assert.True(r.Read);
    }

    [Fact]
    public void ALineTheCliMarksNotEnabled_IsNotEnabled_AndKeepsItsError()
    {
        var r = PrivilegeReading.Parse("{\"privilege\":\"SeBackupPrivilege\",\"held\":true,\"enabled\":true}\n" +
            "{\"privilege\":\"SeSecurityPrivilege\",\"held\":false,\"enabled\":false,\"error\":\"not all privileges are assigned\"}\n");
        Assert.False(r.SecurityEnabled);
        Assert.Equal("not all privileges are assigned", r.SecurityError);
    }

    [Fact]
    public void GarbageIsIgnored_AndNoLinesIsNotRead()
    {
        var r = PrivilegeReading.Parse("not json\n{\"x\":1}\n");
        Assert.False(r.Read);
        Assert.False(r.SecurityEnabled);
    }

    [Fact]
    public async Task TheReaderRunsThePrivilegesCommand_AndKeepsTheLinesOfAnExitOne()
    {
        var runner = new FakeRunner
        {
            Script = _ => new ToolResult(1, "{\"privilege\":\"SeBackupPrivilege\",\"held\":true,\"enabled\":true}\n{\"privilege\":\"SeSecurityPrivilege\",\"held\":false,\"enabled\":false}\n", ""),
        };
        var r = await PrivilegeReader.ReadAsync(runner, new ToolPaths("C:\\t\\permissionreset-smb.exe", "C:\\t\\build-spec.exe"));
        Assert.Equal(["privileges"], runner.Calls.Single().Args);
        Assert.True(r.Read);
        Assert.False(r.SecurityEnabled);
    }

    [Fact]
    public async Task TheReaderThatCannotAsk_SaysSo()
    {
        var runner = new FakeRunner { Script = _ => new ToolResult(2, "", "privileges: takes no argument") };
        var r = await PrivilegeReader.ReadAsync(runner, new ToolPaths("C:\\t\\permissionreset-smb.exe", "C:\\t\\build-spec.exe"));
        Assert.False(r.Read);
        Assert.Contains("takes no argument", r.Problem);
    }

    [Fact]
    public async Task TheChip_SaysAvailable_NotAvailable_OrNotRead()
    {
        var s = G2.Status(G2.Both());
        Assert.Contains("not read yet", s.Text);
        await s.RefreshAsync();
        Assert.Equal("Audit privilege: on", s.Text);
        Assert.False(s.ShouldRefuse);

        var no = G2.Status(G2.Both(security: false, error: "token lacks it"));
        await no.RefreshAsync();
        Assert.Equal("Audit privilege: off", no.Text);
        Assert.Contains("token lacks it", no.Tooltip);
        Assert.True(no.ShouldRefuse);

        var unread = G2.Status(PrivilegeReading.Unread("no CLI"));
        await unread.RefreshAsync();
        Assert.Contains("could not be read", unread.Text);
        Assert.True(unread.ShouldRefuse);          // nothing proves it, so a schema 3 check is not started on a guess
    }

    [Fact]
    public async Task AConsoleStartedWithNoReader_RefusesNothing()
    {
        var s = new PrivilegeStatus();
        await s.RefreshAsync();
        Assert.False(s.ShouldRefuse);
    }
}

public class PlanGateTests : TempDirTests
{
    static PlanRule Rule(string label, string owner = "", string group = "") =>
        new(label, new PlanMatch("", ""), true, false, true, false, false, owner, group, [], []);

    string PlanFile(PlanRule def, params PlanRule[] rules)
    {
        var plan = new Plan(3, "spec.yaml", "nfsv4", new PlanExclude([], [], []), def, rules);
        var f = Path.Combine(Temp, Guid.NewGuid().ToString("N") + ".json");
        File.WriteAllText(f, JsonSerializer.Serialize(plan));
        return f;
    }

    [Fact]
    public void ARuleThatSetsAnOwner_IsRefusedWithTheRuleNamed()
    {
        var f = PlanFile(Rule("default"), Rule("rule[0]"), Rule("rule[1]", owner: "alice"));
        var info = PlanInfo.Read(f);
        Assert.Equal(3, info.Schema);
        Assert.Contains("rule[1]", info.Refusal);
        Assert.Contains("owner or a group", info.Refusal);
    }

    [Fact]
    public void ADefaultThatSetsAGroup_IsRefused()
    {
        var info = PlanInfo.Read(PlanFile(Rule("default", group: "staff")));
        Assert.Contains("default", info.Refusal);
    }

    [Fact]
    public void APlanWithNoOwnerOrGroup_RunsOnSchemaThree()
    {
        var info = PlanInfo.Read(PlanFile(Rule("default"), Rule("rule[0]")));
        Assert.Null(info.Refusal);
        Assert.True(info.HasSacl);
    }

    [Fact]
    public void APlanThatCannotBeLoaded_SaysNothingOfItsOwn()
    {
        // The fake plans of the other tests are not full plans: the plan command gives that message, not the console.
        var f = Path.Combine(Temp, "p.json");
        File.WriteAllText(f, "{\"schema\":3,\"rules\":[]}");
        Assert.Null(PlanInfo.Read(f).Refusal);
    }
}

public class SaclRunTests
{
    static Task<Rig> Sacl(PrivilegeReading? p = null, Action<FakeCli>? tune = null) => SaclRig(p, tune).ReadyAsync();

    static Rig SaclRig(PrivilegeReading? p = null, Action<FakeCli>? tune = null)
    {
        var rig = new Rig("3", privilege: G2.Status(p ?? G2.Both()));
        tune?.Invoke(rig.Cli);
        return rig;
    }

    static async Task<Rig> Checked(PrivilegeReading? p = null, Action<FakeCli>? tune = null)
    {
        var rig = await Sacl(p, tune);
        await rig.Vm.BuildPlanAsync();
        await rig.Vm.CheckAsync();
        return rig;
    }

    // ----- the chip, and where the refusal is (2) -----

    [Fact]
    public async Task TheChipIsReadAtStart_AndShowsOnADaclOnlyConsoleToo()
    {
        using var rig = await new Rig(privilege: G2.Status(G2.Both())).ReadyAsync();
        Assert.Equal("Audit privilege: on", rig.Vm.Privilege.Text);
    }

    [Fact]
    public async Task BuildPlan_IsNeverBlockedByThePrivilege_ButCheckOnASchemaThreePlanIs()
    {
        using var rig = await Sacl(G2.Both(security: false));
        Assert.Contains("off", rig.Vm.Privilege.Text);
        await rig.Vm.BuildPlanAsync();
        Assert.True(rig.Vm.PlanReady);                                   // building touches nothing
        await rig.Vm.CheckAsync();
        var step = rig.Vm.Step(StepKind.Check);
        Assert.Equal(StepState.Failed, step.State);
        Assert.Equal(PrivilegeStatus.RefusalMessage, step.Note);
        Assert.Contains("SeSecurityPrivilege", step.Note);
        Assert.DoesNotContain("permissionreset-smb check", rig.Host.Names);   // nothing was started
        Assert.False(rig.Vm.IsBusy);
    }

    [Fact]
    public async Task TheCheckIsAllowedOnceThePrivilegeIsThere()
    {
        var reading = G2.Both(security: false);
        var status = new PrivilegeStatus(() => Task.FromResult(reading));
        using var rig = new Rig("3", privilege: status);
        await rig.ReadyAsync();
        await rig.Vm.BuildPlanAsync();
        await rig.Vm.CheckAsync();
        Assert.Equal(StepState.Failed, rig.Vm.Step(StepKind.Check).State);
        reading = G2.Both();                                              // the operator fixed it; it is read again before the run
        await rig.Vm.CheckAsync();
        Assert.Equal(StepState.Succeeded, rig.Vm.Step(StepKind.Check).State);
    }

    [Fact]
    public async Task ADaclOnlyPlan_IsNeverBlockedByThePrivilege()
    {
        using var rig = new Rig("2", privilege: G2.Status(G2.Both(security: false)));
        await rig.ReadyAsync();
        await rig.Vm.BuildPlanAsync();
        await rig.Vm.CheckAsync();
        Assert.Equal(StepState.Succeeded, rig.Vm.Step(StepKind.Check).State);
        Assert.False(rig.Vm.IsSaclPlan);
        var check = rig.Host.Calls.Single(c => c.Name == "permissionreset-smb check").Command.Args;
        Assert.DoesNotContain("--probe-dir", check);
        Assert.DoesNotContain("--evidence-dir", check);
        Assert.DoesNotContain("--root-sacl-protected", check);
    }

    // ----- the flags (1, 3) -----

    [Fact]
    public async Task AnEmptyProbeFolderPassesNoProbeDir_AndEvidenceIsAlwaysThere()
    {
        using var rig = await Checked();
        var args = rig.Host.Calls.Single(c => c.Name == "permissionreset-smb check").Command.Args;
        Assert.DoesNotContain("--probe-dir", args);
        Assert.DoesNotContain("--root-sacl-protected", args);
        Assert.Equal(Path.Combine(rig.Vm.RunFolderPath, "evidence-1"), args[args.ToList().IndexOf("--evidence-dir") + 1]);
        // Options go before PLAN.json ROOT, as the CLI's parser needs.
        Assert.True(args.ToList().IndexOf("--evidence-dir") < args.Count - 2);
    }

    [Fact]
    public async Task AProbeFolderIsPassed_AndNamedOnTheStepLine()
    {
        using var rig = await Sacl();
        await rig.Vm.BuildPlanAsync();
        rig.Vm.ProbeFolder = @"C:\data\probe";
        Assert.Contains(@"Writes only a temporary probe in C:\data\probe", rig.Vm.Step(StepKind.Check).Line);
        Assert.Contains("--probe-dir C:\\data\\probe", rig.Vm.Step(StepKind.Check).Command);
        await rig.Vm.CheckAsync();
        var args = rig.Host.Calls.Single(c => c.Name == "permissionreset-smb check").Command.Args;
        Assert.Equal(@"C:\data\probe", args[args.ToList().IndexOf("--probe-dir") + 1]);
    }

    [Fact]
    public async Task TheStepLineNamesTheRootWhenTheProbeFolderIsEmpty()
    {
        using var rig = await Sacl();
        await rig.Vm.BuildPlanAsync();
        Assert.Contains($"temporary probe in {rig.DataRoot}", rig.Vm.Step(StepKind.Check).Line);
    }

    [Fact]
    public async Task RootSaclProtectedIsPassedOnlyWhenTicked_AndRepeatedInTheConfirmation()
    {
        using var rig = await Sacl();
        await rig.Vm.BuildPlanAsync();
        Assert.Equal("", rig.Vm.ApplyBarNotes);
        rig.Vm.ForceRootSaclProtected = true;
        Assert.Contains("forced to protected", rig.Vm.ApplyBarNotes);
        await rig.Vm.CheckAsync();
        Assert.Contains("--root-sacl-protected", rig.Host.Calls.Single(c => c.Name == "permissionreset-smb check").Command.Args);
        rig.Vm.OrderAcknowledged = true; rig.Vm.ConfirmText = "eng";
        await rig.Vm.ApplyAsync();
        Assert.Contains("--root-sacl-protected", rig.Host.Calls.Single(c => c.Name == "permissionreset-smb apply").Command.Args);
        Assert.Contains("root_sacl_protected", File.ReadAllText(Path.Combine(rig.Vm.RunFolderPath, "gui-run.json")));
    }

    [Fact]
    public async Task TheOptionsAreOpenUntilTheFirstCheck_ThenFixed()
    {
        using var rig = await Sacl();
        Assert.False(rig.Vm.CanEditSaclOptions);             // no plan yet, so no schema 3 plan
        await rig.Vm.BuildPlanAsync();
        Assert.True(rig.Vm.CanEditSaclOptions);
        await rig.Vm.CheckAsync();
        Assert.False(rig.Vm.CanEditSaclOptions);
    }

    [Fact]
    public async Task EachProcessGetsItsOwnEvidenceDirectory()
    {
        using var rig = await Checked();
        rig.Vm.OrderAcknowledged = true; rig.Vm.ConfirmText = "eng";
        await rig.Vm.ApplyAsync(); // the apply, then the automatic validate
        string Evidence(string name) { var a = rig.Host.Calls.First(c => c.Name == name).Command.Args; return a[a.ToList().IndexOf("--evidence-dir") + 1]; }
        var dirs = new[] { Evidence("permissionreset-smb check"), Evidence("permissionreset-smb apply"),
            rig.Host.Calls.Last(c => c.Name == "permissionreset-smb check").Command.Args.SkipWhile(a => a != "--evidence-dir").Skip(1).First() };
        Assert.Equal(3, dirs.Distinct().Count());
        Assert.All(dirs, d => Assert.StartsWith(Path.Combine(rig.Vm.RunFolderPath, "evidence-"), d));
    }

    // ----- the probe chip (3) -----

    [Fact]
    public async Task TheProbeChipIsNotProvenBeforeAnyCheck_AndProvenOnlyFromTheCliRecord()
    {
        using var rig = await Sacl();
        await rig.Vm.BuildPlanAsync();
        Assert.Equal(ProbeKind.NotProven, rig.Vm.ProbeKind);
        Assert.Contains("not proven", rig.Vm.ProbeText);
        await rig.Vm.CheckAsync();
        Assert.Equal(ProbeKind.Proven, rig.Vm.ProbeKind);
        Assert.Equal("Audit-safe write: proven", rig.Vm.ProbeText);
        Assert.Contains("wrote, read back and removed the probe", rig.Vm.ProbeTooltip);
        Assert.Contains("C:\\data\\eng", rig.Vm.ProbeTooltip);
    }

    [Fact]
    public async Task ACheckWithNoProbeRecord_IsNeverProven()
    {
        using var rig = await Checked(tune: c => c.WriteProbe = false);
        Assert.Equal(ProbeKind.NotProven, rig.Vm.ProbeKind);
        Assert.Contains("The audit-safe write was not proven", rig.Vm.ApplyBlockedReason);
    }

    [Fact]
    public async Task AFailedProbe_ShowsTheCliDetail_AndClosesTheApplyBar()
    {
        using var rig = await Checked(tune: c => c.ProbePassed = false);
        Assert.Equal(ProbeKind.Failed, rig.Vm.ProbeKind);
        Assert.Contains("the probe could not be removed", rig.Vm.ProbeText);
        Assert.False(rig.Vm.CanApply);
    }

    [Fact]
    public async Task ACheckThatFailedBeforeTheCliWroteAProbe_ReadsAsFailed()
    {
        using var rig = await Sacl();
        await rig.Vm.BuildPlanAsync();
        var inner = rig.Host.Script;
        rig.Host.Script = s => s.Name == "permissionreset-smb check" ? Refused(s) : inner(s);
        static int? Refused(Started s) { File.WriteAllText(s.Stderr, "check: --probe-dir C:\\x does not exist"); return 1; }
        await rig.Vm.CheckAsync();
        Assert.Equal(ProbeKind.Failed, rig.Vm.ProbeKind);
        Assert.Contains("does not exist", rig.Vm.ProbeText);
    }

    [Fact]
    public async Task ANewCheckForgetsTheEarlierProof()
    {
        using var rig = await Checked();
        Assert.Equal(ProbeKind.Proven, rig.Vm.ProbeKind);
        rig.Cli.WriteProbe = false;
        await rig.Vm.CheckAsync();
        Assert.Equal(ProbeKind.NotProven, rig.Vm.ProbeKind);
    }

    // ----- the gate (3, 5, 6) -----

    [Fact]
    public async Task TheGateAsksForEachThingInOrder_AndTheConfirmationComesLast()
    {
        using var rig = await Checked();
        Assert.Contains("Confirm that no NFS permission reset runs on this tree after this", rig.Vm.ApplyBlockedReason);
        rig.Vm.OrderAcknowledged = true;
        Assert.Contains("Type \"eng\" to confirm", rig.Vm.ApplyBlockedReason);
        Assert.False(rig.Vm.CanApply);
        rig.Vm.ConfirmText = "eng";
        Assert.True(rig.Vm.CanApply);
    }

    // 7.9.2: the checklist shows every gate at once, and agrees with ApplyBlockedReason at each state.
    [Fact]
    public async Task TheChecklist_ShowsEveryGate_AndAgreesWithTheBlockedReasonAtEachState()
    {
        using var rig = await Checked();
        void Agree()
        {
            var rows = rig.Vm.ApplyGates;
            Assert.Equal(rows.FirstOrDefault(g => !g.Done)?.Reason ?? "", rig.Vm.ApplyBlockedReason);
            Assert.Equal(rig.Vm.CanApply, rows.All(g => g.Done));
            Assert.Equal(rows.Count(g => !g.Done), rig.Vm.GatesLeft);
        }
        Assert.Equal(["Check", "Errors", "Writes found", "Audit-safe write", "Target type", "NFS order", "Root name"], rig.Vm.ApplyGates.Select(g => g.Key).ToArray());
        Assert.Equal(["NFS order", "Root name"], rig.Vm.ApplyGates.Where(g => !g.Done).Select(g => g.Key).ToArray());   // a later gate is not hidden by an earlier one
        Assert.Equal("Apply (2 left)", rig.Vm.ApplyButtonText);
        Assert.Equal("Before apply · 5 of 7 done", rig.Vm.ChecklistTitle);
        Agree();
        rig.Vm.OrderAcknowledged = true; Agree();
        Assert.Equal("Apply (1 left)", rig.Vm.ApplyButtonText);
        rig.Vm.ConfirmText = "eng"; Agree();
        Assert.Equal("Apply…", rig.Vm.ApplyButtonText);
        Assert.True(rig.Vm.CanApply);
        rig.Vm.OrderAcknowledged = false; Agree();         // taking a tick back closes it again
        Assert.False(rig.Vm.CanApply);
    }

    [Fact]
    public async Task TheChecklistOfAFlashBladeTarget_HoldsTheTickInTheTargetRow()
    {
        using var rig = await Checked(tune: c => c.TargetArray = "flashblade");
        var target = rig.Vm.ApplyGates.Single(g => g.Key == "Target type");
        Assert.False(target.Done);
        Assert.True(target.HasTarget);
        Assert.Contains("accept SACL writes on FlashBlade are not qualified", target.Reason);
        rig.Vm.AcceptNotQualified = true;
        Assert.True(rig.Vm.ApplyGates.Single(g => g.Key == "Target type").Done);
    }

    // 7.9.3: the reading is a key and a value, with the "hint, not proof" in a tooltip rather than a sentence.
    [Fact]
    public async Task TheTargetReading_IsKeyAndValuePairs()
    {
        using var rig = await Checked(tune: c => c.TargetArray = "flashblade");
        Assert.Equal("FlashBlade", rig.Vm.TargetReadingValue);
        Assert.Contains("maximum name length", rig.Vm.TargetBasisValue);
        Assert.Contains("not proof", rig.Vm.TargetReadingHint);
        Assert.DoesNotContain("hint, not proof", rig.Vm.TargetBasisValue);
    }

    [Fact]
    public async Task AFlashBladeReading_ShowsTheWarning_AndNeedsTheTick()
    {
        using var rig = await Checked(tune: c => c.TargetArray = "flashblade");
        Assert.True(rig.Vm.ShowFlashBladeWarning);
        Assert.Contains("maximum name length", rig.Vm.TargetReadingText);
        Assert.Contains("not proof", rig.Vm.TargetReadingText);
        rig.Vm.OrderAcknowledged = true;
        rig.Vm.ConfirmText = "eng";
        Assert.Contains("accept SACL writes on FlashBlade are not qualified", rig.Vm.ApplyBlockedReason);
        rig.Vm.AcceptNotQualified = true;
        Assert.True(rig.Vm.CanApply);
    }

    [Fact]
    public async Task AFlashArrayReading_ShowsNoWarning()
    {
        using var rig = await Checked();
        Assert.False(rig.Vm.ShowFlashBladeWarning);
        Assert.False(rig.Vm.TargetNeedsChoice);
        Assert.Equal(TargetReading.FlashArray, rig.Vm.EffectiveTarget);
    }

    [Theory]
    [InlineData("unknown")]
    [InlineData("")]
    public async Task AnUnknownOrMissingReading_NeedsTheOperatorsChoice(string array)
    {
        using var rig = await Checked(tune: c => { c.TargetArray = array.Length == 0 ? "unknown" : array; c.WriteTarget = array.Length > 0; });
        Assert.True(rig.Vm.TargetNeedsChoice);
        rig.Vm.OrderAcknowledged = true;
        rig.Vm.ConfirmText = "eng";
        Assert.Contains("Choose what this target is", rig.Vm.ApplyBlockedReason);
        rig.Vm.TargetIsFlashArray = true;
        Assert.Equal(TargetReading.FlashArray, rig.Vm.EffectiveTarget);
        Assert.True(rig.Vm.CanApply);
        Assert.Contains("You chose FlashArray", rig.Vm.TargetChoiceNote);
    }

    [Fact]
    public async Task ACorrectionOfTheReading_ShowsTheWarning_AndIsRecordedBesideTheCliReading()
    {
        using var rig = await Checked();                   // the CLI reads FlashArray
        rig.Vm.TargetIsFlashBlade = true;                  // the operator knows better
        Assert.True(rig.Vm.ShowFlashBladeWarning);
        Assert.Contains("CLI's reading was FlashArray", rig.Vm.TargetChoiceNote);
        rig.Vm.OrderAcknowledged = true;
        rig.Vm.AcceptNotQualified = true;
        rig.Vm.ConfirmText = "eng";
        rig.Vm.OrderAcknowledged = true; rig.Vm.ConfirmText = "eng";
        await rig.Vm.ApplyAsync();
        var meta = RunMeta.Read(rig.Vm.RunFolderPath)!;
        Assert.Equal("flasharray", meta.TargetArray);
        Assert.Contains("maximum name length", meta.TargetBasis);
        Assert.Equal("flashblade", meta.OperatorTarget);
        Assert.True(meta.FlashBladeAccepted);
        Assert.NotNull(meta.OrderAcknowledgedAt);
        Assert.Equal(3, meta.PlanSchema);
    }

    [Fact]
    public async Task AFreshCheckAsksForTheTicksAgain()
    {
        using var rig = await Checked();
        rig.Vm.OrderAcknowledged = true;
        rig.Vm.TargetIsFlashBlade = true;
        rig.Vm.AcceptNotQualified = true;
        await rig.Vm.CheckAsync();
        Assert.False(rig.Vm.OrderAcknowledged);
        Assert.False(rig.Vm.AcceptNotQualified);
        Assert.Equal("", rig.Vm.TargetChoice);
    }

    [Fact]
    public async Task ADaclOnlyPlan_NeedsNoAuditGate()
    {
        using var rig = new Rig("2");
        await rig.ReadyAsync();
        await rig.Vm.BuildPlanAsync();
        await rig.Vm.CheckAsync();
        Assert.False(rig.Vm.HasSaclGate);
        rig.Vm.ConfirmText = "eng";
        Assert.True(rig.Vm.CanApply);
    }

    [Fact]
    public async Task TheConfirmationPhraseAndTheShareRootRefusalAreTheSame()
    {
        using var rig = await Checked();
        rig.Vm.OrderAcknowledged = true;
        rig.Vm.ConfirmText = "wrong";
        Assert.Contains("Type \"eng\"", rig.Vm.ApplyBlockedReason);
        Assert.Equal("eng", rig.Vm.ConfirmationPhrase);
    }

    [Fact]
    public async Task AFinishedApplySaysWhatALaterNfsRunDoes()
    {
        using var rig = await Checked();
        rig.Vm.OrderAcknowledged = true;
        rig.Vm.ConfirmText = "eng";
        rig.Vm.OrderAcknowledged = true; rig.Vm.ConfirmText = "eng";
        await rig.Vm.ApplyAsync();
        Assert.Contains(MainViewModel.OrderRuleDone, rig.Vm.Step(StepKind.Apply).Note);
    }

    [Fact]
    public async Task ValidateIsRefusedLikeCheck_WhenThePrivilegeIsGone()
    {
        var reading = G2.Both();
        var status = new PrivilegeStatus(() => Task.FromResult(reading));
        using var rig = new Rig("3", privilege: status);
        await rig.ReadyAsync();
        await rig.Vm.BuildPlanAsync();
        await rig.Vm.CheckAsync();
        rig.Vm.OrderAcknowledged = true;
        rig.Vm.ConfirmText = "eng";
        rig.Vm.AutoValidateAfterApply = false;
        rig.Vm.OrderAcknowledged = true; rig.Vm.ConfirmText = "eng";
        await rig.Vm.ApplyAsync();
        reading = G2.Both(security: false);
        await rig.Vm.ValidateAsync();
        Assert.Equal(StepState.Failed, rig.Vm.Step(StepKind.Validate).State);
        Assert.Equal(PrivilegeStatus.RefusalMessage, rig.Vm.Step(StepKind.Validate).Note);
    }

    [Fact]
    public async Task AnOpenedRunKeepsItsProbeFolderAndTheProofOfItsLatestCheck()
    {
        using var rig = await Sacl();
        await rig.Vm.BuildPlanAsync();
        rig.Vm.ProbeFolder = @"C:\data\probe";
        await rig.Vm.CheckAsync();
        var run = rig.Vm.RunFolderPath;
        rig.Vm.NewRun();
        Assert.Equal("", rig.Vm.ProbeFolder);
        Assert.Equal(ProbeKind.NotProven, rig.Vm.ProbeKind);
        rig.Vm.RefreshRuns();
        rig.Vm.SelectedRun = rig.Vm.Runs.First(r => r.Path == run);
        await rig.Vm.OpenRunAsync();
        Assert.Equal(@"C:\data\probe", rig.Vm.ProbeFolder);
        Assert.Equal(ProbeKind.Proven, rig.Vm.ProbeKind);
        Assert.Equal(TargetReading.FlashArray, rig.Vm.EffectiveTarget);
        Assert.False(rig.Vm.OrderAcknowledged);             // the ticks are never restored
    }
}

public class SaclResultsTests : TempDirTests
{
    static string Rec(string path, bool dir, string dacl, string sacl, string? change) =>
        "{\"path\":" + JsonSerializer.Serialize(path) + ",\"is_dir\":" + (dir ? "true" : "false") + ",\"rule\":\"rule[0]\",\"form\":\"inherits\",\"outcome\":\"write\",\"detail\":\"d\"" +
        $",\"dacl_outcome\":\"{dacl}\",\"sacl_outcome\":\"{sacl}\"" + (change is null ? "" : ",\"sacl_change\":" + change) + "}";

    const string Change = "{\"protected\":{\"from\":false,\"to\":true},\"entries\":[" +
        "{\"op\":\"add\",\"index\":0,\"ace\":\"AU;OICISAFA;0x1f01ff;;;S-1-1-0\",\"inherited\":false}," +
        "{\"op\":\"keep\",\"index\":1,\"ace\":\"AU;SA;0x1;;;S-1-5-32-544\",\"inherited\":false}," +
        "{\"op\":\"remove\",\"index\":0,\"ace\":\"AU;IDFA;0x1;;;S-1-5-32-545\",\"inherited\":true}]}";

    async Task<ResultsViewModel> Load(params string[] lines)
    {
        var p = Path.Combine(Temp, Guid.NewGuid().ToString("N") + ".jsonl");
        File.WriteAllText(p, string.Join("\n", lines) + "\n", new UTF8Encoding(false));
        var vm = new ResultsViewModel();
        await vm.LoadAsync(p);
        return vm;
    }

    [Fact]
    public async Task TheDetailHasAnAuditColumnFromSaclChange_InTheInspectorsWords()
    {
        var vm = await Load(Rec("\\\\s\\a", true, "ok", "write", Change));
        vm.Selected = vm.Rows[0];
        var d = vm.Detail!;
        Assert.True(d.HasAudit);
        var a = d.Audit!;
        Assert.True(a.HasChange);
        Assert.Equal("Inheritance of audit entries from the parent becomes blocked.", a.ProtectedLine);
        var add = Assert.Single(a.Add);
        Assert.Equal("Everyone: Log successful and failed any access on this folder, subfolders and files.", add);
        Assert.DoesNotContain("AU;", add);                              // never a bare SDDL
        Assert.Contains("Log successful", Assert.Single(a.Keep));
        var remove = Assert.Single(a.Remove);
        Assert.Contains("Log failed", remove);
        Assert.EndsWith("(inherited)", remove);
        Assert.Contains("\"sacl_change\"", d.Raw);                       // the raw fragment stays in the closed block
    }

    [Fact]
    public async Task ARecordWithNoSaclChange_ShowsTheOutcomeOnly()
    {
        var vm = await Load(Rec("\\\\s\\a", true, "write", "ok", null));
        vm.Selected = vm.Rows[0];
        Assert.True(vm.Detail!.HasAudit);
        Assert.False(vm.Detail.Audit!.HasChange);
        Assert.Contains("Already right", vm.Detail.Audit.OutcomeLine);
    }

    [Fact]
    public async Task ADaclOnlyRecord_HasOneColumn_AndNoPartFilter()
    {
        var vm = await Load("{\"path\":\"\\\\\\\\s\\\\a\",\"is_dir\":true,\"rule\":\"r\",\"form\":\"inherits\",\"outcome\":\"write\",\"detail\":\"d\"}");
        vm.Selected = vm.Rows[0];
        Assert.False(vm.Detail!.HasAudit);
        Assert.False(vm.IsSaclRun);
    }

    [Fact]
    public async Task ThePartFilter_ShowsRecordsByWhichPartWouldChange()
    {
        var vm = await Load(
            Rec("\\\\s\\dacl-only", true, "write", "ok", null),
            Rec("\\\\s\\audit-only", true, "ok", "write", Change),
            Rec("\\\\s\\both", true, "write", "write", Change));
        Assert.True(vm.IsSaclRun);
        Assert.Equal(3, vm.Rows.Count);
        vm.PartFilter = "dacl";
        Assert.Equal(["\\\\s\\dacl-only"], vm.Rows.Select(r => r.Path).ToArray());
        vm.PartFilter = "audit";
        Assert.Equal(["\\\\s\\audit-only"], vm.Rows.Select(r => r.Path).ToArray());
        vm.PartFilter = "both";
        Assert.Equal(["\\\\s\\both"], vm.Rows.Select(r => r.Path).ToArray());
        vm.PartFilter = "any";
        Assert.Equal(3, vm.Rows.Count);
    }

    [Fact]
    public async Task TheCsvGainsTwoColumnsOnASchemaThreeRun_AndIsUnchangedOtherwise()
    {
        var vm = await Load(Rec("\\\\s\\a", true, "ok", "write", Change));
        var lines = vm.ToCsv().Split(Environment.NewLine, StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal("result,path,kind,rule,expected state,detail,sacl outcome,sacl change", lines[0]);
        Assert.Contains("Would write", lines[1]);
        Assert.Contains("add AU;OICISAFA;0x1f01ff;;;S-1-1-0", lines[1]);
        Assert.Contains("remove AU;IDFA;0x1;;;S-1-5-32-545", lines[1]);
        Assert.DoesNotContain("keep AU", lines[1]);
        Assert.Contains("protected no to yes", lines[1]);

        var dacl = await Load("{\"path\":\"\\\\\\\\s\\\\a\",\"is_dir\":true,\"rule\":\"r\",\"form\":\"inherits\",\"outcome\":\"write\",\"detail\":\"d\"}");
        Assert.Equal("result,path,kind,rule,expected state,detail", dacl.ToCsv().Split(Environment.NewLine)[0]);
    }

    [Theory]
    [InlineData("AU;SA;0x1f01ff;;;S-1-1-0", true, "Everyone: Log successful any access on this folder only.")]
    [InlineData("AU;FA;0x1f01ff;;;S-1-1-0", false, "Everyone: Log failed any access on this file.")]
    public void AuditText_SaysTheEntry(string ace, bool dir, string want) =>
        Assert.Equal(want, AuditText.Describe(new ChangeEntry("add", 0, ace + "", false), dir));

    [Fact]
    public void AnEntryTheCliCouldNotDecode_IsShownAsItCame()
    {
        Assert.Equal("0x09;;(not decoded)", AuditText.Describe(new ChangeEntry("remove", 0, "0x09;;(not decoded)", false), true));
    }
}

public class ExploreAuditTests : TempDirTests
{
    const string Dir = "\\\\srv\\share\\source\\folder";
    const string File_ = "\\\\srv\\share\\source\\file.txt";
    static readonly ToolPaths Tools = new("C:\\t\\permissionreset-smb.exe", "C:\\t\\build-spec.exe");

    (SpecMaker Maker, FakeRunner Runner) Rig(bool saclRead = true, string dirSacl = "[\"U:fdSF:EVERYONE@:rwadDxtTcCoy\"]", string fileSacl = "null")
    {
        var runner = new FakeRunner();
        var lookup = new FakeLookup().With(Sds.Admins, "BUILTIN", "Administrators");
        runner.Script = c =>
        {
            if (Path.GetFileName(c.Exe) == "permissionreset-smb.exe")
                return new ToolResult(0, Sds.Line(Dir, Sds.RawAudited(0x0004, Sds.Allow(Sds.Admins)), saclRead) + "\n"
                    + Sds.Line(File_, Sds.RawAudited(0x0004, Sds.Allow(Sds.Admins, flags: 0)), saclRead) + "\n", "");
            if (c.Args[0] == "--from-smb-descriptor")
            {
                var isDir = c.Args[c.Args.ToList().IndexOf("--path") + 1] == Dir;
                return new ToolResult(0, "{\"schema\":1,\"kind\":\"spec_fragment\",\"complete\":true,\"dacl_form\":\"inherits\",\"perms\":{\"acl\":[\"A:fd:EVERYONE@:rxtncy\"],\"sacl\":"
                    + (isDir ? dirSacl : fileSacl) + "},\"unresolved\":[],\"unrepresentable\":[]}", "");
            }
            if (c.Args[0] == "--from-spec-json") return new ToolResult(0, "protocol: nfsv4\n", "");
            throw new InvalidOperationException(c.Display);
        };
        return (new SpecMaker(runner, Tools, new SidNames(lookup), () => new DateTime(2026, 12, 1, 1, 2, 3, DateTimeKind.Utc), Temp), runner);
    }

    [Fact]
    public async Task TheOptIn_ReadsTheSaclsAndCarriesTheExplicitEntries()
    {
        var (maker, runner) = Rig();
        var r = await maker.MakeAsync(new CopySource(Dir, true), new CopySource(File_, false), includeAudit: true);
        Assert.True(r.Ok, string.Join("; ", r.Problems));
        Assert.Equal(["inspect", Dir, File_], runner.Calls[0].Args);          // no --no-sacl
        var spec = JsonNode.Parse(File.ReadAllText(Path.Combine(r.Folder!, "spec.json")))!;
        var rules = spec["rules"]!.AsArray();
        Assert.Equal("U:fdSF:EVERYONE@:rwadDxtTcCoy", (string)rules[0]!["sacl"]![0]!);
        Assert.Null(rules[1]!["sacl"]);                                       // no explicit audit entry on the file: no sacl key
        Assert.Contains(r.Warnings, w => w.Contains("Audit entries are copied into the spec"));
        Assert.DoesNotContain(r.Warnings, w => w.Contains("not carried"));
    }

    [Fact]
    public async Task TheDefault_IsDaclOnly()
    {
        var (maker, runner) = Rig();
        var r = await maker.MakeAsync(new CopySource(Dir, true), new CopySource(File_, false));
        Assert.Equal(["inspect", "--no-sacl", Dir, File_], runner.Calls[0].Args);
        var spec = JsonNode.Parse(File.ReadAllText(Path.Combine(r.Folder!, "spec.json")))!;
        Assert.Null(spec["rules"]![0]!["sacl"]);
        Assert.Contains(r.Warnings, w => w.Contains("not carried"));
    }

    [Fact]
    public async Task AnAuditReadThatDidNotHappen_IsAProblem_NotASilentDrop()
    {
        var (maker, _) = Rig(saclRead: false);
        var r = await maker.MakeAsync(new CopySource(Dir, true), new CopySource(File_, false), includeAudit: true);
        Assert.False(r.Ok);
        Assert.Contains(r.Problems, p => p.Contains("audit entries could not be read"));
    }

    [Fact]
    public async Task NoExplicitAuditEntriesAnywhere_SaysSo_AndWritesNoSaclKey()
    {
        var (maker, _) = Rig(dirSacl: "[]", fileSacl: "null");
        var r = await maker.MakeAsync(new CopySource(Dir, true), new CopySource(File_, false), includeAudit: true);
        Assert.True(r.Ok);
        Assert.Contains(r.Warnings, w => w.Contains("Neither source has an audit entry of its own"));
        var spec = JsonNode.Parse(File.ReadAllText(Path.Combine(r.Folder!, "spec.json")))!;
        Assert.Null(spec["rules"]![0]!["sacl"]);
    }

    [Fact]
    public void TheTabOffersTheOptIn_OffByDefault_AndShowsTheSharedChip()
    {
        var explore = new ExploreViewModel(new FakeLister(), new Inspector(new FakeRunner(), Tools), new SidNames(new FakeLookup()), () => Rig().Maker);
        Assert.False(explore.CopyAuditEntries);
        var status = G2.Status(G2.Both());
        explore.UsePrivilege(status);
        Assert.Same(status, explore.Privilege);
    }
}

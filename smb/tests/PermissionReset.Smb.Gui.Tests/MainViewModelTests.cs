using PermissionReset.Smb.Gui.Services;
using PermissionReset.Smb.Gui.ViewModels;

namespace PermissionReset.Smb.Gui.Tests;

// The console's workflow, with a fake CLI: what each step starts, what gates the next one, what a
// force stop and a resume do. Nothing here proves what the real CLI does on an array; it proves the
// console starts the right commands, in the right order, and offers a write only when it should.
public sealed class MainViewModelTests
{
    // ----- start-up -----

    [Fact]
    public async Task ToolsMissing_BannerExplainsAndNothingStarts()
    {
        using var rig = new Rig(toolsPresent: false);
        await rig.Vm.InitializeAsync();
        Assert.Contains(rig.Vm.Banners, b => b.Contains("permissionreset-smb.exe was not found"));
        Assert.Contains(rig.Vm.Banners, b => b.Contains("build-spec.exe was not found"));
        Assert.False(rig.Vm.CanBuildPlan);
        await rig.Vm.BuildPlanAsync();
        Assert.Empty(rig.Host.Calls);
    }

    [Fact]
    public async Task CliVersionDifferentFromTheConsole_IsRefused()
    {
        using var rig = new Rig(cliVersionLine: "permissionreset-smb 0.1.0 (.NET 8.0.1)");
        await rig.Vm.InitializeAsync();
        Assert.Contains(rig.Vm.Banners, b => b.Contains("0.1.0") && b.Contains("0.4.1"));
        Assert.False(rig.Vm.CanBuildPlan);
    }

    [Fact]
    public async Task CliThatDoesNotAnswerVersion_IsRefused()
    {
        using var rig = new Rig(cliVersionLine: "garbage");
        await rig.Vm.InitializeAsync();
        Assert.False(rig.Vm.ToolsOk);
        Assert.Contains(rig.Vm.Banners, b => b.Contains("did not report its version"));
    }

    [Fact]
    public async Task NotElevated_WarnsButDoesNotBlock()
    {
        using var rig = new Rig(elevated: false);
        await rig.Vm.InitializeAsync();
        Assert.Contains(rig.Vm.Banners, b => b.Contains("not elevated") && b.Contains("SeBackupPrivilege"));
        Assert.True(rig.Vm.CanBuildPlan);
        Assert.Equal("not elevated", rig.Vm.ElevationText);
    }

    // ----- inputs -----

    [Theory]
    [InlineData("", "Choose the approved spec")]
    [InlineData("missing.yaml", "Choose the approved spec")]
    public async Task BadSpec_IsRefusedBeforeAnythingStarts(string spec, string message)
    {
        using var rig = new Rig();
        await rig.ReadyAsync();
        rig.Vm.SpecPath = spec.Length == 0 ? "" : Path.Combine(rig.Temp, spec);
        await rig.Vm.BuildPlanAsync();
        Assert.Contains(message, rig.Vm.InputError);
        Assert.Empty(rig.Host.Calls);
    }

    [Theory]
    [InlineData("", "Enter the root")]
    [InlineData("relative\\dir", "full path")]
    public async Task BadRoot_IsRefused(string root, string message)
    {
        using var rig = new Rig();
        await rig.ReadyAsync();
        rig.Vm.Root = root;
        await rig.Vm.BuildPlanAsync();
        Assert.Contains(message, rig.Vm.InputError);
        Assert.Empty(rig.Host.Calls);
    }

    [Theory]
    [InlineData("0")]
    [InlineData("257")]
    [InlineData("many")]
    [InlineData("-1")]
    public async Task BadWorkers_IsRefused(string workers)
    {
        using var rig = new Rig();
        await rig.ReadyAsync();
        rig.Vm.WorkersText = workers;
        await rig.Vm.BuildPlanAsync();
        Assert.Contains("Workers", rig.Vm.InputError);
        Assert.Empty(rig.Host.Calls);
    }

    [Fact]
    public async Task PastedQuotesAroundAPath_AreTrimmed()
    {
        using var rig = new Rig();
        await rig.ReadyAsync();
        rig.Vm.SpecPath = $"\"{rig.Spec}\"";
        rig.Vm.Root = $"\"{rig.DataRoot}\"";
        await rig.Vm.BuildPlanAsync();
        Assert.True(rig.Vm.PlanReady);
        Assert.Equal(rig.DataRoot, rig.Vm.Root);
    }

    // ----- step 1: plan -----

    [Fact]
    public async Task BuildPlan_RunsBuildSpecThenPlan_OnTheRunsOwnCopyOfTheSpec()
    {
        using var rig = await new Rig().ReadyAsync();
        await rig.Vm.BuildPlanAsync();

        Assert.Equal(["build-spec --smb-plan", "permissionreset-smb plan"], rig.Host.Names);
        var folder = rig.Vm.RunFolderPath;
        Assert.Equal(["--smb-plan", Path.Combine(folder, "spec.yaml")], rig.Host.Calls[0].Command.Args);
        Assert.Equal(["plan", Path.Combine(folder, "plan.json")], rig.Host.Calls[1].Command.Args);
        // build-spec's stdout is the plan; the console never parses the spec itself.
        Assert.Equal(Path.Combine(folder, "plan.json"), rig.Host.Calls[0].Stdout);
        Assert.Equal(File.ReadAllText(rig.Spec), File.ReadAllText(Path.Combine(folder, "spec.yaml")));

        Assert.True(rig.Vm.PlanReady);
        Assert.Equal(StepState.Succeeded, rig.Vm.Step(StepKind.Plan).State);
        Assert.Contains("plan schema 2", rig.Vm.PlanSummary);
        Assert.Equal(64, rig.Vm.SpecSha256.Length);
        Assert.Equal(64, rig.Vm.PlanSha256.Length);
        Assert.False(rig.Vm.CanEditInputs);     // inputs are fixed once a plan exists
        Assert.False(rig.Vm.CanBuildPlan);
        Assert.True(rig.Vm.CanCheck);
    }

    [Fact]
    public async Task BuildPlan_ShowsBothCommandsBeforeAndAfter()
    {
        using var rig = await new Rig().ReadyAsync();
        await rig.Vm.BuildPlanAsync();
        var shown = rig.Vm.Step(StepKind.Plan).Command;
        Assert.Contains("build-spec.exe --smb-plan", shown);
        Assert.Contains("permissionreset-smb.exe plan", shown);
    }

    [Fact]
    public async Task SchemaThatIsNeitherTwoNorThree_IsRefused()
    {
        using var rig = await new Rig(planSchema: "1").ReadyAsync();
        await rig.Vm.BuildPlanAsync();
        Assert.False(rig.Vm.PlanReady);
        var step = rig.Vm.Step(StepKind.Plan);
        Assert.Equal(StepState.Failed, step.State);
        Assert.Contains("schema 1", step.Note);
        Assert.Equal(["build-spec --smb-plan"], rig.Host.Names);    // the plan was never handed on
        Assert.True(rig.Vm.CanEditInputs);
        Assert.False(rig.Vm.IsBusy);
    }

    [Fact]
    public async Task BuildSpecFailure_IsShownAndNothingElseRuns()
    {
        using var rig = await new Rig().ReadyAsync();
        rig.Host.Script = s => { File.WriteAllText(s.Stderr, "build-spec: bad spec"); return 2; };
        await rig.Vm.BuildPlanAsync();
        var step = rig.Vm.Step(StepKind.Plan);
        Assert.Equal(StepState.Failed, step.State);
        Assert.Equal(2, step.ExitCode);
        Assert.Contains("exited 2", step.Note);
        Assert.Contains("bad spec", rig.Vm.Live.LogText);
        Assert.Single(rig.Host.Calls);
        Assert.False(rig.Vm.IsBusy);
        Assert.True(rig.Vm.CanBuildPlan);       // fix the spec and try again
    }

    [Fact]
    public async Task PlanCommandRefusingThePlan_StopsBeforeCheck()
    {
        using var rig = await new Rig().ReadyAsync();
        rig.Host.Script = s =>
        {
            if (s.Name == "build-spec --smb-plan") { File.WriteAllText(s.Stdout, "{\"schema\":2}"); return 0; }
            File.WriteAllText(s.Stdout, "plan: unknown field \"x\"");
            return 1;
        };
        await rig.Vm.BuildPlanAsync();
        Assert.False(rig.Vm.PlanReady);
        Assert.Contains("unknown field", rig.Vm.Step(StepKind.Plan).Note);
        Assert.False(rig.Vm.CanCheck);
    }

    [Fact]
    public async Task HostThatCannotStart_FailsTheStepWithItsMessage()
    {
        using var rig = await new Rig().ReadyAsync();
        rig.Host.FailToStart = new InvalidOperationException("the path \"x%y\" cannot be used");
        await rig.Vm.BuildPlanAsync();
        var step = rig.Vm.Step(StepKind.Plan);
        Assert.Equal(StepState.Failed, step.State);
        Assert.Contains("Could not start", step.Note);
        Assert.Contains("x%y", step.Note);
        Assert.False(rig.Vm.IsBusy);
    }

    // ----- step 2: check, and the gate to apply -----

    [Fact]
    public async Task CheckBeforePlan_IsNotOffered()
    {
        using var rig = await new Rig().ReadyAsync();
        Assert.False(rig.Vm.CanCheck);
        await rig.Vm.CheckAsync();
        Assert.Empty(rig.Host.Calls);
    }

    [Fact]
    public async Task Check_RunsWithItsOwnStateDirAndTheDocumentedFlagsOnly()
    {
        using var rig = await new Rig().WithPlanAsync();
        await rig.Vm.CheckAsync();
        var call = rig.Host.Calls.Last();
        var folder = rig.Vm.RunFolderPath;
        Assert.Equal(["check", "--state-dir", Path.Combine(folder, "check-1"), "--workers", "16", Path.Combine(folder, "plan.json"), rig.DataRoot],
            call.Command.Args);
        Assert.Equal(StepState.Succeeded, rig.Vm.Step(StepKind.Check).State);
        Assert.Equal(3, rig.Vm.CheckResult!.Write);
        Assert.Contains("3 need their own write", rig.Vm.Step(StepKind.Check).Note);
        // the state dir stays empty until the CLI makes it: the log is outside it
        Assert.Equal(Path.Combine(folder, "check-1.log"), call.Stdout);
        Assert.Equal(call.Stdout, call.Stderr);
    }

    [Fact]
    public async Task Check_TheWorkersSettingReachesTheCommand()
    {
        using var rig = await new Rig().ReadyAsync();
        rig.Vm.WorkersText = "4";
        await rig.Vm.BuildPlanAsync();
        await rig.Vm.CheckAsync();
        Assert.Contains("4", rig.Host.Calls.Last().Command.Args);
        Assert.Contains("--workers", rig.Host.Calls.Last().Command.Args);
    }

    [Fact]
    public async Task Check_ShowsRecordsFromTheStateDir()
    {
        using var rig = await new Rig().WithCheckAsync();
        Assert.Single(rig.Vm.Live.Rows);
        Assert.Equal("write", rig.Vm.Live.Rows[0].Outcome);
        Assert.Contains("check: done", rig.Vm.Live.LogText);
        Assert.Equal(10, rig.Vm.Live.RatePerSec);
    }

    [Fact]
    public async Task ApplyIsBlockedUntilACheckHasRun()
    {
        using var rig = await new Rig().WithPlanAsync();
        Assert.False(rig.Vm.CanApply);
        Assert.Contains("Run the check first", rig.Vm.ApplyBlockedReason);
    }

    [Fact]
    public async Task ApplyNeedsTheRootsNameTyped()
    {
        using var rig = await new Rig().WithCheckAsync();
        Assert.Equal("eng", rig.Vm.ConfirmationPhrase);
        Assert.False(rig.Vm.CanApply);
        Assert.Contains("Type \"eng\"", rig.Vm.ApplyBlockedReason);

        rig.Vm.ConfirmText = "dept";
        Assert.False(rig.Vm.CanApply);

        rig.Vm.ConfirmText = " ENG ";           // case and padding do not matter
        Assert.True(rig.Vm.CanApply);
        Assert.Equal("", rig.Vm.ApplyBlockedReason);
    }

    [Fact]
    public async Task ApplyIsBlockedAfterAFailedCheck()
    {
        using var rig = await new Rig().WithPlanAsync();
        rig.Cli.CheckExit = 1;
        await rig.Vm.CheckAsync();
        Assert.Equal(StepState.Failed, rig.Vm.Step(StepKind.Check).State);
        rig.Vm.ConfirmText = "eng";
        Assert.False(rig.Vm.CanApply);
        Assert.Contains("Run the check first", rig.Vm.ApplyBlockedReason);
    }

    [Fact]
    public async Task ApplyIsBlockedWhenTheCheckRecordedErrors()
    {
        using var rig = await new Rig().WithPlanAsync();
        rig.Cli.Error = 2;
        await rig.Vm.CheckAsync();
        rig.Vm.ConfirmText = "eng";
        Assert.False(rig.Vm.CanApply);
        Assert.Contains("2 error(s)", rig.Vm.ApplyBlockedReason);
    }

    [Fact]
    public async Task ApplyIsBlockedWhenThereIsNothingToWrite()
    {
        using var rig = await new Rig().WithPlanAsync();
        rig.Cli.Write = 0;
        await rig.Vm.CheckAsync();
        rig.Vm.ConfirmText = "eng";
        Assert.False(rig.Vm.CanApply);
        Assert.Contains("Nothing to write", rig.Vm.ApplyBlockedReason);
    }

    [Fact]
    public async Task ARerunCheck_ClearsTheConfirmation()
    {
        using var rig = await new Rig().WithCheckAsync();
        rig.Vm.ConfirmText = "eng";
        Assert.True(rig.Vm.CanApply);
        await rig.Vm.CheckAsync();
        Assert.Equal("", rig.Vm.ConfirmText);
        Assert.False(rig.Vm.CanApply);
        Assert.Equal(Path.Combine(rig.Vm.RunFolderPath, "check-2"), rig.Host.Calls.Last().Command.Args[2]);   // never reuses a state dir
    }

    [Fact]
    public async Task ThePreviewsShowTheExactApplyAndValidateLines_BeforeTheyRun()
    {
        using var rig = await new Rig().WithPlanAsync();
        var folder = rig.Vm.RunFolderPath;
        Assert.Contains($"apply --checkpoint {Path.Combine(folder, "apply.checkpoint")} --records {Path.Combine(folder, "apply.records.jsonl")} --workers 16", rig.Vm.Step(StepKind.Apply).Command);
        Assert.Contains($"check --validate --state-dir {Path.Combine(folder, "validate-1")}", rig.Vm.Step(StepKind.Validate).Command);
        Assert.Contains($"check --state-dir {Path.Combine(folder, "check-1")}", rig.Vm.Step(StepKind.Check).Command);
    }

    // ----- step 3 and 4: apply, validate -----

    [Fact]
    public async Task Apply_RunsWithCheckpointAndRecords_ThenValidatesFresh()
    {
        using var rig = await new Rig().WithCheckAsync();
        rig.Vm.ConfirmText = "eng";
        await rig.Vm.ApplyAsync();

        var folder = rig.Vm.RunFolderPath;
        Assert.Equal(["build-spec --smb-plan", "permissionreset-smb plan", "permissionreset-smb check",
                      "permissionreset-smb apply", "permissionreset-smb check"], rig.Host.Names);
        var apply = rig.Host.Calls[3].Command;
        Assert.Equal(["apply", "--checkpoint", Path.Combine(folder, "apply.checkpoint"), "--records", Path.Combine(folder, "apply.records.jsonl"),
                      "--workers", "16", Path.Combine(folder, "plan.json"), rig.DataRoot], apply.Args);
        var validate = rig.Host.Calls[4].Command;
        Assert.Equal(["check", "--validate", "--state-dir", Path.Combine(folder, "validate-1"), "--workers", "16",
                      Path.Combine(folder, "plan.json"), rig.DataRoot], validate.Args);

        Assert.All(rig.Vm.Steps, s => Assert.Equal(StepState.Succeeded, s.State));
        Assert.Contains("Every object checked reads right", rig.Vm.ValidateVerdict);
        Assert.DoesNotContain(Environment.NewLine, rig.Vm.ValidateVerdict);                       // one line (7.9.3)
        Assert.Contains("does not prove effective access", rig.Vm.ValidateLimit);     // the claim stays narrow, in the tooltip
        Assert.False(rig.Vm.CanApply);          // an apply is not offered twice
    }

    [Fact]
    public async Task Apply_ShowsItsRecordsLiveAndCountsThem()
    {
        using var rig = await new Rig().WithCheckAsync();
        rig.Vm.AutoValidateAfterApply = false;
        rig.Vm.ConfirmText = "eng";
        await rig.Vm.ApplyAsync();
        Assert.Equal(1, rig.Vm.Live.Objects);
        Assert.Equal(1, rig.Vm.Live.Tiles.Single(t => t.Name == "written").Count);
        Assert.True(rig.Vm.Live.Tiles.Single(t => t.Name == "written").Visible);
        Assert.Contains("live tally", rig.Vm.Live.TallySource);
        Assert.Contains("apply: done", rig.Vm.Live.LogText);
    }

    [Fact]
    public async Task AfterACleanApply_ValidationCanBeLeftToTheOperator()
    {
        using var rig = await new Rig().WithCheckAsync();
        rig.Vm.AutoValidateAfterApply = false;
        rig.Vm.ConfirmText = "eng";
        await rig.Vm.ApplyAsync();
        Assert.Equal(StepState.Pending, rig.Vm.Step(StepKind.Validate).State);
        Assert.True(rig.Vm.CanValidate);
        await rig.Vm.ValidateAsync();
        Assert.Equal(StepState.Succeeded, rig.Vm.Step(StepKind.Validate).State);
    }

    [Fact]
    public async Task FailedApply_DoesNotValidateByItself_AndIsNotRetried()
    {
        using var rig = await new Rig().WithCheckAsync();
        rig.Cli.ApplyExit = 1;
        rig.Vm.ConfirmText = "eng";
        await rig.Vm.ApplyAsync();
        var apply = rig.Vm.Step(StepKind.Apply);
        Assert.Equal(StepState.Failed, apply.State);
        Assert.Equal(1, apply.ExitCode);
        Assert.Contains("Nothing is retried for you", apply.Note);
        Assert.Equal(StepState.Pending, rig.Vm.Step(StepKind.Validate).State);
        Assert.Equal(1, rig.Host.Calls.Count(c => c.Name == "permissionreset-smb apply"));
        Assert.False(rig.Vm.CanApply);
        Assert.Contains("did not finish", rig.Vm.ApplyBlockedReason);
        Assert.True(rig.Vm.CanValidate);        // the operator may still look at what is there
    }

    [Fact]
    public async Task FailedValidation_SaysSoWithTheCounts()
    {
        using var rig = await new Rig().WithCheckAsync();
        rig.Cli.ValidateExit = 1;
        rig.Cli.Error = 1;
        rig.Vm.ConfirmText = "eng";
        await rig.Vm.ApplyAsync();
        Assert.Equal(StepState.Failed, rig.Vm.Step(StepKind.Validate).State);
        Assert.StartsWith("Validation failed (exit 1)", rig.Vm.ValidateVerdict);
        Assert.DoesNotContain("reads right", rig.Vm.ValidateVerdict);
    }

    // ----- force stop and resume -----

    [Fact]
    public async Task ForceStopOfAnApply_IsStopped_AndResumeUsesTheSameCheckpointAndRecords()
    {
        using var rig = await new Rig().WithCheckAsync();
        rig.Cli.ApplyStaysRunning = true;
        rig.Vm.ConfirmText = "eng";
        var applying = rig.Vm.ApplyAsync();
        var started = await rig.WaitForCallAsync("permissionreset-smb apply");

        Assert.True(rig.Vm.IsBusy);
        Assert.True(rig.Vm.CanForceStop);
        Assert.Equal(StepState.Running, rig.Vm.Step(StepKind.Apply).State);
        rig.Vm.ForceStop();
        await applying;

        Assert.True(started.Process.Killed);
        var apply = rig.Vm.Step(StepKind.Apply);
        Assert.Equal(StepState.Stopped, apply.State);
        Assert.Contains("Resume continues from the CLI's checkpoint", apply.Note);
        Assert.False(rig.Vm.IsBusy);
        Assert.True(rig.Vm.CanResume);
        Assert.False(rig.Vm.CanApply);          // resume, not a second fresh apply
        Assert.Equal(StepState.Pending, rig.Vm.Step(StepKind.Validate).State);   // no validate after a stop

        rig.Cli.ApplyStaysRunning = false;
        await rig.Vm.ResumeAsync();
        var resumed = rig.Host.Calls.Where(c => c.Name == "permissionreset-smb apply").ToList();
        Assert.Equal(2, resumed.Count);
        var folder = rig.Vm.RunFolderPath;
        Assert.Equal(["apply", "--checkpoint", Path.Combine(folder, "apply.checkpoint"), "--records", Path.Combine(folder, "apply.records.jsonl"),
                      "--resume", "--workers", "16", Path.Combine(folder, "plan.json"), rig.DataRoot], resumed[1].Command.Args);
        Assert.Equal(StepState.Succeeded, apply.State);
        Assert.NotEqual(resumed[0].Stdout, resumed[1].Stdout);      // each segment keeps its own log
        Assert.Equal(StepState.Succeeded, rig.Vm.Step(StepKind.Validate).State);
        Assert.False(rig.Vm.CanResume);
    }

    [Fact]
    public async Task ForceStopOfACheck_ResumesTheSameStateDir()
    {
        using var rig = await new Rig().WithPlanAsync();
        rig.Cli.CheckStaysRunning = true;
        var checking = rig.Vm.CheckAsync();
        var started = await rig.WaitForCallAsync("permissionreset-smb check");
        rig.Vm.ForceStop();
        await checking;

        Assert.True(started.Process.Killed);
        Assert.Equal(StepState.Stopped, rig.Vm.Step(StepKind.Check).State);
        Assert.False(rig.Vm.CanCheck);          // a stopped check is resumed, not restarted over its state dir
        Assert.True(rig.Vm.CanResume);

        rig.Cli.CheckStaysRunning = false;
        await rig.Vm.ResumeAsync();
        var resumeCall = rig.Host.Calls.Last();
        var folder = rig.Vm.RunFolderPath;
        Assert.Equal(["check", "--state-dir", Path.Combine(folder, "check-1"), "--resume", "--workers", "16",
                      Path.Combine(folder, "plan.json"), rig.DataRoot], resumeCall.Command.Args);
        Assert.Equal(StepState.Succeeded, rig.Vm.Step(StepKind.Check).State);
        Assert.NotNull(rig.Vm.CheckResult);
    }

    [Fact]
    public async Task ForceStopOfThePlanStep_IsAFailure_NotAResume()
    {
        using var rig = await new Rig().ReadyAsync();
        rig.Host.Script = _ => null;
        var building = rig.Vm.BuildPlanAsync();
        await rig.WaitForCallAsync("build-spec --smb-plan");
        rig.Vm.ForceStop();
        await building;
        Assert.Equal(StepState.Failed, rig.Vm.Step(StepKind.Plan).State);
        Assert.False(rig.Vm.CanResume);
        Assert.False(rig.Vm.IsBusy);
        Assert.False(rig.Vm.PlanReady);
    }

    [Fact]
    public async Task NothingElseCanStartWhileAStepRuns()
    {
        using var rig = await new Rig().WithCheckAsync();
        rig.Cli.ApplyStaysRunning = true;
        rig.Vm.ConfirmText = "eng";
        var applying = rig.Vm.ApplyAsync();
        await rig.WaitForCallAsync("permissionreset-smb apply");
        Assert.False(rig.Vm.CanCheck);
        Assert.False(rig.Vm.CanValidate);
        Assert.False(rig.Vm.CanApply);
        Assert.False(rig.Vm.CanBuildPlan);
        Assert.False(rig.Vm.CanNewRun);
        Assert.False(rig.Vm.CanEditInputs);
        rig.Vm.ForceStop();
        await applying;
    }

    // ----- new run -----

    [Fact]
    public async Task NewRun_StartsOver_WithAFreshFolder()
    {
        using var rig = await new Rig().WithCheckAsync();
        var first = rig.Vm.RunFolderPath;
        rig.Vm.ConfirmText = "eng";
        rig.Vm.NewRun();
        Assert.All(rig.Vm.Steps, s => Assert.Equal(StepState.Pending, s.State));
        Assert.False(rig.Vm.PlanReady);
        Assert.Null(rig.Vm.CheckResult);
        Assert.Equal("", rig.Vm.ConfirmText);
        Assert.True(rig.Vm.CanEditInputs);
        Assert.Empty(rig.Vm.Live.Rows);

        await rig.Vm.BuildPlanAsync();
        Assert.NotEqual(first, rig.Vm.RunFolderPath);
        Assert.True(Directory.Exists(first));       // the earlier run's inputs and logs are kept
    }

    [Fact]
    public async Task RunFolder_KeepsTheExactInputsOfTheRun()
    {
        using var rig = await new Rig().WithCheckAsync();
        var folder = rig.Vm.RunFolderPath;
        Assert.True(File.Exists(Path.Combine(folder, "spec.yaml")));
        Assert.True(File.Exists(Path.Combine(folder, "plan.json")));
        Assert.True(File.Exists(Path.Combine(folder, "check-1", "status.json")));
        Assert.Equal(RunFolder.Sha256(Path.Combine(folder, "plan.json")), rig.Vm.PlanSha256);
    }
}

using PermissionReset.Smb.Gui.Services;
using PermissionReset.Smb.Gui.ViewModels;

namespace PermissionReset.Smb.Gui.Tests;

// G-1.1, Next 3: the run header's primary action, the stepper, Pause through the STOP file, and the
// hand-off that checks the target by itself.
public class RunViewTests : IDisposable
{
    readonly Rig rig = new();
    MainViewModel Vm => rig.Vm;
    public void Dispose() => rig.Dispose();

    static string StateDir(Started s) => s.Command.Args[s.Command.Args.ToList().IndexOf("--state-dir") + 1];

    [Fact]
    public async Task ThePrimaryAction_FollowsTheRun_FromBuildPlanToNewRun()
    {
        await rig.ReadyAsync();
        Assert.Equal(("Build plan", "Not started"), (Vm.PrimaryLabel, Vm.RunState));
        await Vm.PrimaryCommand.ExecuteAsync(null);
        Assert.Equal("Run check", Vm.PrimaryLabel);
        await Vm.PrimaryCommand.ExecuteAsync(null);
        Assert.Equal("Review results", Vm.PrimaryLabel);
        await Vm.PrimaryCommand.ExecuteAsync(null);
        Assert.Equal(2, Vm.SelectedTab);                                    // review opens Results, it does not apply

        Vm.ConfirmText = rig.DataRoot.Split('\\', '/').Last();
        await Vm.ApplyAsync();                                              // apply, then the automatic validation
        Assert.Equal(("New run", "Done"), (Vm.PrimaryLabel, Vm.RunState));
    }

    [Fact]
    public async Task TheStepper_SaysInPlainWordsWhereEachStepStands()
    {
        await rig.ReadyAsync();
        Assert.Equal(["Plan", "Check", "Review and apply", "Validate"], Vm.Steps.Select(s => s.Title).ToArray());
        Assert.Equal(["Not built", "Writes nothing", "After a clean check", "Starts after apply"], Vm.Steps.Select(s => s.Line).ToArray());
        await Vm.BuildPlanAsync();
        await Vm.CheckAsync();
        Assert.Equal(["Valid", "3 would write · 0 errors", "Ready to review", "Starts after apply"], Vm.Steps.Select(s => s.Line).ToArray());
    }

    [Fact]
    public async Task Pause_WritesTheStopFile_AndAnExit3IsAPausedRunThatResumes()
    {
        rig.Cli.CheckStaysRunning = true;
        await rig.WithPlanAsync();
        var check = Vm.CheckAsync();
        var started = await rig.WaitForCallAsync("permissionreset-smb check");
        Assert.True(Vm.CanPause);
        Assert.Equal(("Pause", "Running"), (Vm.PrimaryLabel, Vm.RunState));
        Assert.Equal("Running · writes nothing", Vm.Step(StepKind.Check).Line);

        Vm.PauseCommand.Execute(null);
        Assert.True(File.Exists(Path.Combine(StateDir(started), "STOP")));
        Assert.False(Vm.CanPause);
        Assert.Equal(("Pausing…", "Pausing"), (Vm.PrimaryLabel, Vm.RunState));
        Assert.False(Vm.PrimaryCommand.CanExecute(null));

        started.Process.Complete(3);                                        // the CLI's exit for a clean stop
        await check;
        var step = Vm.Step(StepKind.Check);
        Assert.Equal(StepState.Stopped, step.State);
        Assert.StartsWith("Paused", step.Note);
        Assert.False(Vm.Step(StepKind.Check).State == StepState.Failed);
        Assert.Equal(("Resume", "Paused"), (Vm.PrimaryLabel, Vm.RunState));
        Assert.True(Vm.CanResume);
    }

    [Fact]
    public async Task AnExit3WithNoPauseAsked_IsAFailure_NotAPause()
    {
        rig.Cli.CheckExit = 3;
        await rig.WithPlanAsync();
        await Vm.CheckAsync();
        Assert.Equal(StepState.Failed, Vm.Step(StepKind.Check).State);
    }

    [Fact]
    public async Task ApplyHasNoPause_OnlyForceStop()
    {
        rig.Cli.ApplyStaysRunning = true;
        await rig.WithCheckAsync();
        Vm.ConfirmText = rig.DataRoot.Split('\\', '/').Last();
        var apply = Vm.ApplyAsync();
        var started = await rig.WaitForCallAsync("permissionreset-smb apply");
        Assert.False(Vm.CanPause);
        Assert.Equal("Force stop", Vm.PrimaryLabel);
        Vm.PrimaryCommand.Execute(null);
        Assert.True(started.Process.Killed);
        await apply;
        Assert.Equal(StepState.Stopped, Vm.Step(StepKind.Apply).State);
    }

    [Fact]
    public async Task TheOutcomeTiles_UsePlainNames()
    {
        await rig.ReadyAsync();
        var labels = Vm.Live.Tiles.ToDictionary(t => t.Name, t => t.Label);
        Assert.Equal("Would write", labels["write"]);
        Assert.Equal("Already right", labels["ok"]);
        Assert.Equal("Follows a parent", labels["follows"]);
        Assert.Equal("Kept as is", labels["keep"]);
        Assert.Equal("Skipped", labels["excluded"]);
        Assert.Equal("Errors", labels["error"]);
    }

    [Fact]
    public async Task CheckTarget_FromTheCopyTab_BuildsThePlanAndRunsTheCheck_ButNeverApplies()
    {
        await rig.ReadyAsync();
        await Vm.UseSpecFromExploreAsync(rig.Spec, rig.DataRoot, checkNow: true);
        Assert.Equal(["build-spec --smb-plan", "permissionreset-smb plan", "permissionreset-smb check"], rig.Host.Names.ToArray());
        Assert.Equal(StepState.Succeeded, Vm.Step(StepKind.Check).State);
        Assert.Equal(StepState.Pending, Vm.Step(StepKind.Apply).State);
        Assert.Equal(1, Vm.SelectedTab);
    }

    [Fact]
    public async Task CheckTarget_WithABadPlan_StopsBeforeTheCheck()
    {
        var bad = new Rig(planSchema: "3");
        await bad.ReadyAsync();
        await bad.Vm.UseSpecFromExploreAsync(bad.Spec, bad.DataRoot, checkNow: true);
        Assert.DoesNotContain("permissionreset-smb check", bad.Host.Names);
        bad.Dispose();
    }
}

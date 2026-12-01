using PermissionReset.Smb.Gui.Services;
using PermissionReset.Smb.Gui.ViewModels;

namespace PermissionReset.Smb.Gui.Tests;

// LiveFact runs only when PERMISSIONRESET_GUI_LIVE_TOOLS names a directory holding the built
// permissionreset-smb.exe and build-spec.exe of the same version as the console, and only from an
// elevated shell (the CLI needs SeBackupPrivilege and SeSecurityPrivilege). It drives the console's
// view model, with the real process host, against a local NTFS temp tree: no share, no array. The
// default run skips it, so the offline suite needs neither the tools nor elevation.
public sealed class LiveFactAttribute : FactAttribute
{
    public LiveFactAttribute()
    {
        if (LiveTools.Dir is null) Skip = "set PERMISSIONRESET_GUI_LIVE_TOOLS to a directory with the built permissionreset-smb.exe and build-spec.exe";
    }
}

static class LiveTools
{
    public static string? Dir => Environment.GetEnvironmentVariable("PERMISSIONRESET_GUI_LIVE_TOOLS") is { Length: > 0 } d ? d : null;
}

public sealed class LiveToolsTests : TempDirTests
{
    MainViewModel NewVm(string root, string spec)
    {
        var tools = ToolPaths.In(LiveTools.Dir!);
        var vm = new MainViewModel(new CmdProcessHost(), tools, () => RunFolder.Create(Path.Combine(Temp, "runs"), DateTime.UtcNow),
            true, "live", typeof(MainViewModel).Assembly.GetName().Version!.ToString(3), ToolVersion.ReadAsync)
        {
            PollInterval = TimeSpan.FromMilliseconds(100),
            SpecPath = spec,
            Root = root,
        };
        return vm;
    }

    string MakeTree(int dirs, int filesPerDir)
    {
        var root = Path.Combine(Temp, "data tree");     // a space, on purpose
        for (var d = 0; d < dirs; d++)
        {
            var dir = Directory.CreateDirectory(Path.Combine(root, $"d{d:0000}")).FullName;
            for (var f = 0; f < filesPerDir; f++) File.WriteAllText(Path.Combine(dir, $"f{f}.txt"), "x");
        }
        return root;
    }

    string Spec()
    {
        var spec = Path.Combine(Temp, "spec.yaml");
        File.WriteAllText(spec, "protocol: nfsv4\ndefault:\n  acl:\n    - \"A:fd:EVERYONE@:rxtncy\"\nrules:\n  - match: {type: file}\n    acl:\n      - \"A::EVERYONE@:rtncy\"\n");
        return spec;
    }

    [LiveFact]
    public async Task PlanAndCheck_RunTheRealTools_OnALocalTree()
    {
        var vm = NewVm(MakeTree(3, 2), Spec());
        await vm.InitializeAsync();
        Assert.True(vm.ToolsOk, string.Join("; ", vm.Banners));

        await vm.BuildPlanAsync();
        Assert.True(vm.PlanReady, vm.Step(StepKind.Plan).Note);
        Assert.Contains("plan schema 2", vm.PlanSummary);

        await vm.CheckAsync();
        var check = vm.Step(StepKind.Check);
        Assert.Equal(StepState.Succeeded, check.State);
        Assert.NotNull(vm.CheckResult);
        Assert.Equal(1 + 3 + 6, vm.CheckResult!.Objects);       // the root, 3 dirs, 6 files
        Assert.True(vm.CheckResult.Write > 0);
        Assert.Contains("check: dry run; nothing was written", vm.Live.LogText);
        Assert.NotEmpty(vm.Live.Rows);                          // records tailed from the state dir
    }

    [LiveFact]
    public async Task Apply_ThatTheCliRefuses_IsShownAsFailed_WithItsReason()
    {
        // A local NTFS tree is not an array: the CLI's preflight refuses an apply whose inheritance
        // it cannot confirm, before it writes anything in the tree. The console must show that
        // refusal as it is, and must not validate or retry.
        var vm = NewVm(MakeTree(2, 1), Spec());
        await vm.InitializeAsync();
        await vm.BuildPlanAsync();
        await vm.CheckAsync();
        vm.ConfirmText = "data tree";
        Assert.True(vm.CanApply, vm.ApplyBlockedReason);
        await vm.ApplyAsync();

        var apply = vm.Step(StepKind.Apply);
        Assert.Equal(StepState.Failed, apply.State);
        Assert.Equal(1, apply.ExitCode);
        Assert.Contains("apply: preflight refused", vm.Live.LogText);
        Assert.Equal(StepState.Pending, vm.Step(StepKind.Validate).State);
        Assert.False(vm.IsBusy);
    }

    [LiveFact]
    public async Task ForceStoppedCheck_ResumesFromItsCheckpoint_AndEndsWithTheSameCounts()
    {
        var root = MakeTree(200, 100);
        var vm = NewVm(root, Spec());
        vm.WorkersText = "1";
        await vm.InitializeAsync();
        await vm.BuildPlanAsync();
        Assert.True(vm.PlanReady, vm.Step(StepKind.Plan).Note);

        var checking = vm.CheckAsync();
        var records = Path.Combine(vm.RunFolderPath, "check-1", "records.jsonl");
        for (var i = 0; i < 300 && !(File.Exists(records) && new FileInfo(records).Length > 20000); i++) await Task.Delay(20);
        vm.ForceStop();
        await checking;

        Assert.Equal(StepState.Stopped, vm.Step(StepKind.Check).State);
        Assert.True(vm.CanResume);

        await vm.ResumeAsync();
        Assert.Equal(StepState.Succeeded, vm.Step(StepKind.Check).State);
        Assert.Equal(1 + 200 + 20000, vm.CheckResult!.Objects);       // one run's worth of objects, none lost or doubled in the counts
    }
}

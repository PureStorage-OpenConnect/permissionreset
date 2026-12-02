using PermissionReset.Smb.Gui.Services;
using PermissionReset.Smb.Gui.ViewModels;

namespace PermissionReset.Smb.Gui.Tests;

// Next 1 (Copy permissions from) and the hand-off of Next 2: the inspector's groups, "Use as source",
// the two slots with their counts and Clear, and Check target.
public class CopyFromTests
{
    static readonly ToolPaths Tools = new("C:\\t\\permissionreset-smb.exe", "C:\\t\\build-spec.exe");
    const string Root = "\\\\srv\\share";

    static ExploreViewModel Make(string? deny = null)
    {
        var lister = new FakeLister();
        lister.Folders[Root] = [new("dept", Root + "\\dept", true, false), new("plain.txt", Root + "\\plain.txt", false, false), new("mine.txt", Root + "\\mine.txt", false, false)];
        var runner = new FakeRunner
        {
            Script = c => new ToolResult(0, string.Join("\n", c.Args.Skip(1).Select(p => p.EndsWith("mine.txt")
                ? Sds.Line(p, Sds.Raw(0x0004, Sds.Allow(Sds.Admins, flags: 0), new PermissionReset.Smb.Core.Ace(1, 0, 0x1f01ff, Sds.Alice), Sds.Inherited(Sds.Everyone)), true)
                : Sds.Line(p, Sds.Raw(0x0004, Sds.Inherited(Sds.Everyone)), true))), ""),
        };
        return new ExploreViewModel(lister, new Inspector(runner, Tools), new SidNames(new FakeLookup().With(Sds.Admins, "BUILTIN", "Administrators")),
            () => throw new InvalidOperationException());
    }

    static async Task<ExploreViewModel> Opened()
    {
        var vm = Make();
        vm.ShareRoot = Root;
        await vm.LoadRootCommand.ExecuteAsync(null);
        return vm;
    }

    [Fact]
    public async Task TheEntries_AreSplitIntoOwnAndInherited_WithTheirCounts()
    {
        var vm = await Opened();
        await vm.SelectAsync(vm.Roots[0].Children[1]);                        // mine.txt: 2 own, 1 inherited
        Assert.Equal(2, vm.OwnAces.Count);
        Assert.Single(vm.InheritedAces);
        Assert.Equal("Own entries (2)", vm.OwnHeader);
        Assert.Equal("Inherited entries (1) · copied here for reading, not stored on mine.txt", vm.InheritedHeader);
        Assert.All(vm.OwnAces, a => Assert.False(a.Inherited));
    }

    [Fact]
    public async Task ADeny_AddsTheNoteThatItWinsOverAnAllow_AndAnAllowOnlyObjectDoesNot()
    {
        var vm = await Opened();
        await vm.SelectAsync(vm.Roots[0].Children[1]);
        Assert.Equal("A deny wins over an allow.", vm.DenyNote);
        await vm.SelectAsync(vm.Roots[0].Children[2]);
        Assert.Equal("", vm.DenyNote);
    }

    [Fact]
    public async Task TheRawBlock_HoldsEveryEntry_OnItsOwnLine_ForCopySddl()
    {
        var vm = await Opened();
        await vm.SelectAsync(vm.Roots[0].Children[1]);
        var lines = vm.RawText.Split(Environment.NewLine);
        Assert.Equal(3, lines.Length);
        Assert.All(lines, l => Assert.StartsWith("D  ", l));
    }

    [Fact]
    public async Task UseAsSource_FillsTheSlotOfTheSelectionsKind_AndTheSlotSaysHowManyEntriesItHas()
    {
        var vm = await Opened();
        await vm.SelectAsync(vm.Roots[0].Children[1]);                        // a file
        vm.UseAsSourceCommand.Execute(null);
        Assert.Equal(Root + "\\mine.txt", vm.FileSource);
        Assert.Equal("", vm.FolderSource);
        Assert.Equal("2 own, 1 inherited", vm.FileSourceSummary);

        await vm.SelectAsync(vm.Roots[0].Children[0]);                        // a folder
        vm.UseAsSourceCommand.Execute(null);
        Assert.Equal(Root + "\\dept", vm.FolderSource);
        Assert.Equal("0 own, 1 inherited. Folders will keep only what they inherit.", vm.FolderSourceSummary);
    }

    [Fact]
    public async Task ASourceWithNoOwnEntry_SaysFilesKeepOnlyWhatTheyInherit()
    {
        var vm = await Opened();
        await vm.SelectAsync(vm.Roots[0].Children[2]);                        // plain.txt
        vm.UseAsSourceCommand.Execute(null);
        Assert.Equal("0 own, 1 inherited. Files will keep only what they inherit.", vm.FileSourceSummary);
    }

    [Fact]
    public async Task Clear_EmptiesOneSlot_AndItsSummary()
    {
        var vm = await Opened();
        await vm.SelectAsync(vm.Roots[0].Children[1]);
        vm.UseAsSourceCommand.Execute(null);
        vm.ClearFileSourceCommand.Execute(null);
        Assert.Equal(("", ""), (vm.FileSource, vm.FileSourceSummary));
    }

    [Fact]
    public async Task ATypedPath_HasNoSummary_BecauseItsEntriesWereNeverRead()
    {
        var vm = await Opened();
        vm.FileSource = Root + "\\typed.txt";
        Assert.Equal("", vm.FileSourceSummary);
    }

    [Fact]
    public async Task TheSelectionsInspectCommand_IsShownForTheCommandLine()
    {
        var vm = await Opened();
        await vm.SelectAsync(vm.Roots[0].Children[2]);
        Assert.Contains("permissionreset-smb.exe", vm.InspectCommandText);
        Assert.Contains(" inspect ", vm.InspectCommandText);
        Assert.Contains("plain.txt", vm.InspectCommandText);
    }

    [Fact]
    public async Task CheckTarget_HandsOffWithTheCheckFlag_AndUseInRunWithout()
    {
        var vm = await Opened();
        var seen = new List<(string, string, bool)>();
        vm.SetHandoff((s, t, check) => { seen.Add((s, t, check)); return Task.CompletedTask; });
        vm.SpecPath = "C:\\s\\spec.yaml";
        Assert.False(vm.CheckTargetCommand.CanExecute(null));                 // no target yet
        vm.TargetRoot = " \\\\srv\\target ";
        Assert.True(vm.CheckTargetCommand.CanExecute(null));
        await vm.CheckTargetCommand.ExecuteAsync(null);
        await vm.UseInRunCommand.ExecuteAsync(null);
        Assert.Equal([("C:\\s\\spec.yaml", "\\\\srv\\target", true), ("C:\\s\\spec.yaml", "\\\\srv\\target", false)], seen);
    }
}

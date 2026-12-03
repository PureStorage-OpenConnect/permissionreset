using PermissionReset.Smb.Core;
using PermissionReset.Smb.Gui.Services;
using PermissionReset.Smb.Gui.ViewModels;

namespace PermissionReset.Smb.Gui.Tests;

// Lazy tree badges (docs/plan-smb-gui.md open question 13): only the rows on screen and one screen
// ahead are read, in one inspect call per scroll stop, cached by path, never guessed.
public class BadgeLoaderTests
{
    static readonly ToolPaths Tools = new("C:\\t\\permissionreset-smb.exe", "C:\\t\\build-spec.exe");

    static string Answer(string path) => path switch
    {
        _ when path.EndsWith("prot") => Sds.Line(path, Sds.Raw(0x1004, Sds.Allow(Sds.Admins)), true),
        _ when path.EndsWith("mixed") => Sds.Line(path, Sds.Raw(0x0004, Sds.Allow(Sds.Admins), Sds.Inherited(Sds.Everyone)), true),
        _ when path.EndsWith("aud") => Sds.Line(path, Sds.RawAudited(0x0004, Sds.Inherited(Sds.Everyone)), true),
        _ when path.EndsWith("bad") => Sds.ErrorLine(path, "Access is denied"),
        _ => Sds.Line(path, Sds.Raw(0x0004, Sds.Inherited(Sds.Everyone)), true),
    };

    static (BadgeLoader Loader, FakeRunner Runner, List<(string, Badge)> Events) Make()
    {
        var runner = new FakeRunner { Script = c => new ToolResult(0, string.Join("\n", c.Args.Skip(1).Select(Answer)), "") };
        var loader = new BadgeLoader(new Inspector(runner, Tools));
        var events = new List<(string, Badge)>();
        loader.Changed += (p, b) => events.Add((p, b));
        return (loader, runner, events);
    }

    [Fact]
    public async Task ARow_IsNotRead_UntilItHasBeenAskedFor_AndThenShowsItsFormAndAudit()
    {
        var (loader, _, _) = Make();
        Assert.Equal("not read", loader.Get("\\\\s\\a").Text);
        await loader.RequestAsync(["\\\\s\\prot", "\\\\s\\mixed", "\\\\s\\aud", "\\\\s\\plain", "\\\\s\\bad"]);
        Assert.Equal(("protected", "protected", false), (loader.Get("\\\\s\\prot").Text, loader.Get("\\\\s\\prot").Kind, loader.Get("\\\\s\\prot").Audited));
        Assert.Equal(("explicit + inherited", "mixed"), (loader.Get("\\\\s\\mixed").Text, loader.Get("\\\\s\\mixed").Kind));
        Assert.True(loader.Get("\\\\s\\aud").Audited);
        Assert.Equal("inherits", loader.Get("\\\\s\\plain").Text);
        var bad = loader.Get("\\\\s\\bad");
        Assert.Equal(("unreadable", "Access is denied"), (bad.Text, bad.Error));
    }

    [Fact]
    public async Task AskingForTheSameRowsAgain_ReadsNothing()
    {
        var (loader, runner, _) = Make();
        await loader.RequestAsync(["\\\\s\\a", "\\\\s\\b"]);
        await loader.RequestAsync(["\\\\S\\A", "\\\\s\\b", "\\\\s\\a"]);          // same paths, other case: cached by path
        Assert.Single(runner.Calls);
        Assert.Equal(2, loader.CachedCount);
    }

    [Fact]
    public async Task OnlyTheNewRows_AreReadOnTheNextScrollStop()
    {
        var (loader, runner, _) = Make();
        await loader.RequestAsync(["\\\\s\\a", "\\\\s\\b"]);
        await loader.RequestAsync(["\\\\s\\b", "\\\\s\\c"]);
        Assert.Equal(["inspect", "\\\\s\\c"], runner.Calls[1].Args.ToArray());
    }

    [Fact]
    public async Task ManyRows_AreOneCall_OfAtMostFiftyPaths_NearestFirst()
    {
        var (loader, runner, _) = Make();
        var rows = Enumerable.Range(0, 120).Select(i => $"\\\\s\\p{i}").ToList();
        await loader.RequestAsync(rows);
        var call = Assert.Single(runner.Calls);
        Assert.Equal(BadgeLoader.MaxPaths, call.Args.Count - 1);
        Assert.Equal(rows.Take(50), call.Args.Skip(1));
        Assert.Equal("not read", loader.Get(rows[60]).Text);                     // beyond the window: not guessed
    }

    [Fact]
    public async Task ARowIsReading_WhileItsCallRuns_AndEveryChangeIsReported()
    {
        var (loader, _, events) = Make();
        await loader.RequestAsync(["\\\\s\\a"]);
        Assert.Equal([BadgeState.Reading, BadgeState.Read], events.Select(e => e.Item2.State).ToArray());
    }

    [Fact]
    public async Task ANewerRequest_CancelsTheOlderCall_AndItsRowsGoBackToNotRead()
    {
        var release = new TaskCompletionSource();
        var calls = 0;
        var runner = new GateRunner(async (c, ct) =>
        {
            if (Interlocked.Increment(ref calls) == 1) await release.Task.WaitAsync(ct);   // the first call never finishes by itself
            return new ToolResult(0, string.Join("\n", c.Args.Skip(1).Select(Answer)), "");
        });
        var loader = new BadgeLoader(new Inspector(runner, Tools));
        var first = loader.RequestAsync(["\\\\s\\old1", "\\\\s\\old2"]);
        Assert.Equal(BadgeState.Reading, loader.Get("\\\\s\\old1").State);
        await loader.RequestAsync(["\\\\s\\new1"]);                    // the operator scrolled on
        await first;
        Assert.Equal("not read", loader.Get("\\\\s\\old1").Text);
        Assert.Equal("not read", loader.Get("\\\\s\\old2").Text);
        Assert.Equal("inherits", loader.Get("\\\\s\\new1").Text);
        Assert.Equal(1, loader.CachedCount);                              // nothing of the cancelled call is cached
        release.TrySetResult();
    }

    sealed class GateRunner(Func<CommandLine, CancellationToken, Task<ToolResult>> run) : IToolRunner
    {
        public Task<ToolResult> RunAsync(CommandLine command, CancellationToken ct = default) => run(command, ct);
    }
}

public class TreeBadgeViewModelTests
{
    static readonly ToolPaths Tools = new("C:\\t\\permissionreset-smb.exe", "C:\\t\\build-spec.exe");
    const string Root = "\\\\srv\\share";

    static (ExploreViewModel Vm, FakeRunner Runner) Make(int files = 3)
    {
        var lister = new FakeLister();
        lister.Folders[Root] = [new("dept", Root + "\\dept", true, false),
            .. Enumerable.Range(0, files).Select(i => new DirEntry($"f{i}.txt", $"{Root}\\f{i}.txt", false, false))];
        lister.Folders[Root + "\\dept"] = [new("inner.txt", Root + "\\dept\\inner.txt", false, false)];
        var runner = new FakeRunner
        {
            Script = c => new ToolResult(0, string.Join("\n", c.Args.Skip(1).Select(p =>
                p.EndsWith("f1.txt") ? Sds.Line(p, Sds.Raw(0x0004, Sds.Allow(Sds.Admins), Sds.Inherited(Sds.Everyone)), true)
                : Sds.Line(p, Sds.Raw(0x0004, Sds.Inherited(Sds.Everyone)), true))), ""),
        };
        var vm = new ExploreViewModel(lister, new Inspector(runner, Tools), new SidNames(new FakeLookup()), () => throw new InvalidOperationException());
        return (vm, runner);
    }

    static async Task Open(ExploreViewModel vm)
    {
        vm.ShareRoot = Root;
        await vm.LoadRootCommand.ExecuteAsync(null);
    }

    [Fact]
    public async Task RowsStayNotRead_UntilTheViewAsksForThem()
    {
        var (vm, runner) = Make();
        await Open(vm);
        runner.Calls.Clear();
        Assert.All(vm.Roots[0].Children, c => Assert.Equal("not read", c.BadgeText));
        Assert.Empty(runner.Calls);
    }

    [Fact]
    public async Task TheWindow_IsTheRowsOnScreenAndOneScreenAhead_InOneCall()
    {
        var (vm, runner) = Make(files: 30);
        await Open(vm);
        runner.Calls.Clear();
        var rows = vm.VisibleRows();                                // root, dept, f0..f29
        await vm.RequestBadgesAsync(rows[4], 5);                    // 5 rows on screen: 5 + 5 ahead are read
        var call = Assert.Single(runner.Calls);
        Assert.Equal(rows.Skip(4).Take(10).Select(r => r.FullPath), call.Args.Skip(1));
        Assert.Equal("inherits", rows[4].BadgeText);
        Assert.Equal("not read", rows[20].BadgeText);
    }

    [Fact]
    public async Task ACollapsedFolder_ContributesNoRows()
    {
        var (vm, _) = Make();
        await Open(vm);
        Assert.DoesNotContain(vm.VisibleRows(), r => r.Name == "inner.txt");
        var dept = vm.Roots[0].Children[0];
        await dept.LoadAsync();
        dept.IsExpanded = true;
        Assert.Contains(vm.VisibleRows(), r => r.Name == "inner.txt");
    }

    [Fact]
    public async Task HidingInheritingFiles_KeepsFoldersAndRowsNotReadYet_AndCountsWhatItHides()
    {
        var (vm, _) = Make();
        await Open(vm);
        var root = vm.Roots[0];
        vm.HideInheriting = true;
        Assert.All(root.Children, c => Assert.False(c.IsHidden));             // nothing is read yet: nothing is hidden
        await vm.RequestBadgesAsync(vm.VisibleRows()[0], 10);
        Assert.Equal(["dept", "f1.txt"], root.Children.Where(c => !c.IsHidden).Select(c => c.Name).ToArray());   // f0 and f2 inherit
        Assert.Equal("2 hidden", root.HiddenText);
        vm.HideInheriting = false;
        Assert.All(root.Children, c => Assert.False(c.IsHidden));
        Assert.Equal("", root.HiddenText);
    }

    [Fact]
    public async Task HiddenRows_AreNotAskedFor_AndLoadingANewRoot_ForgetsTheCache()
    {
        var (vm, _) = Make();
        await Open(vm);
        await vm.RequestBadgesAsync(vm.VisibleRows()[0], 10);
        vm.HideInheriting = true;
        Assert.DoesNotContain(vm.VisibleRows(), r => r.Name is "f0.txt" or "f2.txt");
        await Open(vm);                                                         // reload
        Assert.Equal(0, vm.Badges.CachedCount);
        Assert.All(vm.Roots[0].Children, c => Assert.Equal("not read", c.BadgeText));
    }

    [Fact]
    public async Task AReparsePoint_ShowsALinkIcon_AndAFolderAFolderIcon()
    {
        var (vm, _) = Make();
        await Open(vm);
        Assert.Equal(["folder", "file", "file", "file"], vm.Roots[0].Children.Select(c => c.IconKind).ToArray());
        Assert.Equal("link", new TreeNode(vm, "j", "\\\\x\\j", true, true, null).IconKind);
    }
}

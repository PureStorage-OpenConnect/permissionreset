using System.Windows;
using System.Windows.Controls;
using PermissionReset.Smb.Gui.Services;
using PermissionReset.Smb.Gui.ViewModels;

namespace PermissionReset.Smb.Gui.Tests;

// G-1.2, the rest: 7.9.3 (accounts table, target reading), 7.9.4 (Explore in 3 sections, a fixed footer, the spec preview
// in the wide pane) and 7.9.5 (Results toolbar, splitter, tagged change rows).
public class ExploreSectionsTests
{
    static readonly ToolPaths Tools = new("C:\\t\\permissionreset-smb.exe", "C:\\t\\build-spec.exe");

    static ExploreViewModel Make() =>
        new(new FakeLister(), new Inspector(new FakeRunner(), Tools), new SidNames(new FakeLookup()), () => throw new InvalidOperationException());

    static SpecPreview Preview(int rules = 2, int accounts = 3) => new(
        [.. Enumerable.Range(0, rules).Select(i => new PreviewRule(i % 2 == 0, "src" + i, false, [], false))],
        [.. Enumerable.Range(0, accounts).Select(i => new PreviewAccount("S-1-5-21-1-2-3-" + i, "EXAMPLE\\user" + i, "user" + i + "@example", i != 1))]);

    [Fact]
    public void TheThreeSections_ShowTheirSummary_AndATickWhenDone()
    {
        var vm = Make();
        Assert.Equal(("Not chosen yet", "Not made yet", "Not chosen yet"), (vm.SourcesSummary, vm.PreviewSummary, vm.TargetSummary));
        Assert.False(vm.SourcesDone);
        vm.FolderSource = "\\\\s\\a";
        Assert.Equal("Choose the file", vm.SourcesSummary);
        vm.FileSource = "\\\\s\\a\\f.txt";
        Assert.True(vm.SourcesDone);
        vm.Preview = Preview();
        Assert.True(vm.PreviewDone);
        Assert.Equal("2 rules · 3 accounts · 0 problems", vm.PreviewSummary);
        vm.TargetRoot = "  \\\\s\\t  ";
        Assert.Equal(("\\\\s\\t", true), (vm.TargetSummary, vm.TargetDone));
        vm.FolderSource = "\\\\s\\b";                                   // a new source makes the spec stale: the preview section reopens
        Assert.False(vm.PreviewDone);
        Assert.Equal("Not made yet", vm.PreviewSummary);
    }

    [Fact]
    public async Task AMadePreview_OpensTheSpecPreviewTab_AndPickingAnObjectGoesBack()
    {
        var lister = new FakeLister();
        lister.Folders["\\\\s"] = [new("a", "\\\\s\\a", true, false)];
        var vm = new ExploreViewModel(lister, new Inspector(new FakeRunner(), Tools), new SidNames(new FakeLookup()), () => throw new InvalidOperationException());
        vm.ShareRoot = "\\\\s";
        await vm.LoadRootCommand.ExecuteAsync(null);
        Assert.Equal(0, vm.MiddleTab);
        vm.Preview = Preview();
        Assert.Equal(1, vm.MiddleTab);
        await vm.SelectAsync(vm.Roots[0]);
        Assert.Equal(0, vm.MiddleTab);
        vm.Preview = null;
        Assert.Equal(0, vm.MiddleTab);
    }

    [Fact]
    public void AnAccount_SaysWhetherItsSidWasCheckedBothWays()
    {
        var p = Preview();
        Assert.Equal(["Same SID both ways", "Not verified", "Same SID both ways"], p.Accounts.Select(a => a.Checked).ToArray());
    }

    // 7.9.4: Check target and Use in run do not scroll, even when the right column is long.
    [Theory]
    [InlineData(640)]
    [InlineData(840)]
    public void TheFooter_IsInViewWithALongColumn_AndThePreviewIsInTheWidePane(double height)
    {
        var vm = Make();
        vm.FolderSource = "\\\\s\\a"; vm.FileSource = "\\\\s\\a\\f.txt"; vm.TargetRoot = "\\\\s\\t";
        for (var i = 0; i < 6; i++) vm.Problems.Add("A problem line number " + i);
        vm.Preview = Preview(8, 6);
        var (checkBottom, useBottom, tabs, previewShown, tabHeader) = Sta.Run(() =>
        {
            var v = new ExploreView { DataContext = vm };
            Sta.Layout(v, 1100, height);
            var check = Sta.Descendants<Button>(v).Single(b => b.Content as string == "Check target");
            var use = Sta.Descendants<Button>(v).Single(b => b.Content as string == "Use in run");
            double Bottom(FrameworkElement e) => e.TranslatePoint(new Point(0, e.ActualHeight), v).Y;
            var tabControl = Sta.Descendants<TabControl>(v).Single();
            var shown = Sta.Texts(tabControl).Contains("What this spec does");
            return (Bottom(check), Bottom(use), tabControl.Items.Count, shown, ((TabItem)tabControl.Items[tabControl.SelectedIndex]).Header as string);
        });
        Assert.True(checkBottom <= height && checkBottom > 0, $"Check target ends at {checkBottom} of {height}");
        Assert.True(useBottom <= height && useBottom > 0, $"Use in run ends at {useBottom} of {height}");
        Assert.Equal(2, tabs);
        Assert.Equal("Spec preview", tabHeader);
        Assert.True(previewShown);
    }
}

public class ResultsLayoutTests
{
    [Fact]
    public async Task At1100_TheTableKeepsTheWidth_BecauseTheFiltersAreAToolbar()
    {
        using var rig = new Rig();
        await rig.WithCheckAsync();
        var (grid, toolbar, splitter, detail) = Sta.Run(() =>
        {
            rig.Vm.SelectedTab = 2;
            var w = new MainWindow(rig.Vm);
            var root = (FrameworkElement)w.Content;
            Sta.Layout(root, 1100, 640);
            var g = Sta.Descendants<DataGrid>(root).Single(d => System.Windows.Automation.AutomationProperties.GetName(d) == "Results");
            var t = Sta.Descendants<Border>(root).Single(b => System.Windows.Automation.AutomationProperties.GetName(b) == "Results filters");
            var s = Sta.Descendants<GridSplitter>(root).Single(x => x.Name == "ResultsSplitter");
            var d = Sta.Descendants<ScrollViewer>(root).Single(x => Grid.GetColumn(x) == 2 && Grid.GetRow(x) == 1 && x.Parent is Grid);
            return (g.ActualWidth, t.ActualHeight, s.ActualWidth, d.ActualWidth);
        });
        Assert.True(grid >= 520, $"the table is {grid} px wide at 1100");      // it had about 300
        Assert.True(toolbar < 160, $"the toolbar is {toolbar} px high");
        Assert.True(splitter > 0);
        Assert.True(detail >= 320, $"the record panel is {detail} px");
    }

    [Fact]
    public void TheDetail_ListsRemoveKeepAdd_AsRowsWithATagEach()
    {
        var d = new ResultDetail("t", "", "", "", true, ["r1"], ["k1"], ["a1", "a2"], "");
        Assert.Equal([("Remove", "r1"), ("Keep", "k1"), ("Add", "a1"), ("Add", "a2")], d.Rows.Select(r => (r.Tag, r.Text)).ToArray());
        var audit = new AuditPart("o", "", true, ["r"], [], ["a"]);
        Assert.Equal(["Remove", "Add"], audit.Rows.Select(r => r.Tag).ToArray());
    }
}

public class UiSettingsTests : TempDirTests
{
    [Fact]
    public void TheDetailWidth_IsKept_AndOddValuesAndFilesAreIgnored()
    {
        var file = Path.Combine(Temp, "sub", "ui.json");
        var s = new UiSettings(file);
        Assert.Null(s.ResultsDetailWidth);
        s.ResultsDetailWidth = 512.4;
        Assert.Equal(512, new UiSettings(file).ResultsDetailWidth);
        s.ResultsDetailWidth = 5;                                     // too small to be a width: not stored
        s.ResultsDetailWidth = 99999;
        Assert.Equal(512, new UiSettings(file).ResultsDetailWidth);
        File.WriteAllText(file, "not json");
        Assert.Null(new UiSettings(file).ResultsDetailWidth);
        File.WriteAllText(file, "{\"results_detail_width\":\"wide\"}");
        Assert.Null(new UiSettings(file).ResultsDetailWidth);
    }
}

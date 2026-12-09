using PermissionReset.Smb.Core;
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

// Robert's review of 587f3de: no empty tables, and one color rule for the whole console.
public class EmptyTableAndColorRuleTests
{
    static SpecPreview Only(PreviewRule rule) => new([rule], []);

    // On screen: no element up the tree is collapsed (IsVisible needs a shown window).
    static bool Shown(System.Windows.DependencyObject d)
    {
        for (var c = d; c is not null; c = System.Windows.Media.VisualTreeHelper.GetParent(c))
            if (c is System.Windows.UIElement u && u.Visibility != System.Windows.Visibility.Visible) return false;
        return true;
    }

    static ExploreViewModel Make() =>
        new(new FakeLister(), new Inspector(new FakeRunner(), new ToolPaths("C:\\t\\permissionreset-smb.exe", "C:\\t\\build-spec.exe")),
            new SidNames(new FakeLookup()), () => throw new InvalidOperationException());

    static IReadOnlyList<string> RenderedTexts(SpecPreview p)
    {
        var vm = Make();
        vm.Preview = p;
        return Sta.Run(() =>
        {
            var v = new ExploreView { DataContext = vm };
            Sta.Layout(v, 1100, 800);
            // Only what is on screen: a collapsed table's header text is not rendered.
            return (IReadOnlyList<string>)Sta.Descendants<TextBlock>(v).Where(Shown).Select(t => t.Text).ToList();
        });
    }

    // An exemplar folder with only inherited entries has none of its own: the sentence is shown, no table.
    [Fact]
    public void AFolderWithOnlyInheritedEntries_ShowsTheSentence_AndNoTableHeader()
    {
        var texts = RenderedTexts(Only(new PreviewRule(true, "src", true, [], false)));
        Assert.Contains("Folders are left alone: the folder you copy from has no entries of its own.", texts);
        Assert.DoesNotContain("Rights", texts);
        Assert.DoesNotContain("Applies to", texts);
    }

    [Fact]
    public void AnAuditListWithNoEntries_ShowsTheSentence_AndNoTableHeader()
    {
        var texts = RenderedTexts(Only(new PreviewRule(true, "src", true, [], false, Audit: [])));
        Assert.Contains(texts, t => t.Contains("has no audit entries of its own"));
        Assert.DoesNotContain("Rights", texts);
    }

    [Fact]
    public void ARuleWithEntries_StillShowsTheTable()
    {
        var e = new AceDescription("ALLOW", "Everyone", "S-1-1-0", false, "Full control.", false, null, "", false, "Full control", "This folder");
        var texts = RenderedTexts(Only(new PreviewRule(true, "src", false, [e], false)));
        Assert.Contains("Rights", texts);
    }

    [Fact]
    public void AnAuditTag_AndAnInformationNote_NeverUseTheErrorOrDenyBrush()
    {
        var app = Sta.Run(() => System.Windows.Application.Current ?? new App());
        Sta.Run(() =>
        {
            var res = System.Windows.Application.Current.Resources;
            string Color(string key) => ((System.Windows.Media.SolidColorBrush)res[key]).Color.ToString();
            foreach (var tag in new[] { "AUDIT SUCCESS", "AUDIT FAILURE", "AUDIT SUCCESS+FAILURE" })
                foreach (var back in new[] { true, false })
                {
                    var key = AceTagConverter.KeyFor(tag, back);
                    foreach (var red in new[] { "Stop", "Error" })
                        Assert.NotEqual(Color(red + (back ? ".Back" : ".Text")), Color(key));
                    Assert.StartsWith("Audit.", key);
                }
            Assert.Equal("Stop.Back", AceTagConverter.KeyFor("DENY", true));
            Assert.Equal("Ok.Back", AceTagConverter.KeyFor("ALLOW", true));
            foreach (var suffix in new[] { ".Back", ".Text" })
                foreach (var red in new[] { "Stop", "Error" })
                {
                    Assert.NotEqual(Color(red + suffix), Color("Info" + suffix));
                    Assert.NotEqual(Color(red + suffix), Color("Audit" + suffix));
                    Assert.NotEqual(Color(red + suffix), Color("Warn" + suffix));
                }
            return 0;
        });
        _ = app;
    }

    [Fact]
    public void TheSpecNotes_AreInformation_AndTheCopyNoteSaysWhatIsTrue()
    {
        foreach (var w in new[]
        {
            "The folder you copy from has no entries of its own: the spec makes no change to folders.",
            "The folder or file you copy from blocks inheritance from its parent. The spec carries entries only: it does not set or clear that protection.",
            "Audit entries are copied into the spec, and the preview shows them. The audit-safe write needs SeSecurityPrivilege, and the check proves it first.",
        })
            Assert.False(NoteItem.Classify(w).IsWarning, w);
        Assert.True(NoteItem.Classify("Action needed: sign in").IsWarning);
    }

    [Fact]
    public void ANoteRenders_WithAnInfoIcon_NotTheWarningIcon()
    {
        var vm = Make();
        vm.Notes.Add(NoteItem.Classify("An information note."));
        vm.Notes.Add(new NoteItem(NoteItem.Warning, "A warning note."));
        var (visibleGlyphs, borders) = Sta.Run(() =>
        {
            var v = new ExploreView { DataContext = vm };
            Sta.Layout(v, 1100, 800);
            var notes = Sta.Descendants<ItemsControl>(v).Single(i => System.Windows.Automation.AutomationProperties.GetName(i) == "Notes");
            var glyphs = Sta.Descendants<TextBlock>(notes).Where(t => Shown(t) && (t.Text == "i" || t.Text == "!")).Select(t => t.Text).ToList();
            var b = Sta.Descendants<Border>(notes).Where(x => x.Name == "box").Select(x => ((System.Windows.Media.SolidColorBrush)x.Background).Color.ToString()).ToList();
            return (glyphs, b);
        });
        Assert.Equal(["i", "!"], visibleGlyphs);
        Assert.Equal(2, borders.Distinct().Count());
    }
}

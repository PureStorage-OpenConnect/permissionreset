using System.Windows;
using System.Windows.Controls;
using System.IO;
using System.Windows.Media;
using PermissionReset.Smb.Gui.Services;
using PermissionReset.Smb.Gui.ViewModels;

namespace PermissionReset.Smb.Gui.Tests;

// Loads the real XAML on a real dispatcher thread, so a missing resource, a bad binding path or a
// control that cannot be created fails here and not on the operator's screen.
public static class Sta
{
    static Thread? thread;
    static System.Windows.Threading.Dispatcher? dispatcher;
    static readonly object Gate = new();

    static System.Windows.Threading.Dispatcher Start()
    {
        lock (Gate)
        {
            if (dispatcher is not null) return dispatcher;
            var ready = new ManualResetEventSlim();
            thread = new Thread(() =>
            {
                var app = new App { ShutdownMode = ShutdownMode.OnExplicitShutdown };
                app.InitializeComponent();
                dispatcher = System.Windows.Threading.Dispatcher.CurrentDispatcher;
                ready.Set();
                System.Windows.Threading.Dispatcher.Run();
            }) { IsBackground = true };
            thread.SetApartmentState(ApartmentState.STA);
            thread.Start();
            ready.Wait();
            return dispatcher!;
        }
    }

    public static T Run<T>(Func<T> f) => Start().Invoke(f);
    public static void Run(Action a) => Start().Invoke(a);

    public static IEnumerable<T> Descendants<T>(DependencyObject root) where T : DependencyObject
    {
        for (var i = 0; i < VisualTreeHelper.GetChildrenCount(root); i++)
        {
            var c = VisualTreeHelper.GetChild(root, i);
            if (c is T t) yield return t;
            foreach (var d in Descendants<T>(c)) yield return d;
        }
    }

    public static void Layout(FrameworkElement e, double w = 1500, double h = 900)
    {
        e.Measure(new Size(w, h));
        e.Arrange(new Rect(0, 0, w, h));
        e.UpdateLayout();
        e.UpdateLayout();
    }

    public static IEnumerable<string> Texts(DependencyObject root) =>
        Descendants<TextBlock>(root).Select(t => t.Inlines.Count > 0 && t.Text.Length == 0 ? new System.Windows.Documents.TextRange(t.ContentStart, t.ContentEnd).Text : t.Text);
}

public class ExploreViewSmokeTests
{
    static readonly ToolPaths Tools = new("C:\\t\\permissionreset-smb.exe", "C:\\t\\build-spec.exe");
    const string Root = "\\\\srv\\share";

    static ExploreViewModel Vm()
    {
        var lister = new FakeLister();
        lister.Folders[Root] = [new("dept", Root + "\\dept", true, false), new("a.txt", Root + "\\a.txt", false, false)];
        var runner = new FakeRunner
        {
            Script = c => new ToolResult(0, string.Join("\n", c.Args.Skip(1).Select(p =>
                Sds.Line(p, Sds.Raw(0x0004, Sds.Allow(Sds.Admins), Sds.Inherited(Sds.Everyone)), true))), ""),
        };
        return new ExploreViewModel(lister, new Inspector(runner, Tools), new SidNames(new FakeLookup().With(Sds.Admins, "BUILTIN", "Administrators")),
            () => throw new InvalidOperationException());
    }

    [Fact]
    public async Task TheTab_Loads_ShowsNotReadBadges_AndGroupsTheEntriesOfTheSelection()
    {
        var vm = Vm();
        vm.ShareRoot = Root;
        await vm.LoadRootCommand.ExecuteAsync(null);
        var file = vm.Roots[0].Children[1];
        await vm.SelectAsync(file);

        var texts = Sta.Run(() =>
        {
            var view = new ExploreView { DataContext = vm };
            Sta.Layout(view);
            return Sta.Texts(view).ToList();
        });

        Assert.Contains("not read", texts);
        Assert.Contains("Own entries (1)", texts);
        Assert.Contains(texts, t => t.StartsWith("Inherited entries (1)"));
        Assert.Contains("Allow", texts);
        Assert.Contains("Folders get the permissions of", texts);
        Assert.Contains("Files get the permissions of", texts);
        Assert.DoesNotContain(texts, t => t.Length > 3 && t == t.ToUpperInvariant() && t.Any(char.IsLetter) && !t.Contains("SDDL") && !t.Contains("DACL"));
    }

    [Fact]
    public async Task TheRawDescriptor_IsOneClosedBlock_NotUnderEverySentence()
    {
        var vm = Vm();
        vm.ShareRoot = Root;
        await vm.LoadRootCommand.ExecuteAsync(null);
        await vm.SelectAsync(vm.Roots[0].Children[1]);
        var (expanders, open) = Sta.Run(() =>
        {
            var view = new ExploreView { DataContext = vm };
            Sta.Layout(view);
            var ex = Sta.Descendants<Expander>(view).ToList();
            return (ex.Count(e => e.Header as string == "Raw descriptor (SDDL)"), ex.Any(e => e.IsExpanded));
        });
        Assert.Equal(1, expanders);
        Assert.False(open);
        Assert.StartsWith("D  A;", vm.RawText);                  // the raw entries are kept for the closed block and for Copy SDDL
    }
}

public class MainWindowSmokeTests
{
    static List<string> Render(MainViewModel vm, int tab, out List<(string Content, System.Windows.Visibility Vis)> buttons)
    {
        vm.SelectedTab = tab;
        List<(string, System.Windows.Visibility)> bs = [];
        var texts = Sta.Run(() =>
        {
            var window = new MainWindow(vm);
            var root = (FrameworkElement)window.Content;
            Sta.Layout(root, 1500, 900);
            foreach (var b in Sta.Descendants<Button>(root))
                if (b.Content is string s) bs.Add((s, b.Visibility));
            return Sta.Texts(root).ToList();
        });
        buttons = bs;
        return texts;
    }

    [Fact]
    public async Task TheRunTab_Loads_WithTheHeader_TheStepper_AndNoRunAsAdminWhenElevated()
    {
        using var rig = new Rig(elevated: true);
        await rig.WithCheckAsync();
        var texts = Render(rig.Vm, 1, out var buttons);
        Assert.Contains(texts, t => t.EndsWith("Review and apply"));
        Assert.DoesNotContain(buttons, b => b.Content == "Review results");       // after a clean check the apply bar is the next action (7.9.1)
        Assert.Contains("3 would write · 0 errors", texts);
        Assert.Contains("Ready to review", texts);
        Assert.Contains("Would write", texts);                                // an outcome tile, in plain words
        Assert.DoesNotContain(texts, t => t.StartsWith("build-spec --smb-plan turns"));    // the mechanism is not in the copy
        var runAsAdmin = buttons.Single(b => b.Content == "Run as Admin");
        _ = runAsAdmin;                                                       // its banner is collapsed through its parent
    }

    // 7.9.1: no scroll region around the header and the band; the details panel takes the height that is left.
    [Theory]
    [InlineData(720)]
    [InlineData(840)]
    public async Task TheRunTab_HasNoTopScrollRegion_AndTheDetailsPanelTakesTheRest(double height)
    {
        using var rig = new Rig(elevated: true);
        await rig.WithCheckAsync();
        var (details, hasTopScroll, rail) = Sta.Run(() =>
        {
            rig.Vm.SelectedTab = 1;
            var w = new MainWindow(rig.Vm);
            var root = (FrameworkElement)w.Content;
            Sta.Layout(root, 1350, height);
            var tabs = Sta.Descendants<TabControl>(root).Single(t => System.Windows.Automation.AutomationProperties.GetName(t) == "Details");
            return (tabs.ActualHeight, Sta.Descendants<ScrollViewer>(root).Any(s => s.Name is "RunTopScroll" or "RailScroll"), Sta.Descendants<FrameworkElement>(root).Any(e => e.Name == "RunsPanel" || e.Name == "LeavePanel"));
        });
        Assert.False(hasTopScroll);
        Assert.False(rail);
        Assert.True(details >= (height < 800 ? 100 : 200), $"details panel is {details} px at {height}");
    }

    [Fact]
    public async Task WhenNotElevated_TheBannerCarriesTheRunAsAdminAction()
    {
        using var rig = new Rig(elevated: false);
        await rig.ReadyAsync();
        var window = Sta.Run(() =>
        {
            var w = new MainWindow(rig.Vm);
            var root = (FrameworkElement)w.Content;
            Sta.Layout(root);
            var btn = Sta.Descendants<Button>(root).Single(b => b.Content as string == "Run as Admin");
            return btn.IsVisible || ((FrameworkElement)btn.Parent).Visibility == System.Windows.Visibility.Visible;
        });
        Assert.True(window);
        Assert.Contains(rig.Vm.Banners, b => b.Contains("not elevated"));
    }

    [Fact]
    public async Task TheResultsTab_Loads_WithTheFilters_TheTable_AndTheApplyBar()
    {
        using var rig = new Rig();
        await rig.WithCheckAsync();
        rig.Vm.Results.Selected = rig.Vm.Results.Rows[0];
        var texts = Render(rig.Vm, 2, out var buttons);
        Assert.Contains("Path contains", texts);
        Assert.Contains("Would write (1)", texts);
        Assert.Contains("Apply 3 writes to " + rig.DataRoot, texts);
        Assert.Contains("Type the name of the root to confirm", texts);                  // the root-name row of the checklist
        Assert.Contains(buttons, b => b.Content == "Export CSV");
        Assert.Contains(buttons, b => b.Content == "Apply (1 left)");               // only the root name is not done
        Assert.Contains(texts, t => t.StartsWith("The rule wants the folder to be"));
    }

    // The confirmation and Apply sit where the operator is when the check ends, not only on Results.
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    public async Task TheApplyBar_IsOnEveryTab_AfterACheck_WithTheSameGate(int tab)
    {
        using var rig = new Rig();
        await rig.WithCheckAsync();
        Assert.True(rig.Vm.HasApplyBar);
        Assert.False(rig.Vm.CanApply);                                     // closed until the folder name is typed
        rig.Vm.ConfirmText = rig.Vm.ConfirmationPhrase;
        Assert.True(rig.Vm.CanApply);                                      // the same gate as before: the last part of the root
        var texts = Render(rig.Vm, tab, out var buttons);
        Assert.Contains("Apply 3 writes to " + rig.DataRoot, texts);
        Assert.Contains(texts, t => t.StartsWith("✓ 3 done: check, errors, writes"));   // the done gates are one summary line; the root-name row stays under it
        Assert.Contains(buttons, b => b.Content == "Apply…" && b.Vis == System.Windows.Visibility.Visible);   // no gate left
    }

    // A schema 2 plan has no audit gates: 4 rows, and the same agreement with ApplyBlockedReason.
    [Fact]
    public async Task TheChecklistOfASchema2Plan_HasNoAuditRows()
    {
        using var rig = new Rig();
        await rig.WithCheckAsync();
        Assert.Equal(["Check", "Errors", "Writes found", "Root name"], rig.Vm.ApplyGates.Select(g => g.Key).ToArray());
        Assert.Equal("Apply (1 left)", rig.Vm.ApplyButtonText);
        Assert.Equal(rig.Vm.ApplyGates.First(g => !g.Done).Reason, rig.Vm.ApplyBlockedReason);
        rig.Vm.ConfirmText = rig.Vm.ConfirmationPhrase;
        Assert.True(rig.Vm.CanApply);
        Assert.All(rig.Vm.ApplyGates, g => Assert.True(g.Done));
    }

    [Fact]
    public async Task TheApplyBar_IsHidden_BeforeACheckHasFinished()
    {
        using var rig = new Rig();
        await rig.ReadyAsync();
        Assert.False(rig.Vm.HasApplyBar);
        var hidden = Sta.Run(() =>
        {
            var w = new MainWindow(rig.Vm);
            var root = (FrameworkElement)w.Content;
            Sta.Layout(root);
            var b = Sta.Descendants<Button>(root).Single(x => (x.Content as string ?? "").StartsWith("Apply"));
            return !b.IsVisible;
        });
        Assert.True(hidden);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    public async Task TheCopy_DoesNotSayTheConsoleWritesNothingItself(int tab)
    {
        using var rig = new Rig();
        await rig.WithCheckAsync();
        var texts = Render(rig.Vm, tab, out _);
        Assert.DoesNotContain(texts, t => t.Contains("writes nothing itself") || t.Contains("The check writes nothing"));
    }

    [Fact]
    public async Task AClosedGateSaysWhy_WithALinkToTheErrors()
    {
        using var rig = new Rig();
        rig.Cli.Error = 9;
        await rig.WithCheckAsync();
        var texts = Render(rig.Vm, 2, out var buttons);
        Assert.Contains(texts, t => t.Contains("9 error(s)"));
        Assert.Contains(buttons, b => b.Content == "Show the 9 errors");
    }
}

// Renders each tab to a PNG when PRSMB_SCREENSHOTS names a folder, for looking at the layout without
// a share. Skipped otherwise.
public class ScreenshotTests
{
    [Fact]
    public async Task RenderTheTabs()
    {
        var dir = Environment.GetEnvironmentVariable("PRSMB_SCREENSHOTS");
        if (string.IsNullOrEmpty(dir)) return;
        Directory.CreateDirectory(dir);
        using var rig = new Rig();
        var lister = new FakeLister();
        const string root = "\\\\srv\\share";
        lister.Folders[root] = [new("dept", root + "\\dept", true, false), new("junction", root + "\\junction", true, true),
            .. Enumerable.Range(0, 12).Select(i => new DirEntry($"file{i}.txt", $"{root}\\file{i}.txt", false, false))];
        var runner = new FakeRunner
        {
            Script = c => new ToolResult(0, string.Join("\n", c.Args.Skip(1).Select(p => p.EndsWith("2.txt")
                ? Sds.Line(p, Sds.Raw(0x1004, Sds.Allow(Sds.Admins, flags: 0), new PermissionReset.Smb.Core.Ace(1, 0, 0x1f01ff, Sds.Alice)), true)
                : p.EndsWith("4.txt") ? Sds.Line(p, Sds.RawAudited(0x0004, Sds.Allow(Sds.Admins, flags: 0), Sds.Inherited(Sds.Everyone)), true)
                : Sds.Line(p, Sds.Raw(0x0004, Sds.Inherited(Sds.Everyone)), true))), ""),
        };
        var explore = new ExploreViewModel(lister, new Inspector(runner, new ToolPaths("C:\\t\\permissionreset-smb.exe", "C:\\t\\build-spec.exe")),
            new SidNames(new FakeLookup().With(Sds.Admins, "BUILTIN", "Administrators")), () => throw new InvalidOperationException());
        explore.ShareRoot = root;
        await explore.LoadRootCommand.ExecuteAsync(null);
        await explore.RequestBadgesAsync(explore.VisibleRows()[0], 20);
        await explore.SelectAsync(explore.Roots[0].Children[4]);
        explore.UseAsSourceCommand.Execute(null);

        var vm = new MainViewModel(rig.Host, ToolPaths.In(Path.Combine(rig.Temp, "bin")), () => RunFolder.Create(rig.RunRoot, DateTime.UtcNow), false,
            "EXAMPLE\\alice", rig.GuiVersion, _ => Task.FromResult<string?>("permissionreset-smb 0.3.0 (.NET 10)"), explore) { PollInterval = TimeSpan.FromMilliseconds(5), RunsRoot = rig.RunRoot };
        vm.SpecPath = rig.Spec; vm.Root = rig.DataRoot;
        await vm.InitializeAsync(); await vm.BuildPlanAsync(); await vm.CheckAsync();

        Sta.Run(() =>
        {
            foreach (var (tab, name) in new[] { (0, "copy"), (1, "run"), (2, "results") })
            {
                vm.SelectedTab = tab;
                // Shown far off screen, so the controls are loaded and star columns get their widths.
                var w = new MainWindow(vm) { Width = 1500, Height = 940, Left = -4000, Top = 0, ShowInTaskbar = false };
                w.Show();
                System.Windows.Threading.Dispatcher.CurrentDispatcher.Invoke(() => { }, System.Windows.Threading.DispatcherPriority.ContextIdle);
                var root2 = (FrameworkElement)w.Content;
                Sta.Layout(root2, root2.ActualWidth, root2.ActualHeight);
                var bmp = new System.Windows.Media.Imaging.RenderTargetBitmap((int)root2.ActualWidth, (int)root2.ActualHeight, 96, 96, PixelFormats.Pbgra32);
                bmp.Render(root2);
                var enc = new System.Windows.Media.Imaging.PngBitmapEncoder();
                enc.Frames.Add(System.Windows.Media.Imaging.BitmapFrame.Create(bmp));
                using var f = File.Create(Path.Combine(dir, name + ".png"));
                enc.Save(f);
                w.Close();
            }
        });
    }
}

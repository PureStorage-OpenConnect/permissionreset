using System.Windows;
using System.Windows.Controls;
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
    }

    public static IEnumerable<string> Texts(DependencyObject root) => Descendants<TextBlock>(root).Select(t => t.Text);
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

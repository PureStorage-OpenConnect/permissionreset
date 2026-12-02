using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;
using Microsoft.Win32;
using PermissionReset.Smb.Gui.ViewModels;

namespace PermissionReset.Smb.Gui;

public partial class ExploreView : UserControl
{
    // A scroll stop is 200 ms without a scroll or a resize: then the rows on screen are badged.
    readonly DispatcherTimer settle = new() { Interval = TimeSpan.FromMilliseconds(200) };

    public ExploreView()
    {
        InitializeComponent();
        settle.Tick += (_, _) => { settle.Stop(); RequestBadges(); };
    }

    ExploreViewModel? Vm => DataContext as ExploreViewModel;

    void Tree_Loaded(object sender, RoutedEventArgs e)
    {
        Tree.AddHandler(ScrollViewer.ScrollChangedEvent, new ScrollChangedEventHandler((_, _) => Restart()));
        Tree.AddHandler(TreeViewItem.ExpandedEvent, new RoutedEventHandler((_, _) => Restart()));
        Tree.AddHandler(TreeViewItem.CollapsedEvent, new RoutedEventHandler((_, _) => Restart()));
        Tree.SizeChanged += (_, _) => Restart();
        Restart();
    }

    void Restart() { settle.Stop(); settle.Start(); }

    // The first row on screen and how many rows fit, found from the realized tree items whose header
    // overlaps the viewport. The view model turns that into the window to read.
    void RequestBadges()
    {
        if (Vm is not { } vm || Tree.ActualHeight <= 0) return;
        TreeNode? first = null;
        double firstTop = double.MaxValue, rowHeight = 0;
        var visible = 0;
        foreach (var item in Realized(Tree))
        {
            if (item.DataContext is not TreeNode node || node.IsPlaceholder) continue;
            if (item.Template?.FindName("PART_Header", item) is not FrameworkElement header || !header.IsVisible) continue;
            var top = header.TransformToAncestor(Tree).Transform(new Point(0, 0)).Y;
            var h = Math.Max(1, header.ActualHeight);
            if (top + h < 0 || top > Tree.ActualHeight) continue;
            visible++;
            rowHeight = h;
            if (top < firstTop) { firstTop = top; first = node; }
        }
        if (first is null) return;
        _ = vm.RequestBadgesAsync(first, Math.Max(visible, (int)(Tree.ActualHeight / Math.Max(1, rowHeight))));
    }

    static IEnumerable<TreeViewItem> Realized(ItemsControl parent)
    {
        for (var i = 0; i < parent.Items.Count; i++)
        {
            if (parent.ItemContainerGenerator.ContainerFromIndex(i) is not TreeViewItem tvi) continue;
            yield return tvi;
            if (tvi.IsExpanded) foreach (var c in Realized(tvi)) yield return c;
        }
    }

    void Tree_SelectedItemChanged(object sender, RoutedPropertyChangedEventArgs<object> e)
    {
        if (Vm is { } vm) _ = vm.SelectAsync(e.NewValue as TreeNode);
    }

    void CopySddl_Click(object sender, RoutedEventArgs e)
    {
        if (Vm is { RawText.Length: > 0 } vm)
        {
            try { Clipboard.SetText(vm.RawText); }
            catch (System.Runtime.InteropServices.ExternalException) { vm.Status = "The clipboard was busy; try again."; }
        }
    }

    void BrowseShare_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFolderDialog { Title = "Choose the share or folder to explore" };
        if (dlg.ShowDialog() == true && Vm is { } vm) vm.ShareRoot = dlg.FolderName;
    }

    void BrowseTarget_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFolderDialog { Title = "Choose the share or folder to reset" };
        if (dlg.ShowDialog() == true && Vm is { } vm) vm.TargetRoot = dlg.FolderName;
    }
}

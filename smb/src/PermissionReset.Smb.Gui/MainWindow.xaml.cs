using System.IO;
using System.Collections.Specialized;
using System.ComponentModel;
using System.Diagnostics;
using System.Windows;
using System.Windows.Controls;
using Microsoft.Win32;
using PermissionReset.Smb.Gui.ViewModels;

namespace PermissionReset.Smb.Gui;

public partial class MainWindow : Window
{
    readonly MainViewModel vm;

    public MainWindow(MainViewModel vm)
    {
        this.vm = vm;
        DataContext = vm;
        InitializeComponent();

        // Follow the newest record while the box is ticked; unticking it lets the operator read.
        vm.Live.Rows.CollectionChanged += (_, e) =>
        {
            if (e.Action == NotifyCollectionChangedAction.Add && FollowLatest.IsChecked == true && Records.Items.Count > 0)
                Records.ScrollIntoView(Records.Items[^1]);
        };
        LogBox.TextChanged += (_, _) => LogBox.ScrollToEnd();
        SyncTabs();

        // The list of earlier runs and the leave warning appear at the bottom of the left rail. When
        // what appears does not fit, the window grows to show it, as far as the screen allows; past
        // that the rail scrolls, and what was revealed is scrolled into view.
        vm.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName == nameof(MainViewModel.SelectedTab)) SyncTabs();
            if (e.PropertyName is nameof(MainViewModel.RunsOpen) or nameof(MainViewModel.LeaveWarning))
                Dispatcher.BeginInvoke(FitRail, System.Windows.Threading.DispatcherPriority.Loaded);
        };
    }


    // The Run page's details panel (Latest changes, Log, Commands) keeps at least this much height.
    public const double DetailsMinHeight = 300;

    // What sits above the details panel scrolls instead of squeezing it: its height is capped to what the
    // pane leaves after the details panel's minimum.
    void RunRight_SizeChanged(object sender, SizeChangedEventArgs e) =>
        RunTopScroll.MaxHeight = Math.Max(120, RunRight.ActualHeight - DetailsMinHeight - 8);

    void TabExplore_Click(object sender, RoutedEventArgs e) => vm.SelectedTab = 0;
    void TabRun_Click(object sender, RoutedEventArgs e) => vm.SelectedTab = 1;
    void TabResults_Click(object sender, RoutedEventArgs e) => vm.SelectedTab = 2;

    void More_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { ContextMenu: { } menu } b)
        {
            menu.PlacementTarget = b;
            menu.Placement = System.Windows.Controls.Primitives.PlacementMode.Bottom;
            menu.IsOpen = true;
        }
    }

    // The table sorts by what the view model says (result or path), over all the records, not by the
    // grid's own comparer over what it happens to hold.
    void ResultsGrid_Sorting(object sender, DataGridSortingEventArgs e)
    {
        e.Handled = true;
        if (e.Column.SortMemberPath is "result" or "path") vm.Results.Sort(e.Column.SortMemberPath);
    }

    async void ExportCsv_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new SaveFileDialog { Title = "Export the shown records", Filter = "CSV (*.csv)|*.csv", FileName = "permissionreset-smb-results.csv" };
        if (dlg.ShowDialog(this) != true) return;
        try { await vm.Results.ExportCsvAsync(dlg.FileName); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { vm.Results.Status = $"Could not write the file: {ex.Message}"; }
    }

    void SyncTabs()
    {
        TabExplore.IsChecked = vm.SelectedTab == 0;
        TabRun.IsChecked = vm.SelectedTab == 1;
        TabResults.IsChecked = vm.SelectedTab == 2;
    }
    double? heightBeforeGrowing;
    double grownHeight;

    void FitRail()
    {
        RailScroll.UpdateLayout();
        var revealed = vm.RunsOpen || vm.LeaveWarning.Length > 0;
        if (!revealed)
        {
            // Give back the height that was taken, unless the operator has resized the window since.
            if (heightBeforeGrowing is { } before && Math.Abs(Height - grownHeight) < 1) Height = before;
            heightBeforeGrowing = null;
            return;
        }
        if (WindowState == WindowState.Normal)
        {
            var work = SystemParameters.WorkArea;
            var deficit = RailScroll.ExtentHeight - RailScroll.ViewportHeight;
            var (top, height) = Services.WindowFit.Grow(Top, Height, deficit, work.Top, work.Bottom);
            if (height > Height)
            {
                heightBeforeGrowing ??= Height;
                Top = top;
                Height = height;
                grownHeight = height;
                RailScroll.UpdateLayout();
            }
        }
        // Whatever still does not fit is reached by scrolling: bring the new part into view.
        if (vm.LeaveWarning.Length > 0) LeavePanel.BringIntoView();
        else RunsPanel.BringIntoView();
    }

    protected override void OnClosing(CancelEventArgs e)
    {
        base.OnClosing(e);
        if (!vm.HasRunningProcess) return;

        // A run is not tied to this window: the CLI keeps going if the console closes (it owns its
        // log files), and the apply keeps its checkpoint. Closing is therefore the operator's
        // choice, and the default is to stay open.
        var answer = MessageBox.Show(this,
            "A step is still running.\n\nYes: close the console and leave it running.\nNo: force stop it, then close (a later --resume repeats the work since the last checkpoint).\nCancel: stay open.",
            "Run in progress", MessageBoxButton.YesNoCancel, MessageBoxImage.Warning, MessageBoxResult.Cancel);
        if (answer == MessageBoxResult.Cancel) e.Cancel = true;
        else if (answer == MessageBoxResult.No) vm.ForceStop();
    }

    void BrowseSpec_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFileDialog { Title = "Choose the approved spec", Filter = "Spec (*.yaml;*.yml)|*.yaml;*.yml|All files|*.*" };
        if (dlg.ShowDialog(this) == true) vm.SpecPath = dlg.FileName;
    }

    void BrowseRoot_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFolderDialog { Title = "Choose the root to reset" };
        if (dlg.ShowDialog(this) == true) vm.Root = dlg.FolderName;
    }

    void OpenRunFolder_Click(object sender, RoutedEventArgs e)
    {
        if (vm.RunFolderPath.Length == 0 || !Directory.Exists(vm.RunFolderPath)) return;
        Process.Start(new ProcessStartInfo("explorer.exe", $"\"{vm.RunFolderPath}\"") { UseShellExecute = false });
    }

    void CopyCommands_Click(object sender, RoutedEventArgs e)
    {
        var text = string.Join(Environment.NewLine, vm.Steps.Where(s => s.Command.Length > 0)
            .Select(s => $"REM {s.Number} {s.Title}{Environment.NewLine}{s.Command}"));
        if (text.Length == 0) return;
        try { Clipboard.SetText(text); }
        catch (System.Runtime.InteropServices.COMException) { }   // the clipboard is held by another process
    }

    void RestartAsAdmin_Click(object sender, RoutedEventArgs e)
    {
        if (vm.HasRunningProcess) { MessageBox.Show(this, "Wait for the running step to end, or force stop it, before restarting.", "Run in progress"); return; }
        try
        {
            Process.Start(new ProcessStartInfo(Environment.ProcessPath!) { UseShellExecute = true, Verb = "runas" });
            Application.Current.Shutdown();
        }
        catch (Win32Exception) { }   // the operator declined the elevation prompt
    }
}

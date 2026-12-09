using System.IO;
using System.Collections.Specialized;
using System.ComponentModel;
using System.Diagnostics;
using System.Windows;
using System.Windows.Controls;
using Microsoft.Win32;
using PermissionReset.Smb.Gui.Services;
using PermissionReset.Smb.Gui.ViewModels;

namespace PermissionReset.Smb.Gui;

public partial class MainWindow : Window
{
    readonly MainViewModel vm;
    readonly UiSettings settings = new();

    public MainWindow(MainViewModel vm)
    {
        this.vm = vm;
        DataContext = vm;
        InitializeComponent();
        if (settings.ResultsDetailWidth is { } w) ResultsDetailColumn.Width = new GridLength(w);

        // Follow the newest record while the box is ticked; unticking it lets the operator read.
        vm.Live.Rows.CollectionChanged += (_, e) =>
        {
            if (e.Action == NotifyCollectionChangedAction.Add && FollowLatest.IsChecked == true && Records.Items.Count > 0)
                Records.ScrollIntoView(Records.Items[^1]);
        };
        LogBox.TextChanged += (_, _) => LogBox.ScrollToEnd();
        SyncTabs();

        vm.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName == nameof(MainViewModel.SelectedTab)) SyncTabs();
            if (e.PropertyName == nameof(MainViewModel.RunsOpen)) Dispatcher.BeginInvoke(SyncRunsDialog);
            if (e.PropertyName == nameof(MainViewModel.LeaveWarning)) Dispatcher.BeginInvoke(SyncLeaveDialog);
            if (e.PropertyName == nameof(MainViewModel.HasStarted)) Dispatcher.BeginInvoke(PickDetailsTab);
            if (e.PropertyName == nameof(MainViewModel.ShowDetails)) Dispatcher.BeginInvoke(PickDetailsTab);
        };
        PickDetailsTab();
    }


    // Before the first step the details panel shows the Plan; from the first step it shows Latest changes.
    bool detailsWereStarted;
    void PickDetailsTab()
    {
        if (vm.HasStarted && !detailsWereStarted) DetailsTabs.SelectedItem = TabLatest;
        else if (!vm.HasStarted && vm.ShowDetails) DetailsTabs.SelectedItem = TabPlan;
        detailsWereStarted = vm.HasStarted;
    }

    void ViewPlan_Click(object sender, RoutedEventArgs e) => DetailsTabs.SelectedItem = TabPlan;

    // 7.9.1: All runs and the leave warning are dialogs; the window never resizes itself.
    RunsDialog? runsDialog;
    void SyncRunsDialog()
    {
        if (vm.RunsOpen && runsDialog is null)
        {
            runsDialog = new RunsDialog { Owner = this, DataContext = vm };
            runsDialog.Closed += (_, _) => { runsDialog = null; if (vm.RunsOpen) vm.ToggleRuns(); };
            runsDialog.Show();
        }
        else if (!vm.RunsOpen) runsDialog?.Close();
    }

    bool leaveShown;
    void SyncLeaveDialog()
    {
        if (vm.LeaveWarning.Length == 0 || leaveShown) return;
        leaveShown = true;
        var d = new LeaveDialog { Owner = this, DataContext = vm };
        d.ShowDialog();
        leaveShown = false;
        if (vm.LeaveWarning.Length == 0) return;
        if (d.Leave) _ = vm.ConfirmLeaveAsync(); else vm.StayCommand.Execute(null);
    }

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

    // The detail panel keeps the width the operator dragged it to (7.9.5).
    void ResultsSplitter_DragCompleted(object sender, System.Windows.Controls.Primitives.DragCompletedEventArgs e) =>
        settings.ResultsDetailWidth = ResultsDetailColumn.ActualWidth;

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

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

using System.Windows;
using System.Windows.Controls;
using Microsoft.Win32;
using PermissionReset.Smb.Gui.ViewModels;

namespace PermissionReset.Smb.Gui;

public partial class ExploreView : UserControl
{
    public ExploreView() => InitializeComponent();

    ExploreViewModel? Vm => DataContext as ExploreViewModel;

    void Tree_SelectedItemChanged(object sender, RoutedPropertyChangedEventArgs<object> e)
    {
        if (Vm is { } vm) _ = vm.SelectAsync(e.NewValue as TreeNode);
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

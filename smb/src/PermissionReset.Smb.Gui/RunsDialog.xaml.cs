using System.Windows;

namespace PermissionReset.Smb.Gui;

// 7.9.1: "All runs" is a dialog, not a block that grows the window. The view model's RunsOpen says whether it is open.
public partial class RunsDialog : Window
{
    public RunsDialog() => InitializeComponent();
    void Close_Click(object sender, RoutedEventArgs e) => Close();
}

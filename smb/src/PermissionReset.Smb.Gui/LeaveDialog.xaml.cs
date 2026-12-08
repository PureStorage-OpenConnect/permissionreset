using System.Windows;
using PermissionReset.Smb.Gui.ViewModels;

namespace PermissionReset.Smb.Gui;

// 7.9.1: the leave warning is a dialog. Leave runs the view model's ConfirmLeave; Stay, Esc and the close box stay.
public partial class LeaveDialog : Window
{
    public bool Leave { get; private set; }
    public LeaveDialog() => InitializeComponent();
    void Leave_Click(object sender, RoutedEventArgs e) { Leave = true; Close(); }
    void Stay_Click(object sender, RoutedEventArgs e) => Close();
}

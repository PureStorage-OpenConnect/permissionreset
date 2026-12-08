using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;

namespace PermissionReset.Smb.Gui;

// WheelChaining makes an inner scroll region hand the mouse wheel to the one around it when it can scroll no
// further (docs/plan-smb-gui.md, 7.9.1). A WPF ScrollViewer marks every wheel event handled, also at its end, so
// with the pointer over a list, a grid or a code pane the page behind it never moved. One class handler on
// ScrollViewer covers all of them, since a DataGrid, a ListBox and a TextBox scroll through a ScrollViewer.
public static class WheelChaining
{
    static bool registered;

    public static void Register()
    {
        if (registered) return;
        registered = true;
        EventManager.RegisterClassHandler(typeof(ScrollViewer), UIElement.PreviewMouseWheelEvent, new MouseWheelEventHandler(OnPreviewMouseWheel));
    }

    static void OnPreviewMouseWheel(object sender, MouseWheelEventArgs e)
    {
        if (e.Handled || sender is not ScrollViewer sv || e.Delta == 0) return;
        // Only the innermost scroll region under the pointer decides; an outer one is passed through.
        if (Innermost(e.OriginalSource as DependencyObject) != sv) return;
        if (sv.ScrollableHeight > 0)
        {
            var atTop = sv.VerticalOffset <= 0;
            var atBottom = sv.VerticalOffset >= sv.ScrollableHeight - 0.5;
            if (!(e.Delta > 0 && atTop) && !(e.Delta < 0 && atBottom)) return;      // it can still scroll that way
        }
        if (VisualTreeHelper.GetParent(sv) is not UIElement parent) return;
        e.Handled = true;
        parent.RaiseEvent(new MouseWheelEventArgs(e.MouseDevice, e.Timestamp, e.Delta) { RoutedEvent = UIElement.MouseWheelEvent, Source = sv });
    }

    static ScrollViewer? Innermost(DependencyObject? from)
    {
        for (var d = from; d is not null; d = d is Visual or System.Windows.Media.Media3D.Visual3D ? VisualTreeHelper.GetParent(d) : LogicalTreeHelper.GetParent(d))
            if (d is ScrollViewer s) return s;
        return null;
    }
}

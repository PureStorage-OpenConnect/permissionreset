using System.Globalization;
using System.Windows;
using System.Windows.Data;
using System.Windows.Media;

namespace PermissionReset.Smb.Gui;

// Small value converters for the window. None holds logic worth testing beyond what the view
// models already do; they only map a view-model value to something a control can show.

public sealed class InverseBoolToVisibilityConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) =>
        value is true ? Visibility.Collapsed : Visibility.Visible;
    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => throw new NotSupportedException();
}

public sealed class NonEmptyToVisibilityConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) =>
        value is string { Length: > 0 } ? Visibility.Visible : Visibility.Collapsed;
    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => throw new NotSupportedException();
}

public sealed class NullToVisibilityConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) =>
        value is null ? Visibility.Collapsed : Visibility.Visible;
    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => throw new NotSupportedException();
}

// A bar with no known total is indeterminate; the console never invents one.
public sealed class NullToTrueConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) => value is null;
    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => throw new NotSupportedException();
}

public sealed class NullToZeroConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) => value is double d ? d : 0.0;
    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => throw new NotSupportedException();
}

// Step state to the chip's colors. Text carries the state too, so color is never the only signal.
public sealed class StateToBrushConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        var back = parameter as string == "back";
        var key = (value as string) switch
        {
            "done" => back ? "Ok.Back" : "Ok.Text",
            "failed" => back ? "Error.Back" : "Error.Text",
            "stopped" => back ? "Stop.Back" : "Stop.Text",
            "running" => back ? "Warn.Back" : "Warn.Text",
            _ => back ? "Muted.Back" : "Muted.Text",
        };
        return (Brush)Application.Current.Resources[key];
    }
    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => throw new NotSupportedException();
}

// Shows a tab's content when the selected tab index equals the converter parameter. Both tabs stay
// alive (only collapsed), so the window's named elements exist whichever tab is showing.
public sealed class TabToVisibilityConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) =>
        value is int i && parameter is string p && int.TryParse(p, NumberStyles.Integer, CultureInfo.InvariantCulture, out var want) && i == want
            ? Visibility.Visible : Visibility.Collapsed;
    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => throw new NotSupportedException();
}

public sealed class InverseNonEmptyToVisibilityConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) =>
        value is string { Length: > 0 } ? Visibility.Collapsed : Visibility.Visible;
    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => throw new NotSupportedException();
}

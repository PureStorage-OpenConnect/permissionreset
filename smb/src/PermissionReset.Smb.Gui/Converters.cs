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

// An ACE tag from Core ("ALLOW", "DENY", "AUDIT SUCCESS") shown in sentence case, with its own pair of
// colors: allow green, deny red, audit slate blue. The text always says the type, so color is never alone.
public sealed class AceTagConverter : IValueConverter
{
    public static string Sentence(string tag) =>
        tag.Length == 0 ? tag : char.ToUpperInvariant(tag[0]) + tag[1..].ToLowerInvariant();

    public static string KeyFor(string tag, bool back)
    {
        var t = tag.ToUpperInvariant();
        var pair = t.StartsWith("ALLOW") ? "Ok" : t.StartsWith("DENY") ? "Stop" : t.StartsWith("AUDIT") ? "Audit" : "Muted";
        return $"{pair}.{(back ? "Back" : "Text")}";
    }

    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        var tag = value as string ?? "";
        return (parameter as string) switch
        {
            "back" => Application.Current.Resources[KeyFor(tag, true)],
            "text" => Application.Current.Resources[KeyFor(tag, false)],
            _ => Sentence(tag),
        };
    }
    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => throw new NotSupportedException();
}

// A tree badge's kind ("inherits", "mixed", "protected", "unread", "failed") to its chip colors.
public sealed class BadgeKindConverter : IValueConverter
{
    public static string KeyFor(string kind, bool back) => (kind, back) switch
    {
        ("inherits", true) => "Ok.Back", ("inherits", false) => "Ok.Text",
        ("protected", true) => "Info.Back", ("protected", false) => "Info.Text",
        ("mixed", true) => "Muted.Back", ("mixed", false) => "Muted.Text",
        ("failed", true) => "Error.Back", ("failed", false) => "Error.Text",
        (_, true) => "Surface.Content", _ => "Text.Secondary",
    };

    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) =>
        Application.Current.Resources[KeyFor(value as string ?? "", parameter as string == "back")];
    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => throw new NotSupportedException();
}

// "folder", "file" or "link" to a 16 px line icon. Plain shapes only, no brand artwork.
public sealed class IconKindConverter : IValueConverter
{
    public static string Data(string kind) => kind switch
    {
        "folder" => "M1.5,4 L1.5,13 L14.5,13 L14.5,5.5 L7.5,5.5 L6,3.5 L1.5,3.5 Z",
        "link" => "M2,8 L12,8 M8.5,4.5 L12,8 L8.5,11.5",
        _ => "M3.5,1.5 L9.5,1.5 L12.5,4.5 L12.5,14.5 L3.5,14.5 Z M9.5,1.5 L9.5,4.5 L12.5,4.5",
    };

    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) =>
        Geometry.Parse(Data(value as string ?? "file"));
    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => throw new NotSupportedException();
}

public sealed class ZeroToCollapsedConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) =>
        value is int n && n > 0 ? Visibility.Visible : Visibility.Collapsed;
    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => throw new NotSupportedException();
}

public sealed class BoolToCollapsedWhenTrueConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) =>
        value is true ? Visibility.Collapsed : Visibility.Visible;
    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => throw new NotSupportedException();
}

public sealed class ZeroToVisibleConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) =>
        value is int n && n == 0 ? Visibility.Visible : Visibility.Collapsed;
    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => throw new NotSupportedException();
}

// The run header's state chip: running is orange, done green, failed red, everything else neutral.
public sealed class RunStateBrushConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        var back = parameter as string == "back";
        var pair = (value as string) switch
        {
            "Done" => "Ok",
            "Failed" => "Error",
            "Running" or "Planning" or "Pausing" => "Warn",
            "Paused" or "Stopped" => "Stop",
            _ => "Muted",
        };
        return Application.Current.Resources[$"{pair}.{(back ? "Back" : "Text")}"];
    }
    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => throw new NotSupportedException();
}

public sealed class NullToCollapsedConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) =>
        value is null ? Visibility.Visible : Visibility.Collapsed;
    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => throw new NotSupportedException();
}

// A step's note shows only when the step failed, paused, stopped or is running: the note of a clean
// step repeats what its line and the tiles already say.
public sealed class NoteVisibilityConverter : IMultiValueConverter
{
    public object Convert(object[] values, Type targetType, object parameter, CultureInfo culture) =>
        values is [string { Length: > 0 }, string state] && state is "failed" or "stopped" or "running" ? Visibility.Visible : Visibility.Collapsed;
    public object[] ConvertBack(object value, Type[] targetTypes, object parameter, CultureInfo culture) => throw new NotSupportedException();
}

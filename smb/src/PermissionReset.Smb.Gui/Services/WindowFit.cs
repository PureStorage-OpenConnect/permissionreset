namespace PermissionReset.Smb.Gui.Services;

// WindowFit works out how a window grows when something is revealed that does not fit: down until
// the bottom of the work area, then up until its top, then not at all (the content scrolls). It
// never shrinks a window and never leaves the work area, so it is plain arithmetic and is tested.
public static class WindowFit
{
    public static (double Top, double Height) Grow(double top, double height, double deficit, double workTop, double workBottom)
    {
        if (deficit <= 0.5) return (top, height);
        var needed = Math.Min(height + deficit, workBottom - workTop);
        if (needed <= height) return (top, height);
        var newTop = top;
        if (newTop + needed > workBottom) newTop = Math.Max(workTop, workBottom - needed);
        return (Math.Max(newTop, workTop), needed);
    }
}

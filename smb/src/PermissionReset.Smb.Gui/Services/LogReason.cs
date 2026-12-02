using System.IO;
using System.Text;

namespace PermissionReset.Smb.Gui.Services;

// LogReason reads the last lines the CLI wrote to a step's log, so a failed step can say why in its
// own note instead of only pointing at the output pane. It reads the end of the file only, never
// holds it open, and returns "" when there is nothing to show.
public static class LogReason
{
    public static string Last(string? path, int lines = 2, int maxBytes = 8192)
    {
        if (path is null) return "";
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var take = (int)Math.Min(fs.Length, maxBytes);
            fs.Seek(-take, SeekOrigin.End);
            var buf = new byte[take];
            var n = fs.Read(buf, 0, take);
            var text = Encoding.UTF8.GetString(buf, 0, n);
            var tail = text.Split('\n').Select(l => l.Trim()).Where(l => l.Length > 0).TakeLast(lines);
            return string.Join(" ", tail);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return ""; }
    }
}

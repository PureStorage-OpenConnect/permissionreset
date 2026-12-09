using System.IO;
using System.Text.Json;

namespace PermissionReset.Smb.Gui.Services;

// The few things the console remembers per user: today the width of the Results detail panel (7.9.5). One small JSON
// file under the user's local app data. A missing, unreadable or odd file is no setting, and a write that fails is
// ignored: it is a convenience and never a reason to stop the console.
public sealed class UiSettings(string? path = null)
{
    public const double MinDetailWidth = 320, MaxDetailWidth = 1200;

    readonly string file = path ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "permissionreset-smb-gui", "ui.json");

    public double? ResultsDetailWidth
    {
        get
        {
            try
            {
                if (!File.Exists(file)) return null;
                using var doc = JsonDocument.Parse(File.ReadAllText(file));
                if (doc.RootElement.ValueKind == JsonValueKind.Object
                    && doc.RootElement.TryGetProperty("results_detail_width", out var w) && w.ValueKind == JsonValueKind.Number
                    && w.TryGetDouble(out var v) && v is >= MinDetailWidth and <= MaxDetailWidth) return v;
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or JsonException) { }
            return null;
        }
        set
        {
            if (value is not { } v || v < MinDetailWidth || v > MaxDetailWidth) return;
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(file)!);
                File.WriteAllText(file, JsonSerializer.Serialize(new Dictionary<string, double> { ["results_detail_width"] = Math.Round(v) }));
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
        }
    }
}

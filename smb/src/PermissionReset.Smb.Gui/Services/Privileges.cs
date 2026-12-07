using System.IO;
using System.Text.Json;
using CommunityToolkit.Mvvm.ComponentModel;

namespace PermissionReset.Smb.Gui.Services;

// One line of `permissionreset-smb privileges`: the CLI enables the privilege on its own token and says
// whether it could. "Held" is the useful fact (the token has it and the CLI can enable it); the console
// reads two booleans and computes nothing (plan 7.8, 2).
public sealed record PrivilegeLine(string Privilege, bool Held, bool Enabled, string Error);

public sealed record PrivilegeReading(IReadOnlyList<PrivilegeLine> Lines, string Problem)
{
    public const string Security = "SeSecurityPrivilege", Backup = "SeBackupPrivilege";

    public static PrivilegeReading Unread(string problem) => new([], problem);

    PrivilegeLine? Line(string name) => Lines.FirstOrDefault(l => string.Equals(l.Privilege, name, StringComparison.OrdinalIgnoreCase));

    public bool SecurityEnabled => Line(Security) is { Enabled: true };
    public bool BackupEnabled => Line(Backup) is { Enabled: true };
    public bool Read => Lines.Count > 0;
    public string SecurityError => Line(Security)?.Error ?? "";

    // Parse reads the CLI's JSON lines. A line that is not JSON, or names no privilege, is ignored.
    public static PrivilegeReading Parse(string stdout)
    {
        var lines = new List<PrivilegeLine>();
        foreach (var raw in stdout.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var text = raw.Trim();
            if (text.Length == 0) continue;
            try
            {
                using var doc = JsonDocument.Parse(text);
                var r = doc.RootElement;
                if (r.ValueKind != JsonValueKind.Object || !r.TryGetProperty("privilege", out var n) || n.ValueKind != JsonValueKind.String) continue;
                bool Flag(string k) => r.TryGetProperty(k, out var v) && v.ValueKind == JsonValueKind.True;
                lines.Add(new PrivilegeLine(n.GetString()!, Flag("held"), Flag("enabled"),
                    r.TryGetProperty("error", out var e) && e.ValueKind == JsonValueKind.String ? e.GetString() ?? "" : ""));
            }
            catch (JsonException) { }
        }
        return new PrivilegeReading(lines, lines.Count == 0 ? "The CLI printed no privilege lines." : "");
    }
}

// PrivilegeReader asks the CLI. The console references Core only and reads no token itself.
public static class PrivilegeReader
{
    public static CommandLine Command(ToolPaths tools) => new(tools.Cli, ["privileges"]);

    public static async Task<PrivilegeReading> ReadAsync(IToolRunner runner, ToolPaths tools, CancellationToken ct = default)
    {
        ToolResult r;
        try { r = await runner.RunAsync(Command(tools), ct); }
        catch (Exception e) when (e is System.ComponentModel.Win32Exception or InvalidOperationException or IOException)
        { return PrivilegeReading.Unread($"Could not run {ToolPaths.CliName} privileges: {e.Message}"); }
        // Exit 1 means a privilege is not enabled; its lines still say which. Anything else with no
        // lines is a failure to ask.
        var reading = PrivilegeReading.Parse(r.Stdout);
        return reading.Read ? reading : PrivilegeReading.Unread(r.Stderr.Trim().Length > 0 ? r.Stderr.Trim() : reading.Problem);
    }
}

// PrivilegeStatus is the chip: always shown, read at start and again before each run. The run console
// and the "Copy permissions from…" tab show the same instance.
public sealed partial class PrivilegeStatus(Func<Task<PrivilegeReading>>? read = null) : ObservableObject
{
    [ObservableProperty, NotifyPropertyChangedFor(nameof(Text)), NotifyPropertyChangedFor(nameof(Tooltip)), NotifyPropertyChangedFor(nameof(IsEnabled)),
     NotifyPropertyChangedFor(nameof(IsKnown))] PrivilegeReading? reading;

    public bool IsKnown => Reading is { Read: true };
    public bool IsEnabled => Reading is { SecurityEnabled: true };

    public string Text => Reading switch
    {
        null => "SeSecurityPrivilege: not read yet",
        { Read: false } => "SeSecurityPrivilege: could not be read",
        { SecurityEnabled: true } => "SeSecurityPrivilege: available",
        _ => "SeSecurityPrivilege: not available",
    };

    public string Tooltip => Reading switch
    {
        null => "The console asks the CLI at start and before each run. It has not been asked yet.",
        { Read: false } r => r.Problem,
        { SecurityEnabled: true } => "The CLI enabled SeSecurityPrivilege on its own token, so it can read and write audit (SACL) entries.",
        var r => string.IsNullOrEmpty(r.SecurityError)
            ? "The CLI could not enable SeSecurityPrivilege. Use Run as Admin, or an account with the Manage auditing and security log right."
            : $"The CLI could not enable SeSecurityPrivilege: {r.SecurityError}",
    };

    // Reads through the CLI and keeps the answer. With no reader (a console started without one) nothing is
    // known, and nothing is refused on that account: the CLI's own refusal still stands.
    public async Task RefreshAsync()
    {
        if (read is null) return;
        Reading = await read();
    }

    // True when a schema 3 plan must be refused: the CLI was asked and SeSecurityPrivilege is not enabled.
    // An answer that could not be read counts as not enabled, since nothing proves it.
    public bool ShouldRefuse => read is not null && Reading is { } r && (!r.Read || !r.SecurityEnabled);

    public const string RefusalMessage =
        "This plan sets audit (SACL) entries, which needs SeSecurityPrivilege. This console's token does not hold it. " +
        "Use Run as Admin, or an account with the Manage auditing and security log right, and build the plan again.";
}

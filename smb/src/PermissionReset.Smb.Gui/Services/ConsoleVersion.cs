using System.Reflection;

namespace PermissionReset.Smb.Gui.Services;

// The version label in the header and the window title. It reads the assembly's informational version
// ("0.4.0+77f512f0..." when built from a commit) and shows "v0.4.0 (77f512f)": the release number and the
// short commit. A build with no commit shows just "v0.4.0". The console never invents a version.
public static class ConsoleVersion
{
    public const int ShortCommitLength = 7;

    public static string Label(Assembly assembly)
    {
        var info = assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion
                   ?? assembly.GetName().Version?.ToString(3) ?? "unknown";
        return Format(info);
    }

    public static string Format(string informational)
    {
        var plus = informational.IndexOf('+');
        var version = plus < 0 ? informational : informational[..plus];
        var commit = plus < 0 ? "" : informational[(plus + 1)..];
        if (commit.Length > ShortCommitLength) commit = commit[..ShortCommitLength];
        return commit.Length == 0 ? $"v{version}" : $"v{version} ({commit})";
    }
}

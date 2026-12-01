using System.Text;

namespace PermissionReset.Smb.Gui.Services;

// CommandLine is one child process the console starts: the exact executable and arguments. What the
// operator reads in the "Command" pane is Display, the same string the process is started from, so
// a screen never shows something other than what runs (plan 1: "every screen shows the exact CLI
// command it drives").
public sealed record CommandLine(string Exe, IReadOnlyList<string> Args)
{
    public string Display => string.Join(' ', new[] { Quote(Exe) }.Concat(Args.Select(Quote)));

    // Quote is the CommandLineToArgvW rule: backslashes are literal except in front of a quote, and
    // an argument with a space, tab or quote is wrapped. Two quoting mistakes are common (a trailing
    // backslash in a path, an embedded quote), so both are handled and tested.
    public static string Quote(string arg)
    {
        if (arg.Length > 0 && arg.IndexOfAny([' ', '\t', '\n', '\v', '"']) < 0) return arg;
        var sb = new StringBuilder("\"");
        var backslashes = 0;
        foreach (var c in arg)
        {
            if (c == '\\') { backslashes++; continue; }
            if (c == '"') sb.Append('\\', backslashes * 2 + 1).Append('"');
            else sb.Append('\\', backslashes).Append(c);
            backslashes = 0;
        }
        sb.Append('\\', backslashes * 2).Append('"');
        return sb.ToString();
    }

    // ShellProblem is why this command cannot be started through cmd.exe's redirection (the process
    // host lets cmd open the log files so the child owns them), or null. Inside double quotes cmd
    // still expands %NAME%, and a quote or control character cannot be carried at all. Windows paths
    // cannot hold a quote; a percent sign is legal but rare, and refusing it is safer than letting a
    // file name become an environment lookup.
    public string? ShellProblem()
    {
        foreach (var a in Args.Prepend(Exe))
        {
            foreach (var c in a)
            {
                if (c == '%') return $"\"{a}\" contains a percent sign, which cmd.exe would expand; rename the path, or run the command yourself";
                if (c == '"') return $"\"{a}\" contains a double quote";
                if (char.IsControl(c)) return $"\"{a}\" contains a control character";
            }
        }
        return null;
    }
}

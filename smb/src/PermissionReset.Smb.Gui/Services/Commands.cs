using System.IO;
using System.Globalization;

namespace PermissionReset.Smb.Gui.Services;

// ToolPaths names the two executables the console drives. Both ship in the same release zip as the
// GUI and are found next to it; nothing is searched for on PATH, so the console never runs a
// binary the operator did not put there.
public sealed record ToolPaths(string Cli, string BuildSpec)
{
    public const string CliName = "permissionreset-smb.exe";
    public const string BuildSpecName = "build-spec.exe";

    public static ToolPaths In(string directory) =>
        new(Path.Combine(directory, CliName), Path.Combine(directory, BuildSpecName));

    // Missing lists what is not there, in the words the banner shows.
    public IReadOnlyList<string> Missing()
    {
        var m = new List<string>();
        if (!File.Exists(Cli)) m.Add($"{CliName} was not found next to the console ({Path.GetDirectoryName(Cli)})");
        if (!File.Exists(BuildSpec)) m.Add($"{BuildSpecName} was not found next to the console ({Path.GetDirectoryName(BuildSpec)})");
        return m;
    }
}

// CommandBuilder is the only place a command line is made. Every flag is one the CLI documents
// (smb/README.md); the console adds none of its own. Options go before PLAN.json ROOT, as the CLI's
// parser requires.
// SaclOptions are the flags a schema 3 plan adds to check, validate and apply (plan 7.8, 1 and 3): the
// folder the CLI creates and removes its probe in (null = ROOT), the root SACL protected choice, and the
// directory the probe's events are kept in. A schema 2 plan passes none of them.
public sealed record SaclOptions(string? ProbeDir, bool RootSaclProtected, string EvidenceDir)
{
    public string[] Args
    {
        get
        {
            var a = new List<string>();
            if (!string.IsNullOrWhiteSpace(ProbeDir)) { a.Add("--probe-dir"); a.Add(ProbeDir.Trim()); }
            if (RootSaclProtected) a.Add("--root-sacl-protected");
            a.Add("--evidence-dir"); a.Add(EvidenceDir);
            return [.. a];
        }
    }
}

public sealed class CommandBuilder(ToolPaths tools, int workers)
{
    string Workers => workers.ToString(CultureInfo.InvariantCulture);

    // build-spec --smb-plan SPEC.yaml: the plan JSON on stdout, errors on stderr. The spec has one
    // parser, in Go; the console never reads YAML.
    public CommandLine BuildPlan(string spec) => new(tools.BuildSpec, ["--smb-plan", spec]);

    public CommandLine PlanSummary(string plan) => new(tools.Cli, ["plan", plan]);

    // check writes nothing. --state-dir gives the console status.json, records.jsonl and a
    // checkpoint to resume from.
    public CommandLine Check(string plan, string root, string stateDir, bool resume = false, SaclOptions? sacl = null) =>
        new(tools.Cli, ["check", "--state-dir", stateDir, .. Flag(resume, "--resume"), "--workers", Workers, .. sacl?.Args ?? [], plan, root]);

    // The fresh check after an apply: --validate makes the exit code 1 unless every object is ok.
    public CommandLine Validate(string plan, string root, string stateDir, bool resume = false, SaclOptions? sacl = null) =>
        new(tools.Cli, ["check", "--validate", "--state-dir", stateDir, .. Flag(resume, "--resume"), "--workers", Workers, .. sacl?.Args ?? [], plan, root]);

    // apply writes. --checkpoint is what --resume continues from; --records names the record file
    // (a non-resume run refuses a record file that already holds records).
    public CommandLine Apply(string plan, string root, string checkpoint, string records, bool resume = false, SaclOptions? sacl = null) =>
        new(tools.Cli, ["apply", "--checkpoint", checkpoint, "--records", records, .. Flag(resume, "--resume"), "--workers", Workers, .. sacl?.Args ?? [], plan, root]);

    static string[] Flag(bool on, string flag) => on ? [flag] : [];

    // ConfirmationPhrase is what the operator types before an apply: the last part of the root
    // (the share name for \\server\share, the folder name otherwise), so the confirmation names
    // what is about to be written rather than being a word the operator learns to type blindly.
    public static string ConfirmationPhrase(string root)
    {
        var t = root.Trim().TrimEnd('\\', '/');
        var i = t.LastIndexOfAny(['\\', '/']);
        var last = i >= 0 ? t[(i + 1)..] : t;
        return last.Length > 0 ? last : t;
    }
}

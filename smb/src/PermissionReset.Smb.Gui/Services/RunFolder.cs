using System.IO;
using System.Globalization;
using System.Security.Cryptography;

namespace PermissionReset.Smb.Gui.Services;

public sealed record StepPaths(string Dir, string Log);

// RunFolder is one run's directory under %LOCALAPPDATA%\permissionreset-smb\gui-runs\. It keeps
// the exact inputs the run used (a copy of the spec, the plan build-spec made) and every step's
// state and logs, so an operator or a maintainer can see afterwards what was run. A check state dir
// must not exist or be empty, so every fresh start of a check gets a numbered dir of its own
// (check-1, check-2, ...), and the log the shell opens for the child lives beside it, never inside.
public sealed class RunFolder
{
    readonly Dictionary<string, int> counters = new();
    readonly Dictionary<string, int> resumes = new();

    public string Path { get; }

    RunFolder(string path) => Path = path;

    public static string DefaultRoot() => System.IO.Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "permissionreset-smb", "gui-runs");

    public static RunFolder Create(string root, DateTime utcNow)
    {
        var name = utcNow.ToString("yyyyMMdd'T'HHmmss'Z'", CultureInfo.InvariantCulture);
        var path = System.IO.Path.Combine(root, name);
        for (var n = 2; Directory.Exists(path); n++) path = System.IO.Path.Combine(root, $"{name}-{n}");
        Directory.CreateDirectory(path);
        return new RunFolder(path);
    }

    public string SpecCopy => Combine("spec.yaml");
    public string Plan => Combine("plan.json");
    public string PlanLog => Combine("build-spec.log");
    public string PlanSummaryLog => Combine("plan-summary.log");
    public string ApplyCheckpoint => Combine("apply.checkpoint");
    public string ApplyRecords => Combine("apply.records.jsonl");

    // PeekStep is what NextStep will return, so a screen can show the exact command of a step
    // before it starts.
    public StepPaths PeekStep(string kind)
    {
        var n = counters.GetValueOrDefault(kind) + 1;
        return new StepPaths(Combine($"{kind}-{n}"), Combine($"{kind}-{n}.log"));
    }

    public StepPaths NextStep(string kind)
    {
        var p = PeekStep(kind);
        counters[kind] = counters.GetValueOrDefault(kind) + 1;
        return p;
    }

    // ResumeLog is the log of a resumed segment, which keeps its state dir.
    public string ResumeLog(string stateDir)
    {
        var n = resumes[stateDir] = resumes.GetValueOrDefault(stateDir) + 1;
        return $"{stateDir}.resume-{n}.log";
    }

    public string ApplyLog => Combine("apply.log");
    public string ApplyResumeLog() => ResumeLog(Combine("apply"));

    string Combine(string name) => System.IO.Path.Combine(Path, name);

    public static string Sha256(string file)
    {
        using var s = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        return Convert.ToHexStringLower(SHA256.HashData(s));
    }
}

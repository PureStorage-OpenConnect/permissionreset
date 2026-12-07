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

    // Open takes over a run folder an earlier window (or an earlier console) made, so a new check
    // gets the next numbered state dir and a resumed segment the next log number rather than
    // overwriting one. It only counts names; it reads and changes nothing in the folder.
    public static RunFolder Open(string path)
    {
        var folder = new RunFolder(path);
        foreach (var entry in Directory.EnumerateFileSystemEntries(path))
        {
            var name = System.IO.Path.GetFileName(entry);
            var m = System.Text.RegularExpressions.Regex.Match(name, @"^(?<base>.+?)\.resume-(?<n>\d+)\.log$");
            if (m.Success)
            {
                var key = System.IO.Path.Combine(path, m.Groups["base"].Value);
                folder.resumes[key] = Math.Max(folder.resumes.GetValueOrDefault(key), int.Parse(m.Groups["n"].Value, CultureInfo.InvariantCulture));
                continue;
            }
            m = System.Text.RegularExpressions.Regex.Match(name, @"^(?<kind>check|validate|evidence)-(?<n>\d+)$");
            if (m.Success && Directory.Exists(entry))
            {
                var kind = m.Groups["kind"].Value;
                folder.counters[kind] = Math.Max(folder.counters.GetValueOrDefault(kind), int.Parse(m.Groups["n"].Value, CultureInfo.InvariantCulture));
            }
        }
        return folder;
    }

    // gui-run.json holds what the console knew when it made the run (the root, the workers, the
    // spec's and the plan's hashes); gui-steps.jsonl is its journal of the processes it started.
    // Both are the console's own notes about its own run folder. Neither is read by the CLI.
    public string MetaFile => Combine("gui-run.json");
    public string JournalFile => Combine("gui-steps.jsonl");

    // Journal appends one line about a process the console started. A failure to write it is
    // ignored: it is a note for a later window, and never a reason to stop a run.
    public void Journal(string ev, string step, int pid, int? exit = null, bool killed = false)
    {
        var time = DateTime.UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", CultureInfo.InvariantCulture);
        try { File.AppendAllText(JournalFile, JournalEntry.Line(new JournalEntry(ev, step, pid, time, exit, killed))); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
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

    // The CLI wants a new or empty --evidence-dir for every process that writes evidence, so each start of a
    // check, a validate or an apply on a schema 3 plan gets the next numbered one (evidence-1, evidence-2, ...).
    public string PeekEvidence() => Combine($"evidence-{counters.GetValueOrDefault("evidence") + 1}");

    public string NextEvidence()
    {
        var p = PeekEvidence();
        counters["evidence"] = counters.GetValueOrDefault("evidence") + 1;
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

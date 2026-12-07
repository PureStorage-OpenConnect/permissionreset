using System.Globalization;
using System.IO;
using System.Text.Json;
using PermissionReset.Smb.Gui.ViewModels;

namespace PermissionReset.Smb.Gui.Services;

// RunMeta is gui-run.json: what the console knew when it made a run folder. The root is here
// because an apply keeps no run.json of its own; the hashes are what the console showed.
// The fields after Created are the G-2 choices of a schema 3 plan (plan 7.8): they are absent in a run folder an
// earlier console made, and read as their defaults. The order acknowledgement carries the plan's hash by sitting
// beside PlanSha256, and its time.
public sealed record RunMeta(int Schema, string Root, int Workers, string SpecSha256, string PlanSha256, string Created,
    int? PlanSchema = null, string? ProbeDir = null, bool RootSaclProtected = false,
    string? TargetArray = null, string? TargetBasis = null, string? OperatorTarget = null,
    bool FlashBladeAccepted = false, string? OrderAcknowledgedAt = null)
{
    static readonly JsonSerializerOptions Json = new() { PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower, WriteIndented = true };

    public static RunMeta? Read(string runFolder)
    {
        try { return JsonSerializer.Deserialize<RunMeta>(File.ReadAllText(System.IO.Path.Combine(runFolder, "gui-run.json")), Json); }
        catch (Exception e) when (e is IOException or JsonException or UnauthorizedAccessException) { return null; }
    }

    // Write replaces the file through a temp name and a rename, so a reader never sees half of it.
    // A failure is returned, not thrown: the notes are help for a later window, never a reason to
    // stop a run.
    public string? Write(string file)
    {
        try
        {
            var tmp = file + ".tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(this, Json));
            File.Move(tmp, file, overwrite: true);
            return null;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return e.Message; }
    }
}

// One line of gui-steps.jsonl: a process the console started ("start", with its pid and start time),
// and how it ended ("end", with its exit code, or killed by the operator). A start with no end is a
// process that was running when the journal was last written.
public sealed record JournalEntry(string Event, string Step, int Pid, string Time, int? Exit, bool Killed)
{
    static readonly JsonSerializerOptions Json = new() { PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower };

    public DateTime TimeUtc => DateTime.TryParse(Time, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out var t) ? t : DateTime.MinValue;

    public static string Line(JournalEntry e) => JsonSerializer.Serialize(e, Json) + "\n";

    public static IReadOnlyList<JournalEntry> Read(string runFolder)
    {
        var list = new List<JournalEntry>();
        string[] lines;
        try { lines = File.ReadAllLines(System.IO.Path.Combine(runFolder, "gui-steps.jsonl")); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return list; }
        foreach (var l in lines)
        {
            try { if (JsonSerializer.Deserialize<JournalEntry>(l, Json) is { } e) list.Add(e); }
            catch (JsonException) { }          // a torn last line
        }
        return list;
    }
}

public sealed record LiveProcess(int Pid, DateTime StartUtc);

// StepSummary is what the files of a run folder say about one step.
public sealed record StepSummary(StepKind Kind, StepState State, int? ExitCode, string Note, string? Dir, LiveProcess? Live, string? ResumeBlocked)
{
    public bool Resumable => State == StepState.Stopped && ResumeBlocked is null;
}

public sealed record RunSummary(string Path, string Name, DateTime? Created, string Root, int Workers, IReadOnlyList<StepSummary> Steps,
    string? Problem, string Headline)
{
    public bool CanOpen => Problem is null;
    public StepSummary Step(StepKind kind) => Steps[(int)kind];
    public StepSummary? LiveStep => Steps.FirstOrDefault(s => s.Live is not null);
    public string Display => $"{Name}  {Headline}";
}

// RunCatalog reads run folders (%LOCALAPPDATA%\permissionreset-smb\gui-runs\*) and says where each
// one stands, from the files the CLI and the console wrote and nothing else. A check or validate
// state dir has the CLI's run.json (its state, and the pid and start time of its last segment); an
// apply has no run.json, so the console's journal and the last line of the apply log answer instead.
// A run.json that says "running" while its process is gone is an interrupted run: it was killed,
// crashed or lost with a restart, and can be resumed from the CLI's own checkpoint. It reads, it
// never writes, and it never decides an outcome: every state here is the CLI's own word or its
// exit code.
public static class RunCatalog
{
    // cliRunning says whether any permissionreset-smb process runs on this machine. It decides one
    // case only: an apply of an older console, which kept no record of its process. When it is
    // not supplied that case stays unresolved (not resumable).
    public static IReadOnlyList<RunSummary> List(string root, Func<int, DateTime, bool> alive, Func<bool>? cliRunning = null, int max = 40)
    {
        if (!Directory.Exists(root)) return [];
        return Directory.EnumerateDirectories(root)
            .OrderByDescending(d => System.IO.Path.GetFileName(d), StringComparer.Ordinal)
            .Take(max)
            .Select(d => Inspect(d, alive, cliRunning))
            .ToList();
    }

    public static RunSummary Inspect(string path, Func<int, DateTime, bool> alive, Func<bool>? cliRunning = null)
    {
        var name = System.IO.Path.GetFileName(path);
        var meta = RunMeta.Read(path);
        var check = StateDirStep(path, StepKind.Check, "check", alive);
        var validate = StateDirStep(path, StepKind.Validate, "validate", alive);
        var apply = ApplyStep(path, alive, cliRunning);
        var plan = PlanStep(path);

        var root = FirstNonEmpty(meta?.Root, check.Manifest?.Root, validate.Manifest?.Root);
        var workers = meta?.Workers ?? check.Manifest?.Workers ?? validate.Manifest?.Workers ?? 16;
        IReadOnlyList<StepSummary> steps = [plan, check.Step, apply, validate.Step];

        string? problem = null;
        if (plan.State != StepState.Succeeded) problem = "The plan was never finished, or it is not a DACL-only plan. Start a new run.";
        else if (root.Length == 0) problem = "This run folder does not record its root (no check was started). Start a new run.";
        else if (PlanMismatch(path, meta, check.Manifest, validate.Manifest) is { } mismatch) problem = mismatch;

        return new RunSummary(path, name, ParseName(name), root, workers is >= 1 and <= 256 ? workers : 16, steps, problem, Headline(steps));
    }

    static string Headline(IReadOnlyList<StepSummary> steps)
    {
        var last = steps.LastOrDefault(s => s.State != StepState.Pending);
        if (last is null) return "empty";
        var label = last.State switch
        {
            StepState.Succeeded => "done",
            StepState.Failed => "failed",
            StepState.Stopped => last.ResumeBlocked is null ? "interrupted, can resume" : "interrupted",
            StepState.Running => last.Live is not null ? "running now" : "running",
            _ => "not run",
        };
        var title = last.Kind switch { StepKind.Plan => "plan", StepKind.Check => "check", StepKind.Apply => "apply", _ => "validate" };
        return $"{title} {label}";
    }

    static string FirstNonEmpty(params string?[] values) => values.FirstOrDefault(v => !string.IsNullOrEmpty(v)) ?? "";

    static DateTime? ParseName(string name)
    {
        var stamp = name.Length >= 16 ? name[..16] : name;
        return DateTime.TryParseExact(stamp, "yyyyMMdd'T'HHmmss'Z'", CultureInfo.InvariantCulture,
            DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out var t) ? t : null;
    }

    // ----- plan -----

    static StepSummary PlanStep(string path)
    {
        var plan = System.IO.Path.Combine(path, "plan.json");
        var summary = System.IO.Path.Combine(path, "plan-summary.log");
        var ok = File.Exists(plan) && PlanInfo.Read(plan).Refusal is null && File.Exists(summary) && new FileInfo(summary).Length > 0;
        if (ok) return new StepSummary(StepKind.Plan, StepState.Succeeded, 0, "The plan is valid.", null, null, null);
        var started = File.Exists(plan) || File.Exists(System.IO.Path.Combine(path, "build-spec.log"));
        return new StepSummary(StepKind.Plan, started ? StepState.Failed : StepState.Pending, null, "", null, null, null);
    }

    static string? PlanMismatch(string path, RunMeta? meta, ManifestInfo? a, ManifestInfo? b)
    {
        string actual;
        try { actual = RunFolder.Sha256(System.IO.Path.Combine(path, "plan.json")); }
        catch (IOException) { return "plan.json cannot be read."; }
        foreach (var expected in new[] { meta?.PlanSha256, a?.PlanSha256, b?.PlanSha256 })
            if (!string.IsNullOrEmpty(expected) && !string.Equals(expected, actual, StringComparison.OrdinalIgnoreCase))
                return "plan.json is not the plan this run was made with (its hash differs from the one recorded). Start a new run.";
        return null;
    }

    // ----- check and validate: the CLI's own run.json -----

    sealed record StateDirResult(StepSummary Step, ManifestInfo? Manifest);

    sealed record ManifestInfo(string State, string Root, int Workers, string PlanSha256, int? LastExit, string? LastEnd, int LastPid, DateTime? LastStart)
    {
        public static ManifestInfo? Read(string stateDir)
        {
            try
            {
                using var fs = new FileStream(System.IO.Path.Combine(stateDir, "run.json"), FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                using var doc = JsonDocument.Parse(fs);
                var r = doc.RootElement;
                if (r.ValueKind != JsonValueKind.Object) return null;
                string? last = null; int? exit = null; string? end = null; var pid = 0; DateTime? start = null;
                if (r.TryGetProperty("segments", out var segs) && segs.ValueKind == JsonValueKind.Array && segs.GetArrayLength() > 0)
                {
                    var s = segs[segs.GetArrayLength() - 1];
                    end = Str(s, "end");
                    exit = s.TryGetProperty("exit", out var x) && x.ValueKind == JsonValueKind.Number && x.TryGetInt32(out var xi) ? xi : null;
                    pid = s.TryGetProperty("pid", out var p) && p.ValueKind == JsonValueKind.Number && p.TryGetInt32(out var pi) ? pi : 0;
                    last = Str(s, "process_start");
                    if (last is not null && DateTime.TryParse(last, CultureInfo.InvariantCulture,
                            DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out var t)) start = t;
                }
                else return new ManifestInfo(Str(r, "state") ?? "", Str(r, "root") ?? "", 16, Str(r, "plan_sha256") ?? "", null, null, 0, null);
                return new ManifestInfo(Str(r, "state") ?? "", Str(r, "root") ?? "",
                    r.TryGetProperty("workers", out var w) && w.ValueKind == JsonValueKind.Number && w.TryGetInt32(out var wi) ? wi : 16,
                    Str(r, "plan_sha256") ?? "", exit, end, pid, start);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or JsonException) { return null; }
        }

        static string? Str(JsonElement e, string name) =>
            e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
    }

    // The newest numbered state dir of a kind (check-3 over check-2): an earlier one was a start
    // that was replaced by a later, fresh start.
    static StateDirResult StateDirStep(string path, StepKind kind, string prefix, Func<int, DateTime, bool> alive)
    {
        var best = Directory.EnumerateDirectories(path, prefix + "-*")
            .Select(d => (Dir: d, N: int.TryParse(System.IO.Path.GetFileName(d)[(prefix.Length + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out var n) ? n : -1))
            .Where(x => x.N > 0)
            .OrderByDescending(x => x.N)
            .FirstOrDefault();
        if (best.Dir is null) return new(new StepSummary(kind, StepState.Pending, null, "", null, null, null), null);

        var m = ManifestInfo.Read(best.Dir);
        if (m is null)
            return new(new StepSummary(kind, StepState.Failed, null, "The step's run.json is missing: the CLI did not get as far as starting its run. Run it again.", best.Dir, null, null), null);

        switch (m.State)
        {
            case "completed":
                return new(new StepSummary(kind, StepState.Succeeded, m.LastExit ?? 0, "", best.Dir, null, null), m);
            case "failed":
                return new(new StepSummary(kind, StepState.Failed, m.LastExit, "", best.Dir, null, null), m);
            case "stopped":
                return new(new StepSummary(kind, StepState.Stopped, m.LastExit, "The CLI stopped at a checkpoint. Resume continues from it.", best.Dir, null, null), m);
            case "running" or "stopping":
                if (m.LastEnd is null && m.LastStart is { } start && m.LastPid > 0 && alive(m.LastPid, start))
                    return new(new StepSummary(kind, StepState.Running, null,
                        $"Still running (pid {m.LastPid}), started outside this window. This console is following its files.", best.Dir, new LiveProcess(m.LastPid, start), null), m);
                return new(new StepSummary(kind, StepState.Stopped, null,
                    "Interrupted: its run.json still says running, but the process is gone (it was killed, crashed or the machine restarted). Resume continues from the CLI's checkpoint and repeats the work since it.",
                    best.Dir, null, null), m);
            default:
                return new(new StepSummary(kind, StepState.Failed, m.LastExit, $"run.json has an unknown state \"{m.State}\".", best.Dir, null, null), m);
        }
    }

    // ----- apply: the journal, then the CLI's own closing line in its log -----

    static StepSummary ApplyStep(string path, Func<int, DateTime, bool> alive, Func<bool>? cliRunning)
    {
        var checkpoint = System.IO.Path.Combine(path, "apply.checkpoint");
        var records = System.IO.Path.Combine(path, "apply.records.jsonl");
        var journal = JournalEntry.Read(path).Where(e => e.Step == "apply").ToList();
        var logs = Directory.EnumerateFiles(path, "apply*.log").ToList();
        if (journal.Count == 0 && logs.Count == 0 && !File.Exists(checkpoint) && !File.Exists(records))
            return new StepSummary(StepKind.Apply, StepState.Pending, null, "", null, null, null);

        var marker = LastApplyLine(logs);
        if (journal.Count > 0)
        {
            var last = journal[^1];
            if (last.Event == "end")
            {
                if (last.Killed) return Interrupted("Force stopped.", null);
                if (last.Exit == 0) return new StepSummary(StepKind.Apply, StepState.Succeeded, 0, "", null, null, null);
                if (last.Exit is not null) return new StepSummary(StepKind.Apply, StepState.Failed, last.Exit, "", null, null, null);
                // An end with no exit code (a process that was not our child): the log decides below.
            }
            else if (last.Pid > 0 && alive(last.Pid, last.TimeUtc))
            {
                return new StepSummary(StepKind.Apply, StepState.Running, null,
                    $"Still running (pid {last.Pid}), started outside this window. This console is following its files.", null, new LiveProcess(last.Pid, last.TimeUtc), null);
            }
            // A start with no end and the process gone: the console closed or the machine
            // restarted. The CLI's last words say whether it got to the end first.
        }
        if (marker == "apply: complete") return new StepSummary(StepKind.Apply, StepState.Succeeded, 0, "The apply's log ends with \"apply: complete\".", null, null, null);
        if (marker == "apply: incomplete") return new StepSummary(StepKind.Apply, StepState.Failed, null, "The apply's log ends with \"apply: incomplete\".", null, null, null);
        if (journal.Count > 0) return Interrupted("Interrupted: the apply process is gone and its log has no closing line.", null);

        // An older console kept no record of its process. If no permissionreset-smb.exe runs on this
        // machine at all, this apply is not still going, so it is interrupted like any other.
        if (cliRunning is not null)
        {
            if (!cliRunning())
                return Interrupted("Interrupted: the apply's log has no closing line and no permissionreset-smb.exe is running on this machine, so it is not still going.", null);
            return Interrupted("Interrupted, or still running: its log has no closing line.",
                "A permissionreset-smb.exe is running on this machine, and this console cannot tell whether it is this apply. Wait for it to end (or end it in Task Manager), then open the run again.");
        }
        return Interrupted("Interrupted, or still running: this run was made by an earlier console that kept no record of its apply process.",
            "This console cannot tell whether that apply is still running. Look for permissionreset-smb.exe in Task Manager first. Once it is gone, resume with the command line (apply --resume with this run's checkpoint).");

        static StepSummary Interrupted(string note, string? blocked) =>
            new(StepKind.Apply, StepState.Stopped, null, note + (blocked is null ? " Resume continues from the CLI's checkpoint and repeats the work since it." : ""), null, null, blocked);
    }

    // The newest apply log (apply.log, apply.resume-N.log) and the last line the CLI wrote to it.
    static string LastApplyLine(IReadOnlyList<string> logs)
    {
        var newest = logs.OrderByDescending(File.GetLastWriteTimeUtc).FirstOrDefault();
        if (newest is null) return "";
        try
        {
            using var fs = new FileStream(newest, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var take = (int)Math.Min(fs.Length, 4096);
            fs.Seek(-take, SeekOrigin.End);
            var buf = new byte[take];
            var n = fs.Read(buf, 0, take);
            var lines = System.Text.Encoding.UTF8.GetString(buf, 0, n).Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            return lines.Length == 0 ? "" : lines[^1];
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return ""; }
    }
}

using System.IO;
using System.Text;
using System.Text.Json;

namespace PermissionReset.Smb.Gui.Services;

// FileTail reads what a running child appends to a file, from a remembered offset. The child owns
// the file and keeps writing, so every open shares read, write and delete; a line is returned only
// once its newline has arrived (a hard kill or a slow flush can leave half a line).
public sealed class FileTail(string path)
{
    long offset;
    readonly List<byte> pending = [];

    public string Path => path;

    // TakePending returns the unterminated last line, if any, and forgets it. It is called once the
    // writer has exited, when no newline is coming.
    public string? TakePending()
    {
        if (pending.Count == 0) return null;
        var text = Encoding.UTF8.GetString(pending.ToArray()).TrimEnd('\r');
        pending.Clear();
        return text.Length == 0 ? null : text;
    }

    // ReadLines returns the complete lines written since the last call, reading at most maxBytes.
    // It returns the number of bytes consumed through bytesRead so a caller can tell a catch-up read
    // (more waiting) from an idle file.
    public IReadOnlyList<string> ReadLines(int maxBytes, out int bytesRead)
    {
        bytesRead = 0;
        FileStream fs;
        try { fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete); }
        catch (Exception e) when (e is FileNotFoundException or DirectoryNotFoundException) { return []; }
        catch (IOException) { return []; }          // opened exclusively for a moment; the next poll retries
        catch (UnauthorizedAccessException) { return []; }
        using (fs)
        {
            if (fs.Length < offset) { offset = 0; pending.Clear(); }   // truncated or replaced: start over
            fs.Seek(offset, SeekOrigin.Begin);
            var buf = new byte[Math.Min(maxBytes, Math.Max(0, fs.Length - offset))];
            var n = fs.Read(buf, 0, buf.Length);
            offset += n;
            bytesRead = n;
            var lines = new List<string>();
            var start = 0;
            for (var i = 0; i < n; i++)
            {
                if (buf[i] != (byte)'\n') continue;
                pending.AddRange(buf.AsSpan(start, i - start).ToArray());
                var line = Encoding.UTF8.GetString(pending.ToArray()).TrimEnd('\r');
                pending.Clear();
                lines.Add(line);
                start = i + 1;
            }
            pending.AddRange(buf.AsSpan(start, n - start).ToArray());
            return lines;
        }
    }
}

// RecordRow is one line of a records file, the part the console shows. Unknown fields are ignored
// and a missing one is empty: the console displays what the CLI wrote and never decides anything
// from a record.
public sealed record RecordRow(string Outcome, string Path, bool IsDir, string Rule, string Form, string Detail)
{
    public string Kind => IsDir ? "dir" : "file";

    public static RecordRow? Parse(string line)
    {
        if (line.Length == 0) return null;
        try
        {
            using var doc = JsonDocument.Parse(line);
            var r = doc.RootElement;
            if (r.ValueKind != JsonValueKind.Object || !r.TryGetProperty("outcome", out _)) return null;   // e.g. the {"probe": ...} line
            return new RecordRow(Str(r, "outcome"), Str(r, "path"),
                r.TryGetProperty("is_dir", out var d) && d.ValueKind == JsonValueKind.True,
                Str(r, "rule"), Str(r, "form"), Str(r, "detail"));
        }
        catch (JsonException) { return null; }
    }

    static string Str(JsonElement e, string name) =>
        e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : "";
}

// RunStatus is status.json (docs/plan-smb-run-control.md 4.2), as far as the console reads it.
public sealed record RunStatus(string State, long Objects, long RatePerSec, IReadOnlyDictionary<string, long> Outcomes,
    long NotProcessed, long DirsQueued, long DirsDone, IReadOnlyList<string> Current, long? PreviousTotal,
    ProbeResult? Probe = null, TargetReading? Target = null)
{
    public long Count(string outcome) => Outcomes.GetValueOrDefault(outcome);

    // Read returns null when there is no readable status.json yet. The CLI replaces the file with a
    // rename, which on Windows can briefly refuse an open, so a failed open is retried.
    public static RunStatus? Read(string stateDir, int attempts = 3)
    {
        var file = System.IO.Path.Combine(stateDir, "status.json");
        for (var i = 0; i < attempts; i++)
        {
            try
            {
                using var fs = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                using var doc = JsonDocument.Parse(fs);
                return Parse(doc.RootElement);
            }
            catch (Exception e) when (e is FileNotFoundException or DirectoryNotFoundException) { return null; }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or JsonException)
            {
                if (i + 1 < attempts) Thread.Sleep(20);
            }
        }
        return null;
    }

    public static RunStatus Parse(JsonElement r)
    {
        var outcomes = new Dictionary<string, long>();
        if (r.TryGetProperty("outcomes", out var o) && o.ValueKind == JsonValueKind.Object)
            foreach (var p in o.EnumerateObject()) outcomes[p.Name] = Long(p.Value);
        var current = new List<string>();
        if (r.TryGetProperty("current", out var c) && c.ValueKind == JsonValueKind.Array)
            foreach (var e in c.EnumerateArray()) if (e.ValueKind == JsonValueKind.String) current.Add(e.GetString()!);
        return new RunStatus(
            r.TryGetProperty("state", out var s) && s.ValueKind == JsonValueKind.String ? s.GetString()! : "",
            Prop(r, "objects"), Prop(r, "rate_per_sec"), outcomes, Prop(r, "not_processed"),
            Prop(r, "dirs_queued"), Prop(r, "dirs_done"), current,
            r.TryGetProperty("previous_total", out var pt) && pt.ValueKind == JsonValueKind.Number ? pt.GetInt64() : null,
            ProbeResult.From(r), TargetReading.From(r));
    }

    static long Prop(JsonElement r, string name) => r.TryGetProperty(name, out var v) ? Long(v) : 0;
    static long Long(JsonElement v) => v.ValueKind == JsonValueKind.Number && v.TryGetInt64(out var n) ? n : 0;
}

// PlanInfo is what the console takes from plan.json: its schema, and (for the one refusal that is
// about the plan's own fields) the first rule that sets an owner or a group. build-spec writes schema 2
// for a DACL-only spec and schema 3 when any rule sets sacl:; both run here (plan 7.8, 1). The owner
// and group check loads the plan with Core's Plan, which the console already references; if the plan
// cannot be loaded that way the console says nothing of its own and `plan`'s message stands.
public sealed record PlanInfo(int? Schema, string? OwnerGroupRule = null, PlanPreview? Preview = null)
{
    public const int DaclOnlySchema = 2, SaclSchema = 3;

    public bool HasSacl => Schema == SaclSchema;

    public static PlanInfo Read(string planFile)
    {
        int? schema;
        try
        {
            using var fs = File.OpenRead(planFile);
            using var doc = JsonDocument.Parse(fs);
            schema = doc.RootElement.ValueKind == JsonValueKind.Object
                && doc.RootElement.TryGetProperty("schema", out var s) && s.TryGetInt32(out var n) ? n : null;
        }
        catch (Exception e) when (e is IOException or JsonException) { return new PlanInfo((int?)null); }
        if (schema is not (DaclOnlySchema or SaclSchema)) return new PlanInfo(schema);
        // One load serves the owner and group check and the preview. A plan Core cannot load says nothing of its
        // own here: `plan`'s message stands, and no cards are shown.
        try
        {
            var plan = PermissionReset.Smb.Core.Plan.Load(planFile);
            var og = plan.Rules.Prepend(plan.Default)
                .FirstOrDefault(r => !string.IsNullOrEmpty(r.Owner) || !string.IsNullOrEmpty(r.Group))?.Label;
            return new PlanInfo(schema, og, PlanPreview.From(plan));
        }
        catch (PermissionReset.Smb.Core.PlanException) { return new PlanInfo(schema); }
    }

    public string? Refusal => Schema switch
    {
        DaclOnlySchema or SaclSchema when OwnerGroupRule is { } rule =>
            $"Rule {rule} sets an owner or a group. This console changes access and audit entries only: remove owner and group from the spec, or use the command line.",
        DaclOnlySchema or SaclSchema => null,
        null => "build-spec wrote something that is not a plan (no schema).",
        var n => $"The plan has schema {n}, which this console does not run: use a spec that build-spec --smb-plan turns into a schema 2 or 3 plan, or use the command line.",
    };
}

// The CLI's probe result for the latest check of a schema 3 plan: status.json "probe". The console
// never says "proven" except from one of these (plan 7.8, 3).
public sealed record ProbeResult(bool Passed, string Detail, string Location)
{
    public static ProbeResult? From(JsonElement status)
    {
        if (!status.TryGetProperty("probe", out var p) || p.ValueKind != JsonValueKind.Object) return null;
        string Str(string n) => p.TryGetProperty(n, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : "";
        return new ProbeResult(p.TryGetProperty("passed", out var ok) && ok.ValueKind == JsonValueKind.True, Str("detail"), Str("location"));
    }
}

// The CLI's reading of what the target is: status.json "target" (flasharray, flashblade or unknown, with
// the basis in plain words). It is a hint, never a proof, and the console shows it that way.
public sealed record TargetReading(string Array, string Basis)
{
    public const string FlashArray = "flasharray", FlashBlade = "flashblade", Unknown = "unknown";

    public static TargetReading? From(JsonElement status)
    {
        if (!status.TryGetProperty("target", out var t) || t.ValueKind != JsonValueKind.Object) return null;
        string Str(string n) => t.TryGetProperty(n, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : "";
        var a = Str("array");
        return new TargetReading(a is FlashArray or FlashBlade ? a : Unknown, Str("basis"));
    }
}

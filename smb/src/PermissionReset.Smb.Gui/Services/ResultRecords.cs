using System.IO;
using System.Text;
using System.Text.Json;

namespace PermissionReset.Smb.Gui.Services;

// One entry of the CLI's `dacl_change` field: what the check (or apply) will do to one ACE of the
// stored DACL. `ace` is the SDDL string the CLI printed, shown as it came.
public sealed record ChangeEntry(string Op, int Index, string Ace, bool Inherited);

// `dacl_change`, read as the CLI wrote it (open question 14). The console shows it and computes
// nothing: which entries are kept, removed or added is the CLI's matching, not this program's.
public sealed record DaclChange(bool ProtectedFrom, bool ProtectedTo, IReadOnlyList<ChangeEntry> Entries)
{
    public IEnumerable<ChangeEntry> Removed => Entries.Where(e => e.Op == "remove");
    public IEnumerable<ChangeEntry> Kept => Entries.Where(e => e.Op == "keep");
    public IEnumerable<ChangeEntry> Added => Entries.Where(e => e.Op == "add");
}

// A record in the results table: only what the table needs, plus the byte offset of its line so the
// raw record and its dacl_change are read from the file when a row is selected, not kept for every row.
// DaclOutcome and SaclOutcome are the CLI's own per-part verdicts of a schema 3 record (empty on a DACL-only
// record, which has one outcome). The Part filter reads them; the console decides nothing from them.
public sealed record ResultRecord(string Path, bool IsDir, string Rule, string Form, string Outcome, string Detail, long Offset,
    string DaclOutcome = "", string SaclOutcome = "")
{
    public string Kind => IsDir ? "folder" : "file";

    public bool IsSacl => SaclOutcome.Length > 0;

    static bool Changes(string outcome) => outcome is "write" or "written" or "stopped" or "error";

    // Which part the CLI says would change (or was written, or stopped, or failed). A DACL-only record's one
    // outcome is its DACL's.
    public bool DaclChanges => Changes(IsSacl ? DaclOutcome : Outcome);
    public bool SaclChanges => IsSacl && Changes(SaclOutcome);

    public string Folder
    {
        get
        {
            var p = Path.TrimEnd('\\', '/');
            var i = p.LastIndexOfAny(['\\', '/']);
            return i > 0 ? p[..i] : p;
        }
    }

    public string Name
    {
        get
        {
            var p = Path.TrimEnd('\\', '/');
            var i = p.LastIndexOfAny(['\\', '/']);
            return i >= 0 && i < p.Length - 1 ? p[(i + 1)..] : p;
        }
    }
}

// ResultsFile reads a records file whole, as a stream, one line at a time.
public static class ResultsFile
{
    // Every record, in file order. A line that is not a record (a {"probe": ...} line, a torn last line
    // after a hard kill) is skipped. The file may still be open by a child, so it is shared for read.
    public static IEnumerable<ResultRecord> ReadAll(string path)
    {
        FileStream fs;
        try { fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete); }
        catch (Exception e) when (e is FileNotFoundException or DirectoryNotFoundException or IOException or UnauthorizedAccessException) { yield break; }
        using (fs)
        {
            var buf = new byte[64 * 1024];
            var line = new List<byte>(512);
            long offset = 0, lineStart = 0;
            int n;
            while ((n = fs.Read(buf, 0, buf.Length)) > 0)
            {
                for (var i = 0; i < n; i++)
                {
                    offset++;
                    if (buf[i] != (byte)'\n') { line.Add(buf[i]); continue; }
                    if (Parse(Encoding.UTF8.GetString(line.ToArray()).TrimEnd('\r'), lineStart) is { } r) yield return r;
                    line.Clear();
                    lineStart = offset;
                }
            }
            // An unterminated last line is a torn write, not a record.
        }
    }

    public static ResultRecord? Parse(string line, long offset)
    {
        if (line.Length == 0) return null;
        try
        {
            using var doc = JsonDocument.Parse(line);
            var r = doc.RootElement;
            if (r.ValueKind != JsonValueKind.Object || !r.TryGetProperty("outcome", out _)) return null;
            return new ResultRecord(Str(r, "path"), r.TryGetProperty("is_dir", out var d) && d.ValueKind == JsonValueKind.True,
                Str(r, "rule"), Str(r, "form"), Str(r, "outcome"), Str(r, "detail"), offset,
                Str(r, "dacl_outcome"), Str(r, "sacl_outcome"));
        }
        catch (JsonException) { return null; }
    }

    // The raw line of one record, for the closed "Raw record" block and for its dacl_change.
    public static string? ReadLine(string path, long offset)
    {
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            fs.Seek(offset, SeekOrigin.Begin);
            var bytes = new List<byte>(512);
            int b;
            while ((b = fs.ReadByte()) >= 0 && b != '\n') bytes.Add((byte)b);
            return Encoding.UTF8.GetString(bytes.ToArray()).TrimEnd('\r');
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return null; }
    }

    // `dacl_change` and `sacl_change` have one shape (plan 7.8, 4); field names which one to read.
    public static DaclChange? ParseChange(string? line, string field = "dacl_change")
    {
        if (string.IsNullOrEmpty(line)) return null;
        try
        {
            using var doc = JsonDocument.Parse(line);
            if (!doc.RootElement.TryGetProperty(field, out var c) || c.ValueKind != JsonValueKind.Object) return null;
            var from = false; var to = false;
            if (c.TryGetProperty("protected", out var p) && p.ValueKind == JsonValueKind.Object)
            {
                from = p.TryGetProperty("from", out var f) && f.ValueKind == JsonValueKind.True;
                to = p.TryGetProperty("to", out var t) && t.ValueKind == JsonValueKind.True;
            }
            var entries = new List<ChangeEntry>();
            if (c.TryGetProperty("entries", out var arr) && arr.ValueKind == JsonValueKind.Array)
                foreach (var e in arr.EnumerateArray())
                    entries.Add(new ChangeEntry(Str(e, "op"), e.TryGetProperty("index", out var i) && i.TryGetInt32(out var n) ? n : 0,
                        Str(e, "ace"), e.TryGetProperty("inherited", out var inh) && inh.ValueKind == JsonValueKind.True));
            return new DaclChange(from, to, entries);
        }
        catch (JsonException) { return null; }
    }

    static string Str(JsonElement e, string name) =>
        e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : "";
}

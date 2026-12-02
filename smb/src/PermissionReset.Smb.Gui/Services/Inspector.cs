using System.IO;
using System.Text.Json;
using PermissionReset.Smb.Core;

namespace PermissionReset.Smb.Gui.Services;

// InspectResult is one line of `permissionreset-smb inspect`: the descriptor decoded by Core, or
// the error the CLI gave for that path (then there is no descriptor and nothing was read).
public sealed record InspectResult(string Path, Descriptor? Descriptor, bool SaclRead, string? Error);

// InspectParser reads the CLI's JSON lines. It takes only path, error, sacl_read and
// descriptor.raw; the descriptor is decoded again by Core's own decoder, so the console and the
// CLI cannot disagree about what the bytes mean.
public static class InspectParser
{
    public static IReadOnlyList<InspectResult> Parse(string stdout)
    {
        var results = new List<InspectResult>();
        foreach (var line in stdout.Split('\n'))
        {
            var t = line.Trim();
            if (t.Length == 0) continue;
            try
            {
                using var doc = JsonDocument.Parse(t);
                var root = doc.RootElement;
                var path = root.TryGetProperty("path", out var p) ? p.GetString() ?? "" : "";
                var hasRaw = root.TryGetProperty("descriptor", out var d) && d.ValueKind == JsonValueKind.Object
                    && d.TryGetProperty("raw", out _);
                if (!hasRaw)
                {
                    var err = root.TryGetProperty("error", out var e) ? e.GetString() : null;
                    results.Add(new InspectResult(path, null, false, err ?? "the line has no descriptor"));
                    continue;
                }
                var b64 = d.GetProperty("raw").GetString() ?? "";
                var saclRead = root.TryGetProperty("sacl_read", out var s) && s.ValueKind == JsonValueKind.True;
                results.Add(new InspectResult(path, Descriptor.Decode(Convert.FromBase64String(b64)), saclRead, null));
            }
            catch (Exception e) when (e is JsonException or FormatException or DescriptorFormatException)
            {
                results.Add(new InspectResult("", null, false, $"unreadable inspect line: {e.Message}"));
            }
        }
        return results;
    }
}

// Inspector reads descriptors only by spawning `permissionreset-smb inspect [--no-sacl] PATH...`,
// about 50 paths per call. A path the CLI did not answer for becomes an error result, never a guess.
public sealed class Inspector(IToolRunner runner, ToolPaths tools)
{
    public const int BatchSize = 50;

    public CommandLine Command(IEnumerable<string> paths, bool sacl) =>
        new(tools.Cli, ["inspect", .. (sacl ? Array.Empty<string>() : ["--no-sacl"]), .. paths]);

    public async Task<IReadOnlyList<InspectResult>> InspectAsync(IReadOnlyList<string> paths, bool sacl, CancellationToken ct = default)
    {
        var all = new List<InspectResult>();
        for (var i = 0; i < paths.Count; i += BatchSize)
        {
            var batch = paths.Skip(i).Take(BatchSize).ToList();
            ToolResult r;
            try { r = await runner.RunAsync(Command(batch, sacl), ct); }
            catch (Exception e) when (e is System.ComponentModel.Win32Exception or InvalidOperationException or IOException)
            {
                all.AddRange(batch.Select(p => new InspectResult(p, null, false, $"could not run {ToolPaths.CliName}: {e.Message}")));
                continue;
            }
            var parsed = InspectParser.Parse(r.Stdout);
            // The CLI answers in order; pair by position, and by path when the answer is shorter or reordered.
            for (var k = 0; k < batch.Count; k++)
            {
                var hit = k < parsed.Count && (parsed[k].Path.Length == 0 || PathEq(parsed[k].Path, batch[k])) ? parsed[k]
                    : parsed.FirstOrDefault(x => PathEq(x.Path, batch[k]));
                if (hit is null)
                {
                    var why = r.Stderr.Trim().Length > 0 ? r.Stderr.Trim() : $"{ToolPaths.CliName} inspect exited {r.ExitCode} without a line for it";
                    hit = new InspectResult(batch[k], null, false, why);
                }
                else if (hit.Path.Length == 0) hit = hit with { Path = batch[k] };
                all.Add(hit);
            }
        }
        return all;
    }

    static bool PathEq(string a, string b) => string.Equals(a, b, StringComparison.OrdinalIgnoreCase);
}

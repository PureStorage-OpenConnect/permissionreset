// Q13 harness: the OS-independent cost of batched inspect for tree badges, 10,000 entries.
// Args: <synthetic dir> <cli apphost>
using System.Diagnostics;
using System.Text.Json;
using System.Text.Json.Serialization;
using PermissionReset.Smb.Core;

var dir = args[0]; var cli = args[1];
const int N = 10_000, Batch = 50;

// 1. Synthetic folder: 10,000 files, one level.
if (Directory.Exists(dir)) Directory.Delete(dir, true);
Directory.CreateDirectory(dir);
for (int i = 0; i < N; i++) File.WriteAllBytes(Path.Combine(dir, $"f{i:D5}.txt"), []);

var sw = Stopwatch.StartNew();
var names = Directory.EnumerateFileSystemEntries(dir).ToList();
var listMs = sw.Elapsed.TotalMilliseconds;

// 2. Synthetic descriptors like a typical share object: owner, group, 6-ACE DACL (2 own, 4 inherited).
string dom = "S-1-5-21-1111111111-2222222222-3333333333";
var dacl = new List<Ace> {
    new(0, 0, 0x1301BF, dom + "-1001"), new(0, 0, 0x1200A9, dom + "-1002"),
    new(0, 0x10, 0x1F01FF, "S-1-5-18"), new(0, 0x10, 0x1F01FF, "S-1-5-32-544"),
    new(0, 0x10, 0x1301BF, dom + "-513"), new(0, 0x10, 0x1200A9, "S-1-5-32-545") };
var sd = DescriptorBuilder.Build(Control.DaclAutoInherited, dom + "-500", dom + "-513", null, dacl);

var json = new JsonSerializerOptions { DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull, PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower };

// 3. CLI side minus the Win32 read: decode + serialize one line per path (as Program.Inspect does).
sw.Restart();
var sb = new System.Text.StringBuilder();
foreach (var p in names) sb.AppendLine(JsonSerializer.Serialize(new InspectLine(p, Descriptor.Decode(sd), false, null, null), json));
var cliSideMs = sw.Elapsed.TotalMilliseconds;
var stdout = sb.ToString();

// 4. GUI side: InspectParser logic (copied from Gui/Services/Inspector.cs) + badge classification by DACL shape.
sw.Restart();
int parsed = 0, prot = 0, own = 0, inh = 0;
foreach (var line in stdout.Split('\n'))
{
    var t = line.Trim(); if (t.Length == 0) continue;
    using var doc = JsonDocument.Parse(t);
    var d = doc.RootElement.GetProperty("descriptor");
    var desc = Descriptor.Decode(Convert.FromBase64String(d.GetProperty("raw").GetString()!));
    parsed++;
    var aces = desc.Dacl?.Aces ?? [];
    bool p = (desc.Control & Control.DaclProtected) != 0;
    bool anyOwn = aces.Any(a => (a.Flags & 0x10) == 0);
    if (p) prot++; else if (anyOwn) own++; else inh++;
}
var guiSideMs = sw.Elapsed.TotalMilliseconds;

// 5. Process spawn: 200 calls of 50 paths. On macOS the CLI refuses after arg parsing, so this is start-up only.
var spawns = new List<double>();
for (int i = 0; i < N; i += Batch)
{
    var psi = new ProcessStartInfo(cli) { RedirectStandardOutput = true, RedirectStandardError = true };
    psi.ArgumentList.Add("inspect"); psi.ArgumentList.Add("--no-sacl");
    foreach (var p in names.Skip(i).Take(Batch)) psi.ArgumentList.Add(p);
    var s = Stopwatch.StartNew();
    using var pr = Process.Start(psi)!; pr.StandardOutput.ReadToEnd(); pr.StandardError.ReadToEnd(); pr.WaitForExit();
    spawns.Add(s.Elapsed.TotalMilliseconds);
}
spawns.Sort();
Console.WriteLine($"entries={names.Count} list_ms={listMs:F1}");
Console.WriteLine($"line_bytes={stdout.Length / names.Count} stdout_MB={stdout.Length / 1e6:F2}");
Console.WriteLine($"cli_decode_serialize_ms={cliSideMs:F1} gui_parse_decode_classify_ms={guiSideMs:F1} parsed={parsed} badges p/o/i={prot}/{own}/{inh}");
Console.WriteLine($"spawns={spawns.Count} total_ms={spawns.Sum():F0} p50_ms={spawns[spawns.Count / 2]:F1} p95_ms={spawns[(int)(spawns.Count * .95)]:F1} max_ms={spawns[^1]:F1}");

sealed record InspectLine(string Path, Descriptor? Descriptor, bool? SaclRead, string? Error, int? Win32Error);

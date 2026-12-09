using System.Globalization;
using System.IO;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using PermissionReset.Smb.Core;

namespace PermissionReset.Smb.Gui.Services;

// A folder or file the operator copies permissions from: its path and what inspect read from it.
public sealed record CopySource(string Path, bool IsDirectory);

// SpecResult is the outcome of "Make spec". SpecPath is set only when a spec.yaml was written.
// Problems are shown verbatim and stop the flow; Warnings do not stop it. Commands are the exact
// command lines that ran, in order, for the screen's command pane.
// What the spec will do, in plain words (Next 2): one card per rule from the entries of the folder and
// file it was copied from, and the accounts and how each is written. Nothing here is computed from
// the spec: it is the sources' own entries as Core describes them, the same text Explore shows.
public sealed record PreviewRule(bool IsDirectory, string Source, bool ChangesNothing, IReadOnlyList<AceDescription> Entries, bool Protected,
    IReadOnlyList<AceDescription>? Audit = null)
{
    public string Kind => IsDirectory ? "folder" : "file";

    // With "Also copy audit entries" on, Audit is the source's own audit entries (possibly none); null when the
    // spec does not carry audit at all.
    public bool HasAuditEntries => Audit is { Count: > 0 };
    public bool CopiesAudit => Audit is not null;
    public bool ChangesNothingAtAll => ChangesNothing && !HasAuditEntries;

    public string Heading => ChangesNothing
        ? HasAuditEntries
            ? $"{(IsDirectory ? "Folders" : "Files")} keep their access entries: the {Kind} you copy from has none of its own."
            : $"{(IsDirectory ? "Folders" : "Files")} are left alone: the {Kind} you copy from has no entries of its own."
        : $"Every {Kind} under the target gets these own entries, and keeps what it inherits from its parent:";

    public string RemovalNote => ChangesNothing ? "" : $"Other own entries on a {Kind} are removed.";

    // The audit group, shown only with the opt-in. A source with no explicit audit entry writes no sacl key, so
    // each object keeps its own audit entries: copying nothing never clears them.
    public string AuditHeading => Audit is null ? "" : Audit.Count > 0
        ? $"Every {Kind} under the target also gets these own audit entries, and keeps the audit entries it inherits. Other own audit entries are removed:"
        : $"The {Kind} you copy from has no audit entries of its own, so each {Kind} keeps its own audit entries.";

    // Names the object, which is possible only because it was read here.
    public string ObjectNote => Protected
        ? $"{System.IO.Path.GetFileName(Source.TrimEnd((char)92, (char)47))} blocks inheritance and has {Entries.Count} own {(Entries.Count == 1 ? "entry" : "entries")}. The spec does not set or clear that."
        : "";
}

public sealed record PreviewAccount(string Sid, string Display, string Written, bool SameBothWays)
{
    public string BothWays => SameBothWays ? " · same SID both ways" : " · not verified";
    // The accounts table's Checked column (7.9.3).
    public string Checked => SameBothWays ? "Same SID both ways" : "Not verified";
}
public sealed record SpecPreview(IReadOnlyList<PreviewRule> Rules, IReadOnlyList<PreviewAccount> Accounts, bool IncludesAudit = false);

public sealed record SpecResult(string? SpecPath, string? Folder, IReadOnlyList<string> Problems,
    IReadOnlyList<string> Warnings, IReadOnlyList<string> Commands, IReadOnlyList<SidResolution> Unresolved,
    SpecPreview? Preview = null)
{
    public bool Ok => SpecPath is not null;
}

// SpecMaker is the console's copy-permissions flow. It owns no spec meaning: build-spec decodes each
// descriptor into a fragment (--from-smb-descriptor) and, from the composed spec-JSON, writes the
// YAML (--from-spec-json). The console only moves files between them, composes the schema-1 JSON
// and shows what each tool said. It never reads YAML.
//
//   inspect --no-sacl DIR FILE            -> copy-from.inspect.jsonl
//   (SID -> principal, verified)          -> sidmap.json
//   build-spec --from-smb-descriptor ...  -> fragment per source
//   (compose)                             -> spec.json
//   build-spec --from-spec-json           -> spec.yaml
//
// By default the spec is DACL-only: audit entries are described in Explore but not carried (the inspect
// call is --no-sacl and the spec has no sacl key). With the opt-in "Also copy audit entries" the sources are
// read with their SACLs and each rule's explicit audit entries become its sacl key; build-spec then
// writes a schema 3 plan from it. The Explore tab itself still writes nothing to the tree.
public sealed class SpecMaker(IToolRunner runner, ToolPaths tools, SidNames sids, Func<DateTime> utcNow, string root)
{
    public static string DefaultRoot() => System.IO.Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "permissionreset-smb", "gui-specs");

    // includeAudit is the opt-in "Also copy audit entries" (plan 7.8, 1): the sources are read with their SACLs,
    // which needs SeSecurityPrivilege, and their explicit audit entries go into the spec as a sacl key. Off by
    // default, the spec is DACL-only and keeps each object's own audit entries.
    public async Task<SpecResult> MakeAsync(CopySource dir, CopySource file, bool includeAudit = false, CancellationToken ct = default)
    {
        var commands = new List<string>();
        var warnings = new List<string>();
        SpecResult Stop(string? folder, IEnumerable<string> problems, IReadOnlyList<SidResolution>? unresolved = null) =>
            new(null, folder, problems.ToList(), warnings, commands, unresolved ?? []);

        var stamp = utcNow().ToString("yyyyMMdd'T'HHmmss'Z'", CultureInfo.InvariantCulture);
        var folder = System.IO.Path.Combine(root, stamp);
        for (var n = 2; Directory.Exists(folder); n++) folder = System.IO.Path.Combine(root, $"{stamp}-{n}");
        Directory.CreateDirectory(folder);

        // 1. one inspect call for both sources, DACL only.
        var inspect = new Inspector(runner, tools);
        var inspectCmd = inspect.Command([dir.Path, file.Path], sacl: includeAudit);
        commands.Add(inspectCmd.Display);
        ToolResult ir;
        try { ir = await runner.RunAsync(inspectCmd, ct); }
        catch (Exception e) when (e is System.ComponentModel.Win32Exception or InvalidOperationException or IOException)
        { return Stop(folder, [$"Could not run {ToolPaths.CliName}: {e.Message}"]); }
        var jsonl = System.IO.Path.Combine(folder, "copy-from.inspect.jsonl");
        await File.WriteAllTextAsync(jsonl, ir.Stdout, new UTF8Encoding(false), ct);
        var read = InspectParser.Parse(ir.Stdout);
        var dirRead = Find(read, dir.Path);
        var fileRead = Find(read, file.Path);
        var readProblems = new List<string>();
        foreach (var (e, r) in new[] { (dir, dirRead), (file, fileRead) })
            if (r?.Descriptor is null) readProblems.Add($"{e.Path}: {r?.Error ?? (ir.Stderr.Trim().Length > 0 ? ir.Stderr.Trim() : "inspect returned nothing for it")}");
        if (includeAudit)
            foreach (var (e, r) in new[] { (dir, dirRead), (file, fileRead) })
                if (r?.Descriptor is not null && !r.SaclRead)
                    readProblems.Add($"{e.Path}: its audit entries could not be read, so they cannot be copied.");
        if (readProblems.Count > 0) return Stop(folder, readProblems);

        // 2. SID map for every SID an explicit entry names.
        var allSids = new List<string>();
        foreach (var r in new[] { dirRead!, fileRead! })
            foreach (var a in (r.Descriptor!.Dacl?.Aces ?? []).Concat(includeAudit ? r.Descriptor.Sacl?.Aces ?? [] : []))
                if (!a.Inherited && a.Sid is { } s && !allSids.Contains(s, StringComparer.OrdinalIgnoreCase)) allSids.Add(s);
        var map = sids.Map(allSids);
        var mapPath = System.IO.Path.Combine(folder, "sidmap.json");
        await File.WriteAllTextAsync(mapPath, JsonSerializer.Serialize(map, new JsonSerializerOptions { WriteIndented = true }), new UTF8Encoding(false), ct);

        // 3. a fragment per source. --allow-unresolved lets a half-resolved one come back as
        // complete:false with its problems, instead of an error with nothing to show.
        var dirFrag = await FragmentAsync(jsonl, dir.Path, mapPath, folder, "dir", commands, ct);
        var fileFrag = await FragmentAsync(jsonl, file.Path, mapPath, folder, "file", commands, ct);
        var problems = new List<string>();
        var unresolvedSids = new List<string>();
        foreach (var (label, f) in new[] { ("Folder to copy from", dirFrag), ("File to copy from", fileFrag) })
        {
            if (f.Error is not null) { problems.Add($"{label}: {f.Error}"); continue; }
            if (f.Complete) continue;
            foreach (var u in f.Unresolved)
            {
                var acct = sids.Resolve(u).Account;
                problems.Add(acct is null
                    ? $"{label}: no account name for {u}"
                    : $"{label}: no spec name that resolves back to {u} ({acct})");
                unresolvedSids.Add(u);
            }
            foreach (var u in f.Unrepresentable) problems.Add($"{label}: {u}");
            if (f.Unresolved.Count == 0 && f.Unrepresentable.Count == 0) problems.Add($"{label}: build-spec reported an incomplete fragment");
        }
        var unresolved = unresolvedSids.Distinct(StringComparer.OrdinalIgnoreCase).Select(sids.Resolve).ToList();
        if (problems.Count > 0) return Stop(folder, problems, unresolved);

        // 4. empty-ACL rules change nothing, and two empty ones are no spec at all.
        var dirAcl = dirFrag.Acl;
        var fileAcl = fileFrag.Acl;
        if (dirAcl.Count == 0 && fileAcl.Count == 0)
            return Stop(folder, ["Neither the folder nor the file you copy from has an entry of its own (every entry is inherited), so there is nothing to put in a spec. Pick a folder and a file that carry their own entries."]);
        if (dirAcl.Count == 0)
            warnings.Add("The folder you copy from has no entries of its own: the spec makes no change to folders.");
        if (fileAcl.Count == 0)
            warnings.Add("The file you copy from has no entries of its own (typical for a file that inherits): the spec makes no change to files.");
        if (dirFrag.DaclForm == "protected" || fileFrag.DaclForm == "protected")
            warnings.Add("The folder or file you copy from blocks inheritance from its parent. The spec carries entries only: it does not set or clear that protection.");
        var dirSacl = includeAudit ? dirFrag.Sacl : null;
        var fileSacl = includeAudit ? fileFrag.Sacl : null;
        if (!includeAudit)
            warnings.Add("Audit (SACL) entries are not carried: this spec changes access entries only, and keeps each object's audit entries. Tick Also copy audit entries to carry them.");
        else
        {
            warnings.Add("Audit entries are copied into the spec. The preview shows access entries only. A plan with audit entries needs SeSecurityPrivilege, and its check proves the audit bypass first.");
            if (dirSacl is null && fileSacl is null)
                warnings.Add("Neither source has an audit entry of its own, so the spec carries none and keeps each object's own.");
        }

        // 5. compose schema-1 spec-JSON and have build-spec write the YAML.
        var spec = Compose(dirAcl, fileAcl, dirSacl, fileSacl);
        var specJson = System.IO.Path.Combine(folder, "spec.json");
        await File.WriteAllTextAsync(specJson, spec.ToJsonString(new JsonSerializerOptions { WriteIndented = true }), new UTF8Encoding(false), ct);
        var yamlCmd = new CommandLine(tools.BuildSpec, ["--from-spec-json", specJson]);
        commands.Add(yamlCmd.Display + " > " + CommandLine.Quote(System.IO.Path.Combine(folder, "spec.yaml")));
        ToolResult yr;
        try { yr = await runner.RunAsync(yamlCmd, ct); }
        catch (Exception e) when (e is System.ComponentModel.Win32Exception or InvalidOperationException or IOException)
        { return Stop(folder, [$"Could not run {ToolPaths.BuildSpecName}: {e.Message}"]); }
        if (yr.ExitCode != 0) return Stop(folder, [yr.Stderr.Trim().Length > 0 ? yr.Stderr.Trim() : $"{ToolPaths.BuildSpecName} exited {yr.ExitCode}"]);
        var yamlPath = System.IO.Path.Combine(folder, "spec.yaml");
        await File.WriteAllTextAsync(yamlPath, yr.Stdout, new UTF8Encoding(false), ct);
        return new SpecResult(yamlPath, folder, [], warnings, commands, [], Preview(dir, file, dirRead!, fileRead!, dirAcl.Count, fileAcl.Count, dirFrag.DaclForm == "protected", fileFrag.DaclForm == "protected", allSids, includeAudit));
    }

    SpecPreview Preview(CopySource dir, CopySource file, InspectResult dirRead, InspectResult fileRead, int dirCount, int fileCount,
        bool dirProtected, bool fileProtected, IReadOnlyList<string> allSids, bool includeAudit = false)
    {
        PreviewRule Rule(CopySource s, InspectResult r, int count, bool prot)
        {
            var d = AceDescriber.Describe(r.Descriptor!, s.IsDirectory, includeAudit, sids.Display);
            return new PreviewRule(s.IsDirectory, s.Path, count == 0, d.Dacl.Aces.Where(a => !a.Inherited).ToList(), prot,
                includeAudit ? d.Sacl.Aces.Where(a => !a.Inherited).ToList() : null);
        }
        var accounts = allSids.Select(sid =>
        {
            var r = sids.Resolve(sid);
            var written = string.Equals(sid, SidNames.Everyone, StringComparison.OrdinalIgnoreCase) ? "EVERYONE@" : r.Principal ?? "";
            return new PreviewAccount(sid, r.Account ?? sid, written, written.Length > 0);
        }).ToList();
        return new SpecPreview([Rule(dir, dirRead, dirCount, dirProtected), Rule(file, fileRead, fileCount, fileProtected)], accounts, includeAudit);
    }

    static InspectResult? Find(IReadOnlyList<InspectResult> r, string path) =>
        r.FirstOrDefault(x => string.Equals(x.Path, path, StringComparison.OrdinalIgnoreCase));

    // Sacl is the fragment's explicit audit entries when it has any, else null: a spec then has no sacl key
    // for that rule, so apply keeps each object's own audit entries (it never clears them by copying nothing).
    sealed record Fragment(bool Complete, string? DaclForm, IReadOnlyList<string> Acl,
        IReadOnlyList<string> Unresolved, IReadOnlyList<string> Unrepresentable, string? Error, IReadOnlyList<string>? Sacl = null);

    async Task<Fragment> FragmentAsync(string jsonl, string path, string mapPath, string folder, string tag,
        List<string> commands, CancellationToken ct)
    {
        var cmd = new CommandLine(tools.BuildSpec, ["--from-smb-descriptor", jsonl, "--path", path, "--sid-map", mapPath, "--allow-unresolved"]);
        var outPath = System.IO.Path.Combine(folder, $"fragment-{tag}.json");
        commands.Add(cmd.Display + " > " + CommandLine.Quote(outPath));
        ToolResult r;
        try { r = await runner.RunAsync(cmd, ct); }
        catch (Exception e) when (e is System.ComponentModel.Win32Exception or InvalidOperationException or IOException)
        { return new Fragment(false, null, [], [], [], $"could not run {ToolPaths.BuildSpecName}: {e.Message}"); }
        if (r.ExitCode != 0)
            return new Fragment(false, null, [], [], [], r.Stderr.Trim().Length > 0 ? r.Stderr.Trim() : $"{ToolPaths.BuildSpecName} exited {r.ExitCode}");
        await File.WriteAllTextAsync(outPath, r.Stdout, new UTF8Encoding(false), ct);
        try
        {
            using var doc = JsonDocument.Parse(r.Stdout);
            var o = doc.RootElement;
            var complete = o.GetProperty("complete").GetBoolean();
            var form = o.TryGetProperty("dacl_form", out var f) && f.ValueKind == JsonValueKind.String ? f.GetString() : null;
            var acl = new List<string>();
            if (o.TryGetProperty("perms", out var perms) && perms.ValueKind == JsonValueKind.Object
                && perms.TryGetProperty("acl", out var a) && a.ValueKind == JsonValueKind.Array)
                foreach (var e in a.EnumerateArray()) acl.Add(e.GetString() ?? "");
            var unres = new List<string>();
            if (o.TryGetProperty("unresolved", out var u) && u.ValueKind == JsonValueKind.Array)
                foreach (var e in u.EnumerateArray()) unres.Add(e.ValueKind == JsonValueKind.String ? e.GetString() ?? "" : e.GetRawText());
            var unrep = new List<string>();
            if (o.TryGetProperty("unrepresentable", out var ur) && ur.ValueKind == JsonValueKind.Array)
                foreach (var e in ur.EnumerateArray())
                {
                    string Get(string k) => e.TryGetProperty(k, out var v) ? v.ToString() : "";
                    unrep.Add($"{Get("list")} entry {Get("index")} ({Get("sid")}) cannot be put in a spec: {Get("reason")}");
                }
            List<string>? sacl = null;
            if (o.TryGetProperty("perms", out var pm) && pm.ValueKind == JsonValueKind.Object
                && pm.TryGetProperty("sacl", out var sa) && sa.ValueKind == JsonValueKind.Array && sa.GetArrayLength() > 0)
                sacl = sa.EnumerateArray().Select(e => e.GetString() ?? "").ToList();
            return new Fragment(complete, form, acl, unres, unrep, null, sacl);
        }
        catch (Exception e) when (e is JsonException or KeyNotFoundException or InvalidOperationException)
        {
            return new Fragment(false, null, [], [], [], $"{ToolPaths.BuildSpecName} printed a fragment the console cannot read: {e.Message}");
        }
    }

    // Compose is the schema-1 spec-JSON: two rules, one per type, no excludes, no defaults, no
    // sacl key (null), so a DACL reset keeps each object's audit entries.
    public static JsonNode Compose(IReadOnlyList<string> dirAcl, IReadOnlyList<string> fileAcl,
        IReadOnlyList<string>? dirSacl = null, IReadOnlyList<string>? fileSacl = null)
    {
        static JsonObject Rule(string type, IReadOnlyList<string> acl, IReadOnlyList<string>? sacl) => new()
        {
            ["match"] = new JsonObject { ["type"] = type, ["pattern"] = "" },
            ["mode"] = "",
            ["acl"] = new JsonArray(acl.Select(a => (JsonNode?)JsonValue.Create(a)).ToArray()),
            ["dacl"] = new JsonArray(),
            ["owner"] = "",
            ["group"] = "",
            ["sacl"] = sacl is null ? null : new JsonArray(sacl.Select(a => (JsonNode?)JsonValue.Create(a)).ToArray()),
        };
        return new JsonObject
        {
            ["schema"] = 1,
            ["protocol"] = "nfsv4",
            ["exclude"] = new JsonArray(),
            ["default"] = new JsonObject
            {
                ["mode"] = "", ["acl"] = new JsonArray(), ["dacl"] = new JsonArray(), ["owner"] = "", ["group"] = "", ["sacl"] = null,
            },
            ["rules"] = new JsonArray(Rule("directory", dirAcl, dirSacl), Rule("file", fileAcl, fileSacl)),
        };
    }
}

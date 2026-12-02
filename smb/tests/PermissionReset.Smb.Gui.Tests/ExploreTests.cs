using System.Text.Json;
using System.Text.Json.Nodes;
using PermissionReset.Smb.Core;
using PermissionReset.Smb.Gui.Services;
using PermissionReset.Smb.Gui.ViewModels;

namespace PermissionReset.Smb.Gui.Tests;

// ----- fakes: nothing here starts a process, lists a real folder or asks Windows who a SID is -----

public sealed class FakeRunner : IToolRunner
{
    public Func<CommandLine, ToolResult> Script { get; set; } = _ => new ToolResult(0, "", "");
    public List<CommandLine> Calls { get; } = [];
    public Task<ToolResult> RunAsync(CommandLine command, CancellationToken ct = default)
    {
        Calls.Add(command);
        return Task.FromResult(Script(command));
    }
}

public sealed class FakeLister : IDirectoryLister
{
    public Dictionary<string, DirEntry[]> Folders { get; } = new(StringComparer.OrdinalIgnoreCase);
    public List<string> Listed { get; } = [];
    public IReadOnlyList<DirEntry> List(string path)
    {
        Listed.Add(path);
        if (!Folders.TryGetValue(path, out var e)) throw new DirectoryNotFoundException($"no such folder {path}");
        return FileSystemLister.Sort(e);
    }
}

public sealed class FakeLookup : IAccountLookup
{
    public Dictionary<string, string> Accounts { get; } = new(StringComparer.OrdinalIgnoreCase);       // sid -> DOMAIN\name
    public Dictionary<string, string> Translate { get; } = new(StringComparer.OrdinalIgnoreCase);      // account text -> sid
    public string? MachineDnsDomain { get; set; }
    public string? AccountFromSid(string sid) => Accounts.GetValueOrDefault(sid);
    public string? SidFromAccount(string account) => Translate.GetValueOrDefault(account);

    // An account Windows names and that translates back under name@DOMAIN.
    public FakeLookup With(string sid, string domain, string name)
    {
        Accounts[sid] = $"{domain}\\{name}";
        Translate[$"{name}@{domain}"] = sid;
        return this;
    }
}

static class Sds
{
    public const string Admins = "S-1-5-32-544", Everyone = "S-1-1-0", Alice = "S-1-5-21-1-2-3-1001";

    // The CLI's own serializer settings (Program.Json), so a canned line has the shape of a real one:
    // the full descriptor with its ACEs, which build-spec reads, and not only the raw bytes.
    static readonly JsonSerializerOptions CliJson = new()
    {
        DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull,
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
    };

    // inheritedFlag 0x10 marks an entry inherited.
    public static string Raw(ushort control, params Ace[] dacl) =>
        Convert.ToBase64String(DescriptorBuilder.Build(control, Admins, Admins, null, dacl));

    // A descriptor that also carries one audit (SACL) entry.
    public static string RawAudited(ushort control, params Ace[] dacl) =>
        Convert.ToBase64String(DescriptorBuilder.Build(control, Admins, Admins, [new Ace(2, 0x40, 0x1f01ff, Everyone)], dacl));

    public static string Line(string path, string raw, bool saclRead = false) =>
        JsonSerializer.Serialize(new { path, descriptor = Descriptor.Decode(Convert.FromBase64String(raw)), sacl_read = saclRead }, CliJson);

    public static string ErrorLine(string path, string error) =>
        JsonSerializer.Serialize(new JsonObject { ["path"] = path, ["error"] = error, ["win32_error"] = 5 });

    public static Ace Allow(string sid, uint mask = 0x1f01ff, byte flags = 0x03) => new(0, flags, mask, sid);
    public static Ace Inherited(string sid, uint mask = 0x1f01ff) => new(0, 0x13, mask, sid);
}

public class InspectParserTests
{
    [Fact]
    public void ReadsDescriptorsAndErrorLines_AndKeepsEachPath()
    {
        var raw = Sds.Raw(0x0004, Sds.Allow(Sds.Admins));
        var r = InspectParser.Parse(Sds.Line("\\\\a\\b", raw, saclRead: true) + "\n" + Sds.ErrorLine("\\\\a\\c", "access denied") + "\n");
        Assert.Equal(2, r.Count);
        Assert.NotNull(r[0].Descriptor);
        Assert.True(r[0].SaclRead);
        Assert.Equal("\\\\a\\b", r[0].Path);
        Assert.Null(r[1].Descriptor);
        Assert.Equal("access denied", r[1].Error);
    }

    [Fact]
    public void GarbageAndBadDescriptors_BecomeErrors_NotExceptions()
    {
        var r = InspectParser.Parse("not json\n" + "{\"path\":\"p\",\"descriptor\":{\"raw\":\"" + Convert.ToBase64String([1, 2, 3]) + "\"}}" + "\n" + "{\"path\":\"q\"}\n");
        Assert.Equal(3, r.Count);
        Assert.All(r, x => Assert.NotNull(x.Error));
        Assert.All(r, x => Assert.Null(x.Descriptor));
    }
}

public class InspectorTests
{
    static readonly ToolPaths Tools = new("C:\\t\\permissionreset-smb.exe", "C:\\t\\build-spec.exe");

    [Fact]
    public async Task ManyPaths_AreBatched_AndNoSaclIsAFlag()
    {
        var raw = Sds.Raw(0x0004);
        var runner = new FakeRunner
        {
            Script = c => new ToolResult(0, string.Join("\n", c.Args.Where(a => !a.StartsWith('-') && a != "inspect").Select(p => Sds.Line(p, raw))), ""),
        };
        var paths = Enumerable.Range(0, 120).Select(i => $"\\\\s\\x\\p{i}").ToList();
        var results = await new Inspector(runner, Tools).InspectAsync(paths, sacl: false);
        Assert.Equal(3, runner.Calls.Count);
        Assert.Equal([50, 50, 20], runner.Calls.Select(c => c.Args.Count(a => a.StartsWith("\\\\"))).ToArray());
        Assert.All(runner.Calls, c => { Assert.Equal("inspect", c.Args[0]); Assert.Equal("--no-sacl", c.Args[1]); });
        Assert.Equal(120, results.Count);
        Assert.All(results, r => Assert.NotNull(r.Descriptor));
        Assert.Equal(paths, results.Select(r => r.Path));
    }

    [Fact]
    public async Task WithSacl_NoFlagIsSent()
    {
        var runner = new FakeRunner { Script = c => new ToolResult(0, Sds.Line(c.Args[1], Sds.Raw(0x0004), true), "") };
        await new Inspector(runner, Tools).InspectAsync(["\\\\s\\x"], sacl: true);
        Assert.Equal(["inspect", "\\\\s\\x"], runner.Calls[0].Args);
    }

    [Fact]
    public async Task APathWithNoLine_IsAnErrorCarryingStderr()
    {
        var runner = new FakeRunner { Script = _ => new ToolResult(1, "", "inspect: needs an elevated shell") };
        var r = await new Inspector(runner, Tools).InspectAsync(["\\\\s\\x"], sacl: true);
        Assert.Null(r[0].Descriptor);
        Assert.Contains("elevated", r[0].Error);
    }
}

public class SidNamesTests
{
    [Fact]
    public void AVerifiedAccount_BecomesNameAtDomain()
    {
        var names = new SidNames(new FakeLookup().With(Sds.Alice, "CORP", "alice"));
        var r = names.Resolve(Sds.Alice);
        Assert.Equal("CORP\\alice", r.Account);
        Assert.Equal("alice@CORP", r.Principal);
    }

    [Fact]
    public void AnAccountThatDoesNotRoundTrip_IsNotAccepted_AndTheSecondCandidateIs()
    {
        var l = new FakeLookup { MachineDnsDomain = "corp.example" };
        l.Accounts[Sds.Alice] = "CORP\\alice";
        l.Translate["alice@CORP"] = "S-1-5-21-9-9-9-9";            // translates to somebody else
        l.Translate["alice@corp.example"] = Sds.Alice;
        Assert.Equal("alice@corp.example", new SidNames(l).Resolve(Sds.Alice).Principal);

        l.Translate.Remove("alice@corp.example");
        Assert.Null(new SidNames(l).Resolve(Sds.Alice).Principal);
    }

    [Fact]
    public void ASidWindowsCannotName_IsUnresolved_UntilAssignedAndVerified()
    {
        var l = new FakeLookup();
        var names = new SidNames(l);
        Assert.Null(names.Resolve(Sds.Alice).Principal);
        Assert.Contains("does not resolve", names.Assign(Sds.Alice, "alice@corp"));
        l.Translate["bob@corp"] = "S-1-5-21-0-0-0-5";
        Assert.Contains("different account", names.Assign(Sds.Alice, "bob@corp"));
        Assert.Null(names.Resolve(Sds.Alice).Principal);
        l.Translate["alice@corp"] = Sds.Alice;
        Assert.Null(names.Assign(Sds.Alice, "alice@corp"));
        Assert.Equal("alice@corp", names.Resolve(Sds.Alice).Principal);
    }

    [Fact]
    public void Map_LeavesOutEveryoneAndUnresolved()
    {
        var names = new SidNames(new FakeLookup().With(Sds.Admins, "BUILTIN", "Administrators"));
        var map = names.Map([Sds.Everyone, Sds.Admins, Sds.Alice]);
        Assert.Equal(new Dictionary<string, string> { [Sds.Admins] = "Administrators@BUILTIN" }, map);
    }

    [Fact]
    public void ABuiltinAccount_ThatOnlyTranslatesAsDomainBackslashName_UsesThatForm()
    {
        // BUILTIN\Users and NT AUTHORITY\SYSTEM translate as DOMAIN\name but not as name@DOMAIN (seen on Windows).
        var l = new FakeLookup { MachineDnsDomain = "corp.example" };
        l.Accounts["S-1-5-32-545"] = "BUILTIN\\Users";
        l.Translate["BUILTIN\\Users"] = "S-1-5-32-545";
        var r = new SidNames(l).Resolve("S-1-5-32-545");
        Assert.Equal("BUILTIN\\Users", r.Principal);
        Assert.Equal(new Dictionary<string, string> { ["S-1-5-32-545"] = "BUILTIN\\Users" }, new SidNames(l).Map(["S-1-5-32-545"]));
    }
}

// SpecMaker through a scripted build-spec: the console composes and moves files; the fragment's
// meaning and the YAML come from the (faked) tool.
public class SpecMakerTests : TempDirTests
{
    const string Dir = "\\\\srv\\share\\source\\folder";
    const string File_ = "\\\\srv\\share\\source\\file.txt";
    static readonly ToolPaths Tools = new("C:\\t\\permissionreset-smb.exe", "C:\\t\\build-spec.exe");

    sealed class Rigs
    {
        public FakeRunner Runner { get; } = new();
        public FakeLookup Lookup { get; } = new FakeLookup().With(Sds.Admins, "BUILTIN", "Administrators");
        public string DirAcl = "[\"A:fd:EVERYONE@:rxtncy\"]";
        public string FileAcl = "[\"A:n:EVERYONE@:rxtncy\"]";
        public string DirExtra = "";
        public string? YamlFailure;
        public SpecMaker Maker(string root) => new(Runner, Tools, new SidNames(Lookup), () => new DateTime(2026, 12, 1, 1, 2, 3, DateTimeKind.Utc), root);

        public Rigs()
        {
            Runner.Script = c =>
            {
                if (Path.GetFileName(c.Exe) == "permissionreset-smb.exe")
                    return new ToolResult(0, Sds.Line(Dir, Sds.Raw(0x0004, Sds.Allow(Sds.Admins), Sds.Inherited(Sds.Everyone))) + "\n"
                        + Sds.Line(File_, Sds.Raw(0x0004, Sds.Allow(Sds.Admins, flags: 0))) + "\n", "");
                if (c.Args[0] == "--from-smb-descriptor")
                {
                    var isDir = c.Args[c.Args.ToList().IndexOf("--path") + 1] == Dir;
                    var acl = isDir ? DirAcl : FileAcl;
                    return new ToolResult(0, $"{{\"schema\":1,\"kind\":\"spec_fragment\",\"complete\":true,\"dacl_form\":\"inherits\",\"perms\":{{\"acl\":{acl},\"sacl\":null}},\"unresolved\":[],\"unrepresentable\":[]{DirExtra}}}", "");
                }
                if (c.Args[0] == "--from-spec-json")
                    return YamlFailure is null ? new ToolResult(0, "protocol: nfsv4\n", "") : new ToolResult(1, "", YamlFailure);
                throw new InvalidOperationException(c.Display);
            };
        }
    }

    [Fact]
    public async Task HappyPath_RunsTheFiveStepsInOrder_AndWritesTheFiles()
    {
        var rig = new Rigs();
        var r = await rig.Maker(Temp).MakeAsync(new CopySource(Dir, true), new CopySource(File_, false));

        Assert.True(r.Ok, string.Join("; ", r.Problems));
        Assert.Equal(["inspect", "--from-smb-descriptor", "--from-smb-descriptor", "--from-spec-json"], rig.Runner.Calls.Select(c => c.Args[0]).ToArray());
        // One inspect call for both, DACL only.
        Assert.Equal(["inspect", "--no-sacl", Dir, File_], rig.Runner.Calls[0].Args);
        Assert.Equal(4, r.Commands.Count);

        var folder = r.Folder!;
        Assert.Equal(Path.Combine(Temp, "20261201T010203Z"), folder);
        Assert.True(System.IO.File.Exists(Path.Combine(folder, "copy-from.inspect.jsonl")));
        Assert.Equal("{\n  \"S-1-5-32-544\": \"Administrators@BUILTIN\"\n}".Replace("\n", Environment.NewLine),
            System.IO.File.ReadAllText(Path.Combine(folder, "sidmap.json")));
        Assert.Equal("protocol: nfsv4\n", System.IO.File.ReadAllText(r.SpecPath!));
        Assert.Equal(Path.Combine(folder, "spec.yaml"), r.SpecPath);

        // The fragment call carries the map and --allow-unresolved.
        var frag = rig.Runner.Calls[1].Args;
        Assert.Contains("--sid-map", frag);
        Assert.Contains("--allow-unresolved", frag);

        // Schema-1 spec-JSON: two rules by type, no sacl key (null), nothing excluded.
        var spec = JsonNode.Parse(System.IO.File.ReadAllText(Path.Combine(folder, "spec.json")))!;
        Assert.Equal(1, (int)spec["schema"]!);
        Assert.Equal("nfsv4", (string)spec["protocol"]!);
        Assert.Empty(spec["exclude"]!.AsArray());
        Assert.Null(spec["default"]!["sacl"]);
        var rules = spec["rules"]!.AsArray();
        Assert.Equal("directory", (string)rules[0]!["match"]!["type"]!);
        Assert.Equal("A:fd:EVERYONE@:rxtncy", (string)rules[0]!["acl"]![0]!);
        Assert.Equal("file", (string)rules[1]!["match"]!["type"]!);
        Assert.Null(rules[0]!["sacl"]);
        // The SACL is described in Explore but never carried.
        Assert.Contains(r.Warnings, w => w.Contains("Audit"));
    }

    [Fact]
    public async Task AFileWithNoOwnEntries_WarnsThatFilesAreNotChanged()
    {
        var rig = new Rigs { FileAcl = "[]" };
        var r = await rig.Maker(Temp).MakeAsync(new CopySource(Dir, true), new CopySource(File_, false));
        Assert.True(r.Ok);
        Assert.Contains(r.Warnings, w => w.Contains("makes no change to files"));
    }

    [Fact]
    public async Task BothEmpty_IsBlocked_AndNoYamlIsAsked()
    {
        var rig = new Rigs { DirAcl = "[]", FileAcl = "[]" };
        var r = await rig.Maker(Temp).MakeAsync(new CopySource(Dir, true), new CopySource(File_, false));
        Assert.False(r.Ok);
        Assert.Contains("nothing to put in a spec", r.Problems[0]);
        Assert.DoesNotContain(rig.Runner.Calls, c => c.Args[0] == "--from-spec-json");
    }

    [Fact]
    public async Task AProtectedSource_IsNoted()
    {
        var rig = new Rigs();
        var inner = rig.Runner.Script;
        rig.Runner.Script = c => inner(c) is { } r && c.Args[0] == "--from-smb-descriptor" ? r with { Stdout = r.Stdout.Replace("\"inherits\"", "\"protected\"") } : inner(c);
        var r = await rig.Maker(Temp).MakeAsync(new CopySource(Dir, true), new CopySource(File_, false));
        Assert.Contains(r.Warnings, w => w.Contains("blocks inheritance"));
    }

    [Fact]
    public async Task ThePreview_DescribesTheOwnEntriesOfEachSource_AndHowEachAccountIsWritten()
    {
        var rig = new Rigs();
        var r = await rig.Maker(Temp).MakeAsync(new CopySource(Dir, true), new CopySource(File_, false));
        var p = r.Preview!;
        Assert.Equal(["folder", "file"], p.Rules.Select(x => x.Kind).ToArray());
        Assert.Equal("Every folder under the target gets these own entries, and keeps what it inherits from its parent:", p.Rules[0].Heading);
        Assert.Equal("Other own entries on a folder are removed.", p.Rules[0].RemovalNote);
        Assert.All(p.Rules, x => Assert.All(x.Entries, e => Assert.False(e.Inherited)));     // the inherited copy is not part of what is copied
        Assert.Single(p.Rules[0].Entries);
        var a = Assert.Single(p.Accounts);
        Assert.Equal(("Administrators@BUILTIN", true, " · same SID both ways"), (a.Written, a.SameBothWays, a.BothWays));
    }

    [Fact]
    public async Task APreviewRuleWithNoEntries_SaysItChangesNothing_AndRemovesNothing()
    {
        var rig = new Rigs { DirAcl = "[]" };
        var r = await rig.Maker(Temp).MakeAsync(new CopySource(Dir, true), new CopySource(File_, false));
        var rule = r.Preview!.Rules[0];
        Assert.True(rule.ChangesNothing);
        Assert.Equal("Folders are left alone: the folder you copy from has no entries of its own.", rule.Heading);
        Assert.Equal("", rule.RemovalNote);
    }

    [Fact]
    public async Task AProtectedSource_IsNamedInThePreview_BecauseItWasReadHere()
    {
        var rig = new Rigs();
        var inner = rig.Runner.Script;
        rig.Runner.Script = c => inner(c) is { } r && c.Args[0] == "--from-smb-descriptor" ? r with { Stdout = r.Stdout.Replace("\"inherits\"", "\"protected\"") } : inner(c);
        var r = await rig.Maker(Temp).MakeAsync(new CopySource(Dir, true), new CopySource(File_, false));
        Assert.Contains("file.txt blocks inheritance and has 1 own entry", r.Preview!.Rules[1].ObjectNote);
        Assert.Equal("", new PreviewRule(false, File_, false, [], false).ObjectNote);
    }

    [Fact]
    public async Task AnIncompleteFragment_StopsWithItsProblemsVerbatim_AndNamesTheUnresolvedSids()
    {
        var rig = new Rigs();
        rig.Runner.Script = c => Path.GetFileName(c.Exe) == "permissionreset-smb.exe"
            ? new ToolResult(0, Sds.Line(Dir, Sds.Raw(0x0004, Sds.Allow(Sds.Alice))) + "\n" + Sds.Line(File_, Sds.Raw(0x0004, Sds.Allow(Sds.Admins, flags: 0))) + "\n", "")
            : c.Args[0] == "--from-smb-descriptor" && c.Args.Contains(Dir)
                ? new ToolResult(0, "{\"complete\":false,\"perms\":null,\"unresolved\":[\"" + Sds.Alice + "\"],\"unrepresentable\":[{\"list\":\"dacl\",\"index\":1,\"sid\":\"S-1-3-0\",\"reason\":\"creator owner\"}]}", "")
                : new ToolResult(0, "{\"complete\":true,\"dacl_form\":\"inherits\",\"perms\":{\"acl\":[\"A:n:EVERYONE@:rxtncy\"]},\"unresolved\":[],\"unrepresentable\":[]}", "");
        var r = await rig.Maker(Temp).MakeAsync(new CopySource(Dir, true), new CopySource(File_, false));
        Assert.False(r.Ok);
        Assert.Contains(r.Problems, p => p == $"Folder to copy from: no account name for {Sds.Alice}");
        Assert.Contains(r.Problems, p => p.Contains("creator owner"));
        Assert.Equal([Sds.Alice], r.Unresolved.Select(u => u.Sid).ToArray());
        Assert.DoesNotContain(rig.Runner.Calls, c => c.Args[0] == "--from-spec-json");
    }

    [Fact]
    public async Task AToolRefusal_IsShownAsItsStderr()
    {
        var rig = new Rigs { YamlFailure = "spec: rule 1: bad pattern" };
        var r = await rig.Maker(Temp).MakeAsync(new CopySource(Dir, true), new CopySource(File_, false));
        Assert.False(r.Ok);
        Assert.Equal(["spec: rule 1: bad pattern"], r.Problems);
        Assert.False(System.IO.File.Exists(Path.Combine(r.Folder!, "spec.yaml")));
    }

    [Fact]
    public async Task AnUnreadableSource_StopsBeforeAnyBuildSpecCall()
    {
        var rig = new Rigs();
        rig.Runner.Script = _ => new ToolResult(1, Sds.ErrorLine(Dir, "Access is denied") + "\n" + Sds.Line(File_, Sds.Raw(0x0004)) + "\n", "");
        var r = await rig.Maker(Temp).MakeAsync(new CopySource(Dir, true), new CopySource(File_, false));
        Assert.False(r.Ok);
        Assert.Contains($"{Dir}: Access is denied", r.Problems);
        Assert.Single(rig.Runner.Calls);
    }

    [Fact]
    public void Compose_IsExactlySchemaOne()
    {
        var j = SpecMaker.Compose(["A:fd:EVERYONE@:rxtncy"], []);
        Assert.Equal(["schema", "protocol", "exclude", "default", "rules"], j.AsObject().Select(p => p.Key).ToArray());
        Assert.Equal(["match", "mode", "acl", "dacl", "owner", "group", "sacl"], j["rules"]![0]!.AsObject().Select(p => p.Key).ToArray());
    }
}

// The Explore tab's view model: the tree, the inspector, the copy-from slots and the hand-off.
public class ExploreViewModelTests : TempDirTests
{
    static readonly ToolPaths Tools = new("C:\\t\\permissionreset-smb.exe", "C:\\t\\build-spec.exe");
    const string Root = "\\\\srv\\share";

    sealed class Kit
    {
        public FakeLister Lister { get; } = new();
        public FakeRunner Runner { get; } = new();
        public FakeLookup Lookup { get; } = new FakeLookup().With(Sds.Admins, "BUILTIN", "Administrators");
        public SidNames Sids { get; }
        public ExploreViewModel Vm { get; }
        public Kit(Func<SpecMaker>? maker = null)
        {
            Sids = new SidNames(Lookup);
            Lister.Folders[Root] = [new("dept", Root + "\\dept", true, false), new("a.txt", Root + "\\a.txt", false, false), new("junction", Root + "\\junction", true, true)];
            Lister.Folders[Root + "\\dept"] = [new("b.txt", Root + "\\dept\\b.txt", false, false)];
            Runner.Script = c => new ToolResult(0, string.Join("\n", c.Args.Where(a => a.StartsWith("\\\\"))
                .Select(p => Sds.Line(p, Sds.Raw(0x0004, Sds.Allow(Sds.Admins), Sds.Inherited(Sds.Everyone)), true))), "");
            Vm = new ExploreViewModel(Lister, new Inspector(Runner, Tools), Sids,
                maker ?? (() => throw new InvalidOperationException("no spec maker in this test")));
        }
    }

    [Fact]
    public async Task OpeningARoot_ListsOneLevel_FoldersFirst_AndFollowsNoReparsePoint()
    {
        var k = new Kit();
        k.Vm.ShareRoot = Root;
        await k.Vm.LoadRootCommand.ExecuteAsync(null);
        var root = Assert.Single(k.Vm.Roots);
        Assert.Equal(["dept", "junction", "a.txt"], root.Children.Select(c => c.Name).ToArray());
        Assert.Equal([Root], k.Lister.Listed);                                   // dept is not listed until opened
        Assert.Contains("not followed", root.Children[1].Display);
        Assert.Single(root.Children[0].Children, c => c.IsPlaceholder);           // lazy
        Assert.Empty(root.Children[1].Children);
    }

    [Fact]
    public async Task ExpandingAFolder_ListsItOnce()
    {
        var k = new Kit();
        k.Vm.ShareRoot = Root;
        await k.Vm.LoadRootCommand.ExecuteAsync(null);
        var dept = k.Vm.Roots[0].Children[0];
        await dept.LoadAsync();
        await dept.LoadAsync();
        Assert.Equal(["b.txt"], dept.Children.Select(c => c.Name).ToArray());
        Assert.Equal(1, k.Lister.Listed.Count(p => p.EndsWith("dept")));
    }

    [Fact]
    public async Task AFolderThatCannotBeListed_ShowsTheError()
    {
        var k = new Kit();
        k.Vm.ShareRoot = "\\\\srv\\missing";
        await k.Vm.LoadRootCommand.ExecuteAsync(null);
        Assert.Contains("Cannot list", k.Vm.ListProblem);
        Assert.Empty(k.Vm.Roots);
    }

    [Fact]
    public async Task Selecting_InspectsTheObjectAndItsParents_InOneCall_AndDescribesIt()
    {
        var k = new Kit();
        k.Vm.ShareRoot = Root;
        await k.Vm.LoadRootCommand.ExecuteAsync(null);
        var dept = k.Vm.Roots[0].Children[0];
        await dept.LoadAsync();
        k.Runner.Calls.Clear();
        await k.Vm.SelectAsync(dept.Children[0]);

        var call = Assert.Single(k.Runner.Calls);
        Assert.Equal(["inspect", Root + "\\dept\\b.txt", Root + "\\dept", Root], call.Args.ToArray());
        Assert.NotNull(k.Vm.Detail);
        Assert.Equal("File", k.Vm.DetailKind);
        Assert.Equal("", k.Vm.DetailError);
        Assert.Contains(k.Vm.Detail!.Dacl.Aces, a => a.Inherited);
    }

    [Fact]
    public async Task AnObjectThatCannotBeRead_ShowsTheCliError_NotAGuess()
    {
        var k = new Kit();
        k.Runner.Script = c => new ToolResult(1, Sds.ErrorLine(c.Args[1], "Access is denied"), "");
        k.Vm.ShareRoot = Root;
        await k.Vm.LoadRootCommand.ExecuteAsync(null);
        Assert.Null(k.Vm.Detail);
        Assert.Equal("Access is denied", k.Vm.DetailError);
    }

    [Fact]
    public async Task UseAsFolderAndFile_FillTheSlots_OnlyForTheRightKind()
    {
        var k = new Kit();
        k.Vm.ShareRoot = Root;
        await k.Vm.LoadRootCommand.ExecuteAsync(null);
        var root = k.Vm.Roots[0];
        await k.Vm.SelectAsync(root.Children[2]);                 // a.txt
        Assert.False(k.Vm.UseAsFolderCommand.CanExecute(null));
        k.Vm.UseAsFileCommand.Execute(null);
        Assert.Equal(Root + "\\a.txt", k.Vm.FileSource);
        await k.Vm.SelectAsync(root.Children[0]);                 // dept
        Assert.False(k.Vm.UseAsFileCommand.CanExecute(null));
        k.Vm.UseAsFolderCommand.Execute(null);
        Assert.Equal(Root + "\\dept", k.Vm.FolderSource);
        Assert.True(k.Vm.CanMakeSpec);
    }

    [Fact]
    public async Task ChangingASource_ClearsTheMadeSpec()
    {
        using var temp = new TempDir2();
        var rig = new SpecMakerRig(temp.Path);
        var k = new Kit(() => rig.Maker);
        k.Vm.FolderSource = rig.Dir;
        k.Vm.FileSource = rig.File;
        await k.Vm.MakeSpecCommand.ExecuteAsync(null);
        Assert.True(k.Vm.HasSpec);
        k.Vm.FileSource = rig.File + "2";
        Assert.False(k.Vm.HasSpec);
        Assert.Empty(k.Vm.Warnings);
    }

    [Fact]
    public async Task UnresolvedSids_AreOfferedForNaming_AndAssigningOneVerifiesIt()
    {
        using var temp = new TempDir2();
        var rig = new SpecMakerRig(temp.Path, unresolvedSid: Sds.Alice);
        var k = new Kit(() => rig.Maker);
        k.Vm.FolderSource = rig.Dir;
        k.Vm.FileSource = rig.File;
        await k.Vm.MakeSpecCommand.ExecuteAsync(null);
        Assert.False(k.Vm.HasSpec);
        var item = Assert.Single(k.Vm.Unresolved);
        Assert.Equal(Sds.Alice, item.Sid);

        item.Principal = "nobody@nowhere";
        k.Vm.AssignCommand.Execute(item);
        Assert.Contains("does not resolve", item.Error);
        Assert.Single(k.Vm.Unresolved);

        k.Lookup.Translate["alice@corp"] = Sds.Alice;
        item.Principal = "alice@corp";
        k.Vm.AssignCommand.Execute(item);
        Assert.Empty(k.Vm.Unresolved);
    }

    [Fact]
    public async Task UseInRun_NeedsASpecAndATarget_ThenHandsBothToTheRunConsole()
    {
        using var temp = new TempDir2();
        var rig = new SpecMakerRig(temp.Path);
        var k = new Kit(() => rig.Maker);
        using var run = new Rig(explore: k.Vm);
        await run.ReadyAsync();

        Assert.Equal("Make a spec first.", k.Vm.UseInRunBlockedReason);
        k.Vm.FolderSource = rig.Dir;
        k.Vm.FileSource = rig.File;
        await k.Vm.MakeSpecCommand.ExecuteAsync(null);
        Assert.Equal("Choose the share or folder to reset.", k.Vm.UseInRunBlockedReason);
        Assert.False(k.Vm.UseInRunCommand.CanExecute(null));

        k.Vm.TargetRoot = "  \\\\srv\\target  ";
        Assert.True(k.Vm.UseInRunCommand.CanExecute(null));
        await k.Vm.UseInRunCommand.ExecuteAsync(null);

        Assert.Equal(rig.SpecPathMade, run.Vm.SpecPath);
        Assert.Equal("\\\\srv\\target", run.Vm.Root);
        Assert.Equal(1, run.Vm.SelectedTab);
        Assert.False(run.Vm.PlanReady);                           // nothing starts by itself
        Assert.Empty(run.Host.Calls);
    }

    [Fact]
    public async Task HandOff_AsksFirst_WhenTheRunInTheWindowIsUnfinished()
    {
        using var temp = new TempDir2();
        var rig = new SpecMakerRig(temp.Path);
        var k = new Kit(() => rig.Maker);
        using var run = new Rig(explore: k.Vm);
        await run.WithCheckAsync();                               // a finished check, then a stopped apply is the unfinished case
        run.Vm.ConfirmText = run.Vm.ConfirmationPhrase;
        run.Host.Script = s => s.Name == "permissionreset-smb apply" ? null : run.Cli.Run(s);
        var applying = run.Vm.ApplyAsync();
        await run.WaitForCallAsync("permissionreset-smb apply");
        run.Vm.ForceStop();
        await applying;
        var before = run.Vm.SpecPath;

        k.Vm.FolderSource = rig.Dir;
        k.Vm.FileSource = rig.File;
        await k.Vm.MakeSpecCommand.ExecuteAsync(null);
        k.Vm.TargetRoot = "\\\\srv\\target";
        await k.Vm.UseInRunCommand.ExecuteAsync(null);

        Assert.NotEqual("", run.Vm.LeaveWarning);
        Assert.Equal(before, run.Vm.SpecPath);                    // nothing replaced yet
        await run.Vm.ConfirmLeaveAsync();
        Assert.Equal(rig.SpecPathMade, run.Vm.SpecPath);
        Assert.Equal("\\\\srv\\target", run.Vm.Root);
    }

    // A SpecMaker with canned tools, for the tests that need a made spec.
    sealed class SpecMakerRig
    {
        public string Dir => "\\\\srv\\share\\source\\folder";
        public string File => "\\\\srv\\share\\source\\file.txt";
        public SpecMaker Maker { get; }
        public string SpecPathMade { get; }
        public SpecMakerRig(string root, string? unresolvedSid = null)
        {
            var runner = new FakeRunner();
            runner.Script = c =>
            {
                if (Path.GetFileName(c.Exe) == "permissionreset-smb.exe")
                    return new ToolResult(0, Sds.Line(c.Args[2], Sds.Raw(0x0004, Sds.Allow(Sds.Admins))) + "\n" + Sds.Line(c.Args[3], Sds.Raw(0x0004, Sds.Allow(Sds.Admins))) + "\n", "");
                if (c.Args[0] == "--from-smb-descriptor")
                    return unresolvedSid is null
                        ? new ToolResult(0, "{\"complete\":true,\"dacl_form\":\"inherits\",\"perms\":{\"acl\":[\"A:fd:EVERYONE@:rxtncy\"]},\"unresolved\":[],\"unrepresentable\":[]}", "")
                        : new ToolResult(0, $"{{\"complete\":false,\"perms\":null,\"unresolved\":[\"{unresolvedSid}\"],\"unrepresentable\":[]}}", "");
                return new ToolResult(0, "protocol: nfsv4\n", "");
            };
            Maker = new SpecMaker(runner, Tools, new SidNames(new FakeLookup()), () => new DateTime(2026, 12, 1, 0, 0, 0, DateTimeKind.Utc), root);
            SpecPathMade = System.IO.Path.Combine(root, "20261201T000000Z", "spec.yaml");
        }
    }

    sealed class TempDir2 : IDisposable
    {
        public string Path { get; } = Directory.CreateDirectory(System.IO.Path.Combine(System.IO.Path.GetTempPath(), "prsmb-explore-" + Guid.NewGuid().ToString("N"))).FullName;
        public void Dispose() { try { Directory.Delete(Path, true); } catch (IOException) { } }
    }
}

// The console never writes an ACL. A source scan is a blunt check, on purpose: a write API that
// appears in the GUI project at all is a design change, and has to be argued for in this test.
public class GuiNeverWritesTests
{
    static string GuiSrc()
    {
        for (var d = new DirectoryInfo(AppContext.BaseDirectory); d is not null; d = d.Parent)
            if (File.Exists(Path.Combine(d.FullName, "PermissionResetSmb.Gui.sln")))
                return Path.Combine(d.FullName, "src", "PermissionReset.Smb.Gui");
        throw new DirectoryNotFoundException("PermissionResetSmb.Gui.sln not found above the test binaries");
    }

    [Fact]
    public void NoSourceFile_NamesAWriteApi_OrTheWindowsProject()
    {
        var banned = new[] { "SetKernelObjectSecurity", "SetNamedSecurityInfo", "SetSecurityInfo", "SetFileSecurity", "SetAccessControl",
            "IWritableTree", "Win32Tree", "Win32Security", "DescriptorBuilder", "PermissionReset.Smb.Windows", "SecurityInformation" };
        var hits = new List<string>();
        foreach (var f in Directory.EnumerateFiles(GuiSrc(), "*", SearchOption.AllDirectories)
                     .Where(f => f.EndsWith(".cs") || f.EndsWith(".xaml") || f.EndsWith(".csproj"))
                     .Where(f => !f.Contains("\\obj\\") && !f.Contains("\\bin\\")))
        {
            var text = File.ReadAllText(f);
            foreach (var b in banned.Where(text.Contains)) hits.Add($"{Path.GetFileName(f)}: {b}");
        }
        Assert.Empty(hits);
    }

    [Fact]
    public void TheGuiProject_ReferencesCoreOnly()
    {
        var refs = System.Text.RegularExpressions.Regex.Matches(File.ReadAllText(Path.Combine(GuiSrc(), "PermissionReset.Smb.Gui.csproj")),
            "<ProjectReference Include=\"([^\"]+)\"").Select(m => Path.GetFileNameWithoutExtension(m.Groups[1].Value)).ToArray();
        Assert.Equal(["PermissionReset.Smb.Core"], refs);
    }
}

// Live (gated like LiveToolsTests): the real build-spec turns canned inspect output into a real
// spec.yaml. Only `inspect` is faked, since it needs an elevated shell and a share; nothing here
// touches a tree. It proves the console's composed spec-JSON and fragment parsing against the
// tool's actual output rather than against this repo's idea of it.
public sealed class SpecMakerLiveTests : TempDirTests
{
    sealed class InspectFaked(IToolRunner real, string dir, string file) : IToolRunner
    {
        public Task<ToolResult> RunAsync(CommandLine c, CancellationToken ct = default) =>
            Path.GetFileName(c.Exe) == "permissionreset-smb.exe"
                ? Task.FromResult(new ToolResult(0, Sds.Line(dir, Sds.Raw(0x0004, Sds.Allow(Sds.Admins), Sds.Allow(Sds.Everyone, 0x1200a9, 0x03), Sds.Inherited(Sds.Alice))) + "\n"
                    + Sds.Line(file, Sds.Raw(0x0004, Sds.Allow(Sds.Admins, flags: 0))) + "\n", ""))
                : real.RunAsync(c, ct);
    }

    [LiveFact]
    public async Task RealBuildSpec_MakesASpecFromCopiedPermissions()
    {
        var tools = ToolPaths.In(LiveTools.Dir!);
        const string dir = "\\\\srv\\share\\ex\\folder", file = "\\\\srv\\share\\ex\\file.txt";
        var lookup = new FakeLookup().With(Sds.Admins, "BUILTIN", "Administrators");
        var maker = new SpecMaker(new InspectFaked(new PipeToolRunner(), dir, file), tools, new SidNames(lookup),
            () => DateTime.UtcNow, Path.Combine(Temp, "specs"));
        var r = await maker.MakeAsync(new CopySource(dir, true), new CopySource(file, false));
        Assert.True(r.Ok, string.Join("; ", r.Problems));
        var yaml = File.ReadAllText(r.SpecPath!);
        Assert.Contains("Administrators@BUILTIN", yaml);
        Assert.Contains("EVERYONE@", yaml);
        Assert.Contains("type: directory", yaml);
        Assert.Contains("type: file", yaml);
        // The plan builds from it (build-spec --smb-plan is the real validator of the YAML).
        var plan = await new PipeToolRunner().RunAsync(new CommandLine(tools.BuildSpec, ["--smb-plan", r.SpecPath!]));
        Assert.Equal(0, plan.ExitCode);
        Assert.Contains("\"schema\": 2", plan.Stdout);
    }
}

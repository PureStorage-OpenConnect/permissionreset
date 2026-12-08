using System.Text.Json;
using PermissionReset.Smb.Core;
using PermissionReset.Smb.Gui.Services;
using PermissionReset.Smb.Gui.ViewModels;

namespace PermissionReset.Smb.Gui.Tests;

// The plan preview (plan-smb-gui.md 7.7 "Next 2" and 7.8 "Preview"): one card per rule from Core's Plan, in the
// plan's words, before any run; and the Explore preview's audit group under "Also copy audit entries".

static class Plans
{
    public static PlanAce Allow(string principal, string sid, uint mask = 0x1f01ff, byte flags = 0x03) =>
        new($"A:fd:{principal}:rwx", 0, 0, 0, flags, mask, principal, false, sid, "");

    public static PlanAce Audit(string principal, string sid, byte flags = 0x43) =>
        new($"U:fdS:{principal}:rwx", 0, 0, 2, flags, 0x1f01ff, principal, false, sid, "");

    public static PlanRule Rule(string label, string type = "", string pattern = "", string path = "", bool saclSet = false,
        bool keepDacl = false, IReadOnlyList<PlanAce>? dacl = null, IReadOnlyList<PlanAce>? sacl = null) =>
        new(label, new PlanMatch(type, pattern, path), saclSet, keepDacl, dacl is not null, false, false, "", "", sacl, dacl);

    public static Plan Make(int schema, PlanRule def, PlanExclude? exclude = null, params PlanRule[] rules) =>
        new(schema, "spec.yaml", "nfsv4", exclude ?? new PlanExclude([], [], []), def, rules);

    public static string Write(string dir, Plan plan)
    {
        var f = Path.Combine(dir, Guid.NewGuid().ToString("N") + ".json");
        File.WriteAllText(f, JsonSerializer.Serialize(plan));
        return f;
    }
}

public class PlanPreviewTests
{
    static readonly PlanAce Everyone = Plans.Allow("EVERYONE@", "S-1-1-0", 0x1200a9);

    [Theory]
    [InlineData("directory", "audit*", "", "Folders whose name matches \"audit*\".")]
    [InlineData("file", "", "", "Files (all of them).")]
    [InlineData("", "", "", "Folders and files (all of them).")]
    [InlineData("file", "*.log", "a/**", "Files whose name matches \"*.log\", and whose path under the root matches \"a/**\" (not case sensitive).")]
    [InlineData("directory", "", "dept/*/ops", "Folders whose path under the root matches \"dept/*/ops\" (not case sensitive).")]
    public void TheScopeNamesTheTypeThePatternAndThePath(string type, string pattern, string path, string want)
    {
        var p = PlanPreview.From(Plans.Make(2, Plans.Rule("default", dacl: []), null, Plans.Rule("rule[0]", type, pattern, path, dacl: [Everyone])));
        Assert.Equal(want, p.Rules[0].Scope);
        Assert.Equal("rule[0]", p.Rules[0].Label);
    }

    [Fact]
    public void RulesAreInThePlansOrder_AndTheOrderRuleIsSaid()
    {
        var p = PlanPreview.From(Plans.Make(2, Plans.Rule("default", dacl: []), null,
            Plans.Rule("rule[0]", "directory", dacl: [Everyone]), Plans.Rule("rule[1]", "file", dacl: [Everyone])));
        Assert.Equal(["rule[0]", "rule[1]"], p.Rules.Select(r => r.Label).ToArray());
        Assert.Contains("first rule that matches", p.Order);
        Assert.Equal("Every object that no rule matches.", p.Default.Scope);
    }

    [Fact]
    public void NoRulesMeansEveryObjectGetsTheDefault()
    {
        var p = PlanPreview.From(Plans.Make(2, Plans.Rule("default", dacl: [Everyone])));
        Assert.Empty(p.Rules);
        Assert.Equal("No rule: every object gets the default.", p.Order);
    }

    [Fact]
    public void AnAclRuleListsItsEntriesInPlainWords_WithTheNamesThePlanGave()
    {
        var p = PlanPreview.From(Plans.Make(2, Plans.Rule("default", dacl: []), null,
            Plans.Rule("rule[0]", "directory", dacl: [Plans.Allow("Domain Admins@EXAMPLE", "S-1-5-21-1-2-3-512")])));
        var c = p.Rules[0];
        Assert.Equal("Own entries: replaced · Inherited: kept", c.DaclHeading);
        Assert.Equal("Rule 1: all folders", c.Title);
        var e = Assert.Single(c.DaclEntries);
        Assert.Equal("Domain Admins@EXAMPLE", e.Principal);
        Assert.Equal("ALLOW", e.Tag);
        Assert.Contains("this folder, subfolders and files", e.Sentence);
        Assert.Equal("This folder, subfolders and files", e.AppliesText);      // the table cells (7.9.3)
        Assert.False(string.IsNullOrEmpty(e.Rights));
        Assert.DoesNotContain("S-1-5-21", e.Sentence);
    }

    [Fact]
    public void AFileRuleDescribesItsEntriesForAFile()
    {
        var p = PlanPreview.From(Plans.Make(2, Plans.Rule("default", dacl: []), null,
            Plans.Rule("rule[0]", "file", dacl: [Plans.Allow("EVERYONE@", "S-1-1-0", 0x1200a9, flags: 0)])));
        Assert.EndsWith("on this file.", Assert.Single(p.Rules[0].DaclEntries).Sentence);
    }

    [Fact]
    public void AnAclRuleWithNoEntriesRemovesEveryOwnEntry()
    {
        var p = PlanPreview.From(Plans.Make(2, Plans.Rule("default", dacl: [])));
        Assert.Equal("Own entries: removed · Inherited: kept", p.Default.DaclHeading);
        Assert.False(p.Default.HasDaclEntries);
    }

    [Fact]
    public void ASaclOnlyRuleKeepsTheAccessEntries_AndAnAclOnlyRuleKeepsTheAuditEntries()
    {
        var plan = Plans.Make(3, Plans.Rule("default", dacl: [Everyone]), null,
            Plans.Rule("rule[0]", "directory", saclSet: true, keepDacl: true, sacl: [Plans.Audit("EVERYONE@", "S-1-1-0")]));
        var p = PlanPreview.From(plan);
        Assert.Equal("Own entries: kept", p.Rules[0].DaclHeading);
        Assert.Empty(p.Rules[0].DaclEntries);
        Assert.Equal("Own audit entries: replaced · Inherited: kept", p.Rules[0].AuditHeading);
        var a = Assert.Single(p.Rules[0].AuditEntries);
        Assert.Equal("AUDIT SUCCESS", a.Tag);
        Assert.Contains("Log successful", a.Sentence);
        Assert.Equal("Own audit entries: kept", p.Default.AuditHeading);
        Assert.False(p.Default.HasAuditEntries);
    }

    [Fact]
    public void AnEmptySaclListClearsTheAuditEntries()
    {
        var p = PlanPreview.From(Plans.Make(3, Plans.Rule("default", keepDacl: true, saclSet: true, sacl: [])));
        Assert.Equal("Own audit entries: cleared", p.Default.AuditHeading);
        Assert.True(p.Default.HasAudit);
    }

    [Fact]
    public void ADaclOnlyPlanHasNoAuditGroup_AndSaysAuditEntriesStay()
    {
        var p = PlanPreview.From(Plans.Make(2, Plans.Rule("default", dacl: [Everyone])));
        Assert.False(p.Default.HasAudit);
        Assert.StartsWith("Audit entries, owner and group", p.NotInPlan);
        var s3 = PlanPreview.From(Plans.Make(3, Plans.Rule("default", dacl: [Everyone], saclSet: true, sacl: [Plans.Audit("EVERYONE@", "S-1-1-0")])));
        Assert.StartsWith("Owner and group", s3.NotInPlan);
    }

    [Fact]
    public void ExcludesAreNamedFromBaseAndPath_AndAbsentWhenThereAreNone()
    {
        var none = PlanPreview.From(Plans.Make(2, Plans.Rule("default", dacl: [Everyone])));
        Assert.False(none.HasExcludes);
        var p = PlanPreview.From(Plans.Make(2, Plans.Rule("default", dacl: [Everyone]), new PlanExclude(["raw"], [".snapshot", "~$*"], ["old/**"])));
        Assert.True(p.HasExcludes);
        Assert.Contains("\".snapshot\", \"~$*\"", p.Excludes);
        Assert.Contains("\"old/**\"", p.Excludes);
        Assert.DoesNotContain("raw", p.Excludes);          // the spec's raw list adds nothing to base and path
    }
}

public class PlanInfoPreviewTests : TempDirTests
{
    [Fact]
    public void ALoadablePlanCarriesItsPreview()
    {
        var f = Plans.Write(Temp, Plans.Make(2, Plans.Rule("default", dacl: [Plans.Allow("EVERYONE@", "S-1-1-0")]), null, Plans.Rule("rule[0]", "file", dacl: [])));
        var info = PlanInfo.Read(f);
        Assert.Null(info.Refusal);
        Assert.Single(info.Preview!.Rules);
    }

    [Fact]
    public void APlanCoreCannotLoad_HasNoCards_AndNoRefusalOfItsOwn()
    {
        var f = Path.Combine(Temp, "p.json");
        File.WriteAllText(f, "{\"schema\":3,\"rules\":[]}");
        var info = PlanInfo.Read(f);
        Assert.Null(info.Preview);
        Assert.Null(info.Refusal);
    }

    [Fact]
    public void ARefusedSchemaHasNoCards()
    {
        var f = Path.Combine(Temp, "p.json");
        File.WriteAllText(f, "{\"schema\":1}");
        var info = PlanInfo.Read(f);
        Assert.Null(info.Preview);
        Assert.NotNull(info.Refusal);
    }
}

public class PlanCardsRunTests
{
    [Fact]
    public async Task TheCardsAppearWithThePlan_BeforeAnyCheck_AndGoWithTheRun()
    {
        using var rig = new Rig("2");
        rig.Cli.PlanBody = JsonSerializer.Serialize(Plans.Make(2, Plans.Rule("default", dacl: [Plans.Allow("EVERYONE@", "S-1-1-0")]), null,
            Plans.Rule("rule[0]", "directory", "audit*", dacl: [])));
        await rig.ReadyAsync();
        Assert.Null(rig.Vm.PlanCards);
        await rig.Vm.BuildPlanAsync();
        Assert.True(rig.Vm.PlanReady);
        Assert.Equal(StepState.Pending, rig.Vm.Step(StepKind.Check).State);
        var cards = rig.Vm.PlanCards!;
        Assert.Equal("Folders whose name matches \"audit*\".", Assert.Single(cards.Rules).Scope);
        Assert.Equal("1 rule · valid", rig.Vm.Step(StepKind.Plan).Line);                 // 7.9.3: how many rules, in plain words
        rig.Vm.NewRun();
        Assert.Null(rig.Vm.PlanCards);
    }

    [Fact]
    public async Task ARunOpenedLaterShowsTheCardsOfItsPlan()
    {
        using var rig = new Rig("3");
        rig.Cli.PlanBody = JsonSerializer.Serialize(Plans.Make(3, Plans.Rule("default", keepDacl: true, saclSet: true, sacl: [Plans.Audit("EVERYONE@", "S-1-1-0")])));
        await rig.ReadyAsync();
        await rig.Vm.BuildPlanAsync();
        await rig.Vm.CheckAsync();
        var run = rig.Vm.RunFolderPath;
        rig.Vm.NewRun();
        rig.Vm.RefreshRuns();
        rig.Vm.SelectedRun = rig.Vm.Runs.First(r => r.Path == run);
        await rig.Vm.OpenRunAsync();
        Assert.Equal("Own audit entries: replaced · Inherited: kept", rig.Vm.PlanCards!.Default.AuditHeading);
    }

    [Fact]
    public async Task APlanWithTheStubBody_ShowsNoCards_AndStillRuns()
    {
        using var rig = new Rig("2");
        await rig.ReadyAsync();
        await rig.Vm.BuildPlanAsync();
        Assert.Null(rig.Vm.PlanCards);
        Assert.True(rig.Vm.PlanReady);
    }
}

public class ExplorePreviewAuditTests : TempDirTests
{
    const string Dir = "\\\\srv\\share\\source\\folder";
    const string File_ = "\\\\srv\\share\\source\\file.txt";
    static readonly ToolPaths Tools = new("C:\\t\\permissionreset-smb.exe", "C:\\t\\build-spec.exe");

    SpecMaker Maker()
    {
        var runner = new FakeRunner();
        var lookup = new FakeLookup().With(Sds.Admins, "BUILTIN", "Administrators");
        runner.Script = c =>
        {
            if (Path.GetFileName(c.Exe) == "permissionreset-smb.exe")
                return new ToolResult(0, Sds.Line(Dir, Sds.RawAudited(0x0004, Sds.Allow(Sds.Admins)), true) + "\n"
                    + Sds.Line(File_, Sds.Raw(0x0004, Sds.Allow(Sds.Admins, flags: 0)), true) + "\n", "");
            if (c.Args[0] == "--from-smb-descriptor")
            {
                var isDir = c.Args[c.Args.ToList().IndexOf("--path") + 1] == Dir;
                return new ToolResult(0, "{\"schema\":1,\"kind\":\"spec_fragment\",\"complete\":true,\"dacl_form\":\"inherits\",\"perms\":{\"acl\":[\"A:fd:EVERYONE@:rxtncy\"],\"sacl\":"
                    + (isDir ? "[\"U:fdS:EVERYONE@:rwadDxtTcCoy\"]" : "null") + "},\"unresolved\":[],\"unrepresentable\":[]}", "");
            }
            if (c.Args[0] == "--from-spec-json") return new ToolResult(0, "protocol: nfsv4\n", "");
            throw new InvalidOperationException(c.Display);
        };
        return new SpecMaker(runner, Tools, new SidNames(lookup), () => new DateTime(2026, 12, 1, 1, 2, 3, DateTimeKind.Utc), Temp);
    }

    [Fact]
    public async Task WithTheOptIn_TheFolderCardShowsItsAuditEntries_AndTheFileCardSaysItKeepsThem()
    {
        var r = await Maker().MakeAsync(new CopySource(Dir, true), new CopySource(File_, false), includeAudit: true);
        Assert.True(r.Ok, string.Join("; ", r.Problems));
        var p = r.Preview!;
        Assert.True(p.IncludesAudit);
        var dir = p.Rules[0];
        Assert.True(dir.CopiesAudit);
        Assert.True(dir.HasAuditEntries);
        Assert.StartsWith("Every folder under the target also gets these own audit entries", dir.AuditHeading);
        Assert.Contains("Log successful", Assert.Single(dir.Audit!).Sentence);
        var file = p.Rules[1];
        Assert.True(file.CopiesAudit);
        Assert.False(file.HasAuditEntries);
        Assert.Contains("keeps its own audit entries", file.AuditHeading);
    }

    [Fact]
    public async Task WithoutTheOptIn_ThereIsNoAuditGroup()
    {
        var r = await Maker().MakeAsync(new CopySource(Dir, true), new CopySource(File_, false));
        var p = r.Preview!;
        Assert.False(p.IncludesAudit);
        Assert.All(p.Rules, x => { Assert.False(x.CopiesAudit); Assert.Equal("", x.AuditHeading); });
    }

    [Fact]
    public void TheNotInThisSpecLineFollowsTheOptIn()
    {
        var explore = new ExploreViewModel(new FakeLister(), new Inspector(new FakeRunner(), Tools), new SidNames(new FakeLookup()), () => Maker());
        Assert.Contains("audit entries", explore.PreviewNotIn);
        explore.Preview = new SpecPreview([], [], IncludesAudit: true);
        Assert.DoesNotContain("audit entries", explore.PreviewNotIn);
        explore.Preview = new SpecPreview([], []);
        Assert.Contains("audit entries", explore.PreviewNotIn);
    }

    [Fact]
    public void ARuleWithAuditAndNoAccessEntries_IsNotSaidToBeLeftAlone()
    {
        var withAudit = new PreviewRule(true, Dir, true, [], false,
            [new AceDescription("AUDIT SUCCESS", "Everyone", "S-1-1-0", false, "Log successful any access on this folder.", false, null, "", false)]);
        Assert.StartsWith("Folders keep their access entries", withAudit.Heading);
        var plain = new PreviewRule(true, Dir, true, [], false);
        Assert.StartsWith("Folders are left alone", plain.Heading);
    }
}

// 7.9.3 and the lab finding: the plan carries a SID only for EVERYONE@, OWNER@ and GROUP@. A named account has the
// name and an empty SID, and the card used to show it with no principal at all.
public class PlanCardNamesTests
{
    [Fact]
    public void ANamedAccountWithNoSidShowsItsName_AndEveryoneStillShows()
    {
        var p = PlanPreview.From(Plans.Make(2, Plans.Rule("default", dacl: []), null,
            Plans.Rule("rule[0]", "directory", dacl:
            [
                Plans.Allow("alice@EXAMPLE", ""),
                Plans.Allow("Domain Users@EXAMPLE", ""),
                Plans.Allow("EVERYONE@", "S-1-1-0", 0x1200a9),
            ])));
        var who = p.Rules[0].DaclEntries.Select(e => e.Principal).ToArray();
        Assert.Equal(["alice@EXAMPLE", "Domain Users@EXAMPLE", "Everyone"], who);
        Assert.All(p.Rules[0].DaclEntries, e => Assert.NotEqual("", e.Principal));
    }

    [Fact]
    public void ANamedAuditEntryWithNoSidShowsItsName_Too()
    {
        var p = PlanPreview.From(Plans.Make(3, Plans.Rule("default", keepDacl: true, saclSet: true, sacl: [Plans.Audit("auditors@EXAMPLE", "")])));
        Assert.Equal("auditors@EXAMPLE", Assert.Single(p.Default.AuditEntries).Principal);
    }

    [Theory]
    [InlineData("directory", "", "", "Rule 1: all folders")]
    [InlineData("file", "", "", "Rule 1: all files")]
    [InlineData("", "", "", "Rule 1: all folders and files")]
    [InlineData("directory", "audit*", "", "Rule 1: folders named audit*")]
    [InlineData("file", "*.log", "a/**", "Rule 1: files named *.log, under a/**")]
    public void ARuleHasAPlainTitle_NotRule0InBrackets(string type, string pattern, string path, string want)
    {
        var p = PlanPreview.From(Plans.Make(2, Plans.Rule("default", dacl: []), null, Plans.Rule("rule[0]", type, pattern, path, dacl: [Plans.Allow("EVERYONE@", "S-1-1-0")])));
        Assert.Equal(want, p.Rules[0].Title);
        Assert.DoesNotContain("[", p.Rules[0].Title);
        Assert.Equal("Default: every other object", p.Default.Title);
    }

    [Fact]
    public void TheCellsOfAnEntry_AreTheRightsAndWhereItApplies_NotOneSentence()
    {
        var p = PlanPreview.From(Plans.Make(3, Plans.Rule("default", dacl: [Plans.Allow("EVERYONE@", "S-1-1-0", 0x1200a9)], saclSet: true, sacl: [Plans.Audit("EVERYONE@", "S-1-1-0")])));
        var a = Assert.Single(p.Default.DaclEntries);
        Assert.Equal("ALLOW", a.Tag);
        Assert.Contains("ead", a.Rights);
        Assert.False(string.IsNullOrEmpty(a.AppliesText));
        var u = Assert.Single(p.Default.AuditEntries);
        Assert.StartsWith("Successful", u.Rights);
    }
}

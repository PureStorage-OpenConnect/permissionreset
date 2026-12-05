using System.ComponentModel;
using System.Text.Json;
using PermissionReset.Smb.Core;
using static PermissionReset.Smb.Tests.CheckerTests;

namespace PermissionReset.Smb.Tests;

// apply's records, evidence, privileges and exit codes, through FakeTree. The walk and its guards
// are in ApplyTests; these pin what the CLI does around them.
public sealed class ApplyCliTests : IDisposable
{
    readonly List<string> _temp = [];

    string Temp(string kind)
    {
        var p = Path.Combine(Path.GetTempPath(), $"smb{kind}-{Guid.NewGuid():N}");
        _temp.Add(p);
        return p;
    }

    string PlanFile(Plan p)
    {
        var f = Temp("plan") + ".json";
        _temp.Add(f);
        File.WriteAllText(f, JsonSerializer.Serialize(p));
        return f;
    }

    public void Dispose()
    {
        foreach (var p in _temp)
        {
            if (File.Exists(p)) File.Delete(p);
            else if (Directory.Exists(p)) Directory.Delete(p, true);
        }
    }

    sealed record Result(int Code, string Out, string Err, List<string> Enabled, List<string> Disabled);

    static Result RunWith(FakeTree tree, string? missingPrivilege, Func<string, string?>? resolve, params string[] args)
    {
        var enabled = new List<string>();
        var disabled = new List<string>();
        var deps = new CheckDeps(
            n =>
            {
                if (n == missingPrivilege) throw new Win32Exception(1300, $"this account does not hold {n}; run elevated as an account that does");
                enabled.Add(n);
            },
            _ => tree,
            resolve ?? (_ => null),
            disabled.Add);
        var o = new StringWriter();
        var e = new StringWriter();
        // The record-content assertions read stdout: --records - keeps the per-object records
        // there (and no record file appears in the current directory, whatever the options are).
        if (args[0] is "check" or "apply")
            args = args.Contains("--records") ? args : [args[0], "--records", "-", .. args[1..]];
        int code = Cli.Run(args, o, e, check: deps);
        return new Result(code, o.ToString(), e.ToString(), enabled, disabled);
    }

    static Result Run(FakeTree tree, params string[] args) => RunWith(tree, null, null, args);

    static FakeTree Flattened() => new(new()
    {
        [""] = new(true, DirWant, true),
        ["a"] = new(true, DirWant, true),
        ["a/f.txt"] = new(false, FileWant, true),
    });

    static bool TreeWritten(FakeTree t) => t.Writes.Any(w => !w.Rel.StartsWith(Preflight.Prefix, StringComparison.Ordinal));

    [Fact]
    public void ApplyConvergesAndRecordsEvidence()
    {
        var tree = Flattened();
        var ev = Temp("ev");
        var r = Run(tree, "apply", "--evidence-dir", ev, PlanFile(Usual), @"\\array\share\dept");
        Assert.Equal(0, r.Code);
        Assert.Equal(["SeBackupPrivilege", "SeSecurityPrivilege"], r.Enabled);
        Assert.Equal(["SeRestorePrivilege"], r.Disabled);
        Assert.Contains("preflight passed", r.Err);
        Assert.Contains("written 2", r.Err);
        Assert.Contains("apply: complete", r.Err);
        Assert.Contains("\"outcome\":\"written\"", r.Out);
        Assert.DoesNotContain("before", r.Out);                       // raw descriptors go to the evidence only

        var lines = File.ReadAllLines(Path.Combine(ev, Evidence.ShardName));
        Assert.Equal(3, lines.Length);
        Assert.Contains(lines, l => l.StartsWith(@"OK: set dacl \\array\share\dept") && l.Contains("\tbefore=") && l.Contains("\tafter="));
        Assert.Contains(lines, l => l.StartsWith("SAME: "));
        using var m = JsonDocument.Parse(File.ReadAllText(Path.Combine(ev, "manifest.json")));
        Assert.Equal("complete", m.RootElement.GetProperty("status").GetString());
        Assert.Equal(3, m.RootElement.GetProperty("records").GetInt64());
        Assert.Single(m.RootElement.GetProperty("shards").EnumerateArray());   // a phase 2 manifest is unchanged
        Assert.False(m.RootElement.TryGetProperty("sacl_forms", out _));
        var shard = m.RootElement.GetProperty("shards")[0];
        Assert.Equal(Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(Path.Combine(ev, Evidence.ShardName)))).ToLowerInvariant(),
            shard.GetProperty("sha256").GetString());
        Assert.StartsWith("preflight passed", m.RootElement.GetProperty("preflight").GetString());
    }

    [Fact]
    public void TheApplyRecordsFileKeepsDaclChangeWhileBeforeAndAfterStayStripped()
    {
        // The records file is the stripped view (raw descriptors live in the evidence only), but
        // dacl_change is not stripped: it is the field the GUI reads.
        var recs = Temp("records");
        var tree = new FakeTree(new()
        {
            [""] = new(true, [A(AceFlags.ObjectInherit | AceFlags.ContainerInherit, "S-1-5-21-9-9-9-9")], true),
            ["f.txt"] = new(false, [A(AceFlags.Inherited, "S-1-5-21-9-9-9-9")], false),
        });
        var r = Run(tree, "apply", "--records", recs, "--evidence-dir", Temp("ev"), PlanFile(Usual), "R");
        Assert.Equal(0, r.Code);
        var lines = File.ReadAllLines(recs);
        var written = lines.Single(l => l.Contains("\"outcome\":\"written\""));
        Assert.Contains("\"dacl_change\":", written);
        Assert.Contains("\"op\":\"remove\"", written);
        Assert.DoesNotContain("\"before\"", written);
        Assert.DoesNotContain("\"after\"", written);
        var ok = lines.Single(l => l.Contains("\"outcome\":\"ok\""));
        Assert.DoesNotContain("\"dacl_change\"", ok);
    }

    [Fact]
    public void APlanThatSetsAnOwnerEnablesRestoreAndPrintsThePrincipalTable()
    {
        var plan = Usual with { Rules = [.. Usual.Rules.Select(r => r.Match.Type == "file" ? r with { Owner = "owner@example.net" } : r)] };
        var tree = Flattened();
        var r = RunWith(tree, null, n => n == "owner@example.net" ? Admins : null, "apply", PlanFile(plan), "R");
        Assert.Equal(0, r.Code);
        Assert.Contains("SeRestorePrivilege", r.Enabled);
        Assert.Empty(r.Disabled);
        Assert.Contains($"apply: principal owner@example.net = {Admins}", r.Err);
    }

    [Fact]
    public void ARefusedPreflightWritesNothingInTheTree()
    {
        var tree = Flattened();
        tree.DropSacl = true;
        var ev = Temp("ev");
        var r = Run(tree, "apply", "--evidence-dir", ev, PlanFile(Usual), "R");
        Assert.Equal(1, r.Code);
        Assert.Contains("preflight refused", r.Err);
        Assert.Contains("nothing in the tree was written", r.Err);
        Assert.Empty(r.Out);
        Assert.False(TreeWritten(tree));
        Assert.DoesNotContain(tree.Objs.Keys, k => k.StartsWith(Preflight.Prefix));
        using var m = JsonDocument.Parse(File.ReadAllText(Path.Combine(ev, "manifest.json")));
        Assert.Equal("incomplete", m.RootElement.GetProperty("status").GetString());
    }

    [Fact]
    public void ARefusedPreflightLeavesNoCheckpointSoTheSameCommandCanBeRerun()
    {
        var tree = Flattened();
        tree.DropSacl = true;
        var cp = Temp("cp");
        var plan = PlanFile(Usual);
        var r = Run(tree, "apply", "--checkpoint", cp, plan, "R");
        Assert.Equal(1, r.Code);
        Assert.Contains("preflight refused", r.Err);
        Assert.False(File.Exists(cp));

        tree.DropSacl = false;                                         // the operator fixes the array
        r = Run(tree, "apply", "--checkpoint", cp, plan, "R");
        Assert.Equal(0, r.Code);
        Assert.Contains("apply: complete", r.Err);
        Assert.StartsWith("permissionreset-smb checkpoint v2 ", File.ReadLines(cp).First());
    }

    [Fact]
    public void APlanWithAByteOrderMarkAppliesAsItChecks()
    {
        var plan = PlanFile(Usual);
        File.WriteAllText(plan, File.ReadAllText(plan), new System.Text.UTF8Encoding(encoderShouldEmitUTF8Identifier: true));
        Assert.Equal(0xEF, File.ReadAllBytes(plan)[0]);
        var r = Run(Flattened(), "apply", plan, "R");
        Assert.Equal(0, r.Code);
        Assert.Contains("apply: complete", r.Err);
    }

    [Fact]
    public void AMissingSecurityPrivilegeWritesNothing()
    {
        var tree = Flattened();
        var cp = Temp("cp");
        var r = RunWith(tree, "SeSecurityPrivilege", null, "apply", "--checkpoint", cp, PlanFile(Usual), "R");
        Assert.Equal(1, r.Code);
        Assert.Contains("SeSecurityPrivilege", r.Err);
        Assert.Empty(tree.Writes);
        Assert.False(File.Exists(cp));
    }

    [Fact]
    public void AGuardStopExitsOneAndTheManifestSaysWhy()
    {
        var tree = Flattened();
        tree.AfterWrite = rel => { if (rel == "a") tree.Objs[rel] = tree.Objs[rel] with { Protected = true }; };
        var ev = Temp("ev");
        var r = Run(tree, "apply", "--evidence-dir", ev, PlanFile(Usual), "R");
        Assert.Equal(1, r.Code);
        Assert.Contains("apply: G2:", r.Err);
        Assert.Contains("apply: incomplete", r.Err);
        using var m = JsonDocument.Parse(File.ReadAllText(Path.Combine(ev, "manifest.json")));
        Assert.StartsWith("G2:", m.RootElement.GetProperty("stop").GetString());
        Assert.Contains(File.ReadAllLines(Path.Combine(ev, Evidence.ShardName)), l => l.StartsWith("ERR: ") && l.Contains("\tafter="));
    }

    [Fact]
    public void ACheckpointResumesAndAStaleOneIsRefused()
    {
        var cp = Temp("cp");
        var plan = PlanFile(Usual);
        Assert.Equal(0, Run(Flattened(), "apply", "--checkpoint", cp, plan, "R").Code);
        var ev = Temp("ev");
        var again = Run(Flattened(), "apply", "--checkpoint", cp, "--evidence-dir", ev, plan, "R");
        Assert.Equal(1, again.Code);
        Assert.Contains("--resume", again.Err);
        Assert.False(Directory.Exists(ev));                            // a refused checkpoint leaves no evidence
        var resumed = Run(Flattened(), "apply", "--checkpoint", cp, "--resume", plan, "R");
        Assert.Equal(0, resumed.Code);
        Assert.Contains("2 director(ies) already complete", resumed.Err);
        Assert.Equal(1, Run(Flattened(), "apply", "--checkpoint", cp, "--resume", plan, "OTHER").Code);
    }

    [Fact]
    public void ANonEmptyEvidenceDirIsRefusedBeforeACheckpointIsMade()
    {
        var ev = Temp("ev");
        Directory.CreateDirectory(ev);
        File.WriteAllText(Path.Combine(ev, "x"), "");
        var cp = Temp("cp");
        var tree = Flattened();
        var r = Run(tree, "apply", "--evidence-dir", ev, "--checkpoint", cp, PlanFile(Usual), "R");
        Assert.Equal(1, r.Code);
        Assert.Contains("not empty", r.Err);
        Assert.False(File.Exists(cp));
        Assert.Empty(tree.Writes);
    }

    [Fact]
    public void AnUnresolvedPrincipalLeavesNoCheckpointOrEvidence()
    {
        var plan = Usual with { Rules = [.. Usual.Rules.Select(r => r with { Owner = "nobody@example.net" })] };
        var cp = Temp("cp");
        var ev = Temp("ev");
        var r = Run(Flattened(), "apply", "--checkpoint", cp, "--evidence-dir", ev, PlanFile(plan), "R");
        Assert.Equal(1, r.Code);
        Assert.Contains("nobody@example.net", r.Err);
        Assert.False(File.Exists(cp));
        Assert.False(Directory.Exists(ev));
    }

    // ---- phase 3: sacl: plans (smb/DESIGN-sacl-write.md sections 4.2, 5, 6, 7.2) ------------------

    const byte OI = AceFlags.ObjectInherit, CI = AceFlags.ContainerInherit, ID = AceFlags.Inherited,
        SA = AceFlags.SuccessfulAccess, FA = AceFlags.FailedAccess;

    static Ace AU(byte flags, string sid) => new(AceTypes.Audit, flags, 0x1, sid);
    static readonly Ace AuditDir = AU(OI | CI | SA | FA, Users);
    static readonly Ace AuditFile = AU(SA | FA, Users);

    // A schema 3 plan: phase 2's DACLs plus one ambient audit ACE per kind.
    static Plan AuditedPlan()
    {
        static PlanAce AUP(Ace a) => new("line", 0, 0, a.Type, a.Flags, a.Mask, "", false, a.Sid, "");
        PlanRule R(string label, string type, Ace[] dacl, Ace[] sacl) =>
            new(label, new PlanMatch(type, ""), true, false, true, false, false, "", "",
                sacl.Select(AUP).ToList(), dacl.Select(a => PA(a)).ToList());
        return new Plan(Plan.SmbSaclSchema, "t.yaml", "nfsv4", new PlanExclude(["skip"], ["skip"], []),
            new PlanRule("default", new PlanMatch("", ""), false, false, true, false, false, "", "", [],
                FileWant.Select(a => PA(a)).ToList()),
            [R("rule[0]", "directory", DirWant, [AuditDir]), R("rule[1]", "file", FileWant, [AuditFile])]);
    }

    // DACLs right, SACLs never audited (S:AI empty, K9).
    static FakeTree NeverAudited() => new(new()
    {
        [""] = new(true, DirWant, true),
        ["a"] = new(true, DirInherited, false),
        ["a/f.txt"] = new(false, FileInherited, false),
    });

    // x.txt needs both parts: its DACL is explicit-only and its SACL is S:P with an audit ACE the
    // rule does not name.
    static FakeTree TwoPart() => new(new()
    {
        [""] = new(true, DirWant, true, Sacl: [AuditDir], SaclProtected: true, SaclEverWritten: true),
        ["x.txt"] = new(false, [A(0, Other)], false, Sacl: [AU(SA | FA, Other)], SaclProtected: true, SaclEverWritten: true),
    });

    [Fact]
    public void ApplyWithASaclPlanRunsTheProbeThenWritesTheRootSaclOnce()
    {
        // The wired apply end to end: design 6's full preflight runs (the decision-18 shard lands
        // in the evidence directory), the root's SACL is written once, and the never-written
        // children follow it (K10).
        var tree = NeverAudited();
        int writesBeforeRootSaclRead = -1;
        tree.BeforeSaclRead = rel => { if (rel == "" && writesBeforeRootSaclRead < 0) writesBeforeRootSaclRead = tree.Writes.Count; };
        var ev = Temp("ev");
        var r = Run(tree, "apply", "--evidence-dir", ev, PlanFile(AuditedPlan()), @"\\array\share\dept");
        Assert.True(r.Code == 0, r.Err);
        Assert.Contains("preflight passed", r.Err);
        Assert.Contains("apply: complete", r.Err);
        Assert.DoesNotContain(tree.Objs.Keys, k => k.StartsWith(Preflight.Prefix));
        // checker.RootSacl ran only inside the probe, after step 2's bypass proof.
        Assert.True(writesBeforeRootSaclRead > 0);
        Assert.Contains(tree.Writes[..writesBeforeRootSaclRead],
            w => w.Rel.StartsWith(Preflight.Prefix, StringComparison.Ordinal) && (w.Info & SecurityInformation.Sacl) != 0);
        var w = Assert.Single(tree.Writes, x => !x.Rel.StartsWith(Preflight.Prefix, StringComparison.Ordinal));
        Assert.Equal("", w.Rel);
        Assert.Equal(SecurityInformation.Sacl | SecurityInformation.ProtectedSacl, w.Info);
        Assert.Contains("\"sacl_outcome\":\"written\"", r.Out);
        var shard = File.ReadAllText(Path.Combine(ev, ProbeShard.ShardName));
        Assert.Contains("PROBE-WRITE", shard);
        Assert.Contains("PROBE-REMOVE", shard);
        using var m = JsonDocument.Parse(File.ReadAllText(Path.Combine(ev, "manifest.json")));
        Assert.Equal("complete", m.RootElement.GetProperty("status").GetString());
        Assert.Equal("sacl-first", m.RootElement.GetProperty("write_order").GetString());
        // 7.2: the preflight shard is bound in the manifest beside the walk's shard.
        var shards = m.RootElement.GetProperty("shards").EnumerateArray().ToList();
        Assert.Equal(2, shards.Count);
        var pre = shards[0];
        Assert.Equal(ProbeShard.ShardName, pre.GetProperty("name").GetString());
        var bytes = File.ReadAllBytes(Path.Combine(ev, ProbeShard.ShardName));
        Assert.Equal(Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(bytes)).ToLowerInvariant(), pre.GetProperty("sha256").GetString());
        Assert.Equal(bytes.Length, pre.GetProperty("size").GetInt64());
        Assert.Equal(shard.Split('\n', StringSplitOptions.RemoveEmptyEntries).Length, pre.GetProperty("records").GetInt64());
        Assert.Equal(Evidence.ShardName, shards[1].GetProperty("name").GetString());
        // 7.2: sacl_forms counts on a sacl: plan.
        var sf = m.RootElement.GetProperty("sacl_forms");
        Assert.True(sf.GetProperty("protected").GetInt64() >= 1);       // the root
        Assert.True(sf.GetProperty("inherits").GetInt64() >= 1);        // its never-written children
        // Decision 18: with an evidence directory the probe is not also printed to stdout.
        Assert.DoesNotContain("\"probe\":", r.Out);
    }

    [Fact]
    public void TheSummaryCountsSaclFormsOnASaclPlanOnly()
    {
        // win01-lab's #93 probe, finding a: the forms: line counts DACL forms only, so a keep_dacl
        // run showed all zeros. A plan with a sacl: rule adds a sacl forms: line after it, in check
        // and in apply; a plan without one prints the phase 2 summary unchanged.
        foreach (var cmd in new[] { "check", "apply" })
        {
            var r = Run(NeverAudited(), cmd, PlanFile(AuditedPlan()), @"\\array\share\dept");
            Assert.True(r.Code == 0, r.Err);
            var forms = r.Err.Split('\n').ToList();
            int d = forms.FindIndex(l => l.StartsWith($"{cmd}: forms: "));
            int sl = forms.FindIndex(l => l.StartsWith($"{cmd}: sacl forms: "));
            Assert.True(d >= 0 && sl == d + 1, r.Err);
            Assert.Matches(@"inherits [1-9]", forms[sl]);       // a and a/f.txt inherit the root's audit ACEs
            Assert.Matches(@"protected [1-9]", forms[sl]);      // the root
        }
        var plain = Run(NeverAudited(), "check", PlanFile(Usual), "R");
        Assert.Contains("check: forms: ", plain.Err);
        Assert.DoesNotContain("sacl forms:", plain.Err);
    }

    [Fact]
    public void ApplyWithASaclPlanAndNoEvidenceDirPrintsTheProbeEventsAsNotes()
    {
        // Decision 18: without an evidence directory the probe's writes, read-backs and removals
        // still reach the operator, as NOTE lines.
        var r = Run(NeverAudited(), "apply", PlanFile(AuditedPlan()), @"\\array\share\dept");
        Assert.True(r.Code == 0, r.Err);
        Assert.Contains("apply: NOTE: the preflight probe events", r.Err);
        Assert.Contains("PROBE-WRITE", r.Err);
        Assert.Contains("PROBE-REMOVE", r.Err);
        // ...and to one machine-readable probe record on stdout, ahead of the walk's records.
        var first = r.Out.Split('\n', StringSplitOptions.RemoveEmptyEntries)[0];
        using var p = JsonDocument.Parse(first);
        var probe = p.RootElement.GetProperty("probe");
        Assert.True(probe.GetProperty("passed").GetBoolean());
        var kinds = probe.GetProperty("events").EnumerateArray().Select(e => e.GetProperty("kind").GetString()).ToList();
        Assert.Contains("write", kinds, StringComparer.OrdinalIgnoreCase);
        Assert.Contains("remove", kinds, StringComparer.OrdinalIgnoreCase);
    }

    [Fact]
    public void WriteOrderDaclFirstPrintsTheNoteOnceAndWritesAccessBeforeAuditing()
    {
        // 4.2: the switch orders one two-part object's two writes; dacl-first says what it risks,
        // once, before any write (decision 11). It applies only on the split (two-write) path, so
        // both runs pass --no-combined-write: the CLI's default is the combined write.
        int Notes(Result r) => r.Err.Split('\n').Count(l => l.Contains("NOTE: --write-order dacl-first"));
        var daclFirst = TwoPart();
        var r1 = Run(daclFirst, "apply", "--no-combined-write", "--write-order", "dacl-first", PlanFile(AuditedPlan()), "R");
        Assert.Equal(0, r1.Code);
        Assert.Equal(1, Notes(r1));
        Assert.Equal(SecurityInformation.Dacl | SecurityInformation.UnprotectedDacl,
            daclFirst.Writes.First(w => w.Rel == "x.txt").Info);

        var saclFirst = TwoPart();
        var r2 = Run(saclFirst, "apply", "--no-combined-write", PlanFile(AuditedPlan()), "R");
        Assert.Equal(0, r2.Code);
        Assert.Equal(0, Notes(r2));
        Assert.Equal(SecurityInformation.Sacl | SecurityInformation.UnprotectedSacl,
            saclFirst.Writes.First(w => w.Rel == "x.txt").Info);
    }

    // ---- the combined write (Q-SACL-COMBINED, the apply CLI's default) ----------------------------

    [Fact]
    public void DefaultApplyWritesTheTwoPartsInOneCombinedWriteAndPrintsTheNoteOnce()
    {
        // The default is the combined write: one Write with both parts, one "dacl,sacl" record,
        // write_mode combined in the manifest, and the combined-write NOTE once, before
        // any write. --no-combined-write is what the NOTE names as the two-write path.
        const string note = "NOTE: each two-part object's DACL and SACL go in one combined write";
        int Notes(Result r) => r.Err.Split('\n').Count(l => l.Contains(note));
        var tree = TwoPart();
        var ev = Temp("ev");
        var r = Run(tree, "apply", "--evidence-dir", ev, PlanFile(AuditedPlan()), "R");
        Assert.Equal(0, r.Code);
        Assert.Equal(1, Notes(r));
        Assert.Contains("(the default)", r.Err);
        Assert.DoesNotContain("unqualified", r.Err);
        Assert.Contains("--no-combined-write selects the two-write path", r.Err);
        var w = Assert.Single(tree.Writes, w => w.Rel == "x.txt");
        Assert.Equal(SecurityInformation.Dacl | SecurityInformation.Sacl,
            w.Info & (SecurityInformation.Dacl | SecurityInformation.Sacl));
        Assert.Contains(r.Out.Split('\n'),
            l => l.Contains("\"outcome\":\"written\"") && l.Contains("\"parts\":\"dacl,sacl\""));
        using var m = JsonDocument.Parse(File.ReadAllText(Path.Combine(ev, "manifest.json")));
        Assert.Equal("combined", m.RootElement.GetProperty("write_mode").GetString());

        // --combined-write is kept as a no-op for compatibility: same one write, same NOTE. (The
        // preflight probe's writes are excluded: its directory name is random per run.)
        var explicitTree = TwoPart();
        var r2 = Run(explicitTree, "apply", "--combined-write", PlanFile(AuditedPlan()), "R");
        Assert.Equal(0, r2.Code);
        Assert.Equal(1, Notes(r2));
        Assert.Single(explicitTree.Writes, w => w.Rel == "x.txt");
        static List<(string Rel, uint Info, byte[] Sd)> TreeWrites(FakeTree t) =>
            t.SentWrites.Where(w => !w.Rel.StartsWith(Preflight.Prefix, StringComparison.Ordinal)).ToList();
        Assert.Equal(TreeWrites(tree).Select(w => (w.Rel, w.Info)), TreeWrites(explicitTree).Select(w => (w.Rel, w.Info)));
        Assert.Equal(TreeWrites(tree).Select(w => w.Sd), TreeWrites(explicitTree).Select(w => w.Sd));
    }

    [Fact]
    public void NoCombinedWriteSplitsTheTwoWritesInWriteOrderAndPrintsNoCombinedNote()
    {
        // The opt-out: two writes in --write-order order (here dacl-first, so access goes first),
        // write_mode split in the manifest, and no combined-write NOTE.
        var tree = TwoPart();
        var ev = Temp("ev");
        var r = Run(tree, "apply", "--no-combined-write", "--write-order", "dacl-first", "--evidence-dir", ev,
            PlanFile(AuditedPlan()), "R");
        Assert.Equal(0, r.Code);
        Assert.DoesNotContain("one combined write", r.Err);
        var infos = tree.Writes.Where(w => w.Rel == "x.txt").Select(w => w.Info).ToList();
        Assert.Equal(2, infos.Count);
        Assert.Equal(SecurityInformation.Dacl | SecurityInformation.UnprotectedDacl,
            infos[0] & (SecurityInformation.Dacl | SecurityInformation.Sacl |
                SecurityInformation.ProtectedDacl | SecurityInformation.UnprotectedDacl));
        Assert.Equal(SecurityInformation.Sacl | SecurityInformation.UnprotectedSacl,
            infos[1] & (SecurityInformation.Dacl | SecurityInformation.Sacl |
                SecurityInformation.ProtectedSacl | SecurityInformation.UnprotectedSacl));
        Assert.Contains("NOTE: --write-order dacl-first", r.Err);     // the split path's NOTE, as before
        using var m = JsonDocument.Parse(File.ReadAllText(Path.Combine(ev, "manifest.json")));
        Assert.Equal("split", m.RootElement.GetProperty("write_mode").GetString());
    }

    [Fact]
    public void AnExplicitWriteOrderWithoutNoCombinedWritePrintsTheNoEffectNote()
    {
        // --write-order orders the split path only; under the combined default an explicit one is
        // accepted but documented: one write, no order, and no dacl-first NOTE.
        var tree = TwoPart();
        var r = Run(tree, "apply", "--write-order", "dacl-first", PlanFile(AuditedPlan()), "R");
        Assert.Equal(0, r.Code);
        Assert.Contains("--write-order has no effect without --no-combined-write", r.Err);
        Assert.DoesNotContain("NOTE: --write-order dacl-first", r.Err);
        Assert.Single(tree.Writes, w => w.Rel == "x.txt");
    }

    // A plan without a sacl: rule has no two-part objects: the combined default prints no NOTE
    // for it, and an explicit dacl-first keeps the split path's NOTE as before.
    [Fact]
    public void APlanWithoutSaclPrintsNoCombinedWriteNote()
    {
        var r = Run(Flattened(), "apply", PlanFile(Usual), "R");
        Assert.Equal(0, r.Code);
        Assert.DoesNotContain("combined write", r.Err);
        Assert.DoesNotContain("--write-order", r.Err);

        var r2 = Run(Flattened(), "apply", "--write-order", "dacl-first", PlanFile(Usual), "R");
        Assert.Equal(0, r2.Code);
        Assert.DoesNotContain("combined write", r2.Err);
        Assert.DoesNotContain("has no effect without --no-combined-write", r2.Err);
        Assert.Contains("NOTE: --write-order dacl-first", r2.Err);
    }

    [Fact]
    public void DefaultApplyWithoutAnExplicitWriteOrderStaysSilentAboutTheOrder()
    {
        var tree = TwoPart();
        var r = Run(tree, "apply", PlanFile(AuditedPlan()), "R");
        Assert.Equal(0, r.Code);
        Assert.DoesNotContain("--write-order", r.Err);
    }

    // d.txt differs on the DACL only, s.txt on the SACL only: one-part objects never combine, so
    // the default's writes are byte-identical to the --no-combined-write run's.
    static FakeTree OnePart() => new(new()
    {
        [""] = new(true, DirWant, true, Sacl: [AuditDir], SaclProtected: true, SaclEverWritten: true),
        ["d.txt"] = new(false, [A(0, Other)], false, Sacl: [AU(ID | SA | FA, Users)], SaclEverWritten: true),
        ["s.txt"] = new(false, FileInherited, false, Sacl: [AU(SA | FA, Other)], SaclProtected: true, SaclEverWritten: true),
    });

    [Fact]
    public void DefaultApplyLeavesOnePartObjectsByteIdenticalToTheSplitPath()
    {
        // (The preflight probe's writes are excluded: its directory name is random per run.)
        static List<(string Rel, uint Info, byte[] Sd)> TreeWrites(FakeTree t) =>
            t.SentWrites.Where(w => !w.Rel.StartsWith(Preflight.Prefix, StringComparison.Ordinal)).ToList();
        var combined = OnePart();
        var r1 = Run(combined, "apply", PlanFile(AuditedPlan()), "R");
        Assert.Equal(0, r1.Code);
        var split = OnePart();
        var r2 = Run(split, "apply", "--no-combined-write", PlanFile(AuditedPlan()), "R");
        Assert.Equal(0, r2.Code);
        var cw2 = TreeWrites(combined);
        var sw2 = TreeWrites(split);
        Assert.Equal(cw2.Count, sw2.Count);
        foreach (var (cw, sw) in cw2.Zip(sw2))
        {
            Assert.Equal((cw.Rel, cw.Info), (sw.Rel, sw.Info));
            Assert.Equal(cw.Sd, sw.Sd);
        }
        Assert.Equal(2, cw2.Count);                                 // d.txt and s.txt, one write each
        Assert.All(cw2, w => Assert.True(
            (w.Info & (SecurityInformation.Dacl | SecurityInformation.Sacl))
                is SecurityInformation.Dacl or SecurityInformation.Sacl));   // never both
    }

    [Fact]
    public void CombinedWriteRecordsGoToTheRecordsFileLikeTheSplitWriteOnes()
    {
        // #104's record file and the combined write (the CLI default, here passed explicitly)
        // together: the per-object records land in the --records PATH file, not on stdout, exactly
        // as they do on the two-write (--no-combined-write) path.
        var tree = TwoPart();
        var rec = Temp("records") + ".jsonl";
        _temp.Add(rec);
        var r = Run(tree, "apply", "--combined-write", "--records", rec, PlanFile(AuditedPlan()), "R");
        Assert.Equal(0, r.Code);
        Assert.Contains($"apply: records: {rec}", r.Err);
        Assert.DoesNotContain("\"outcome\":\"written\"", r.Out);      // no per-object records on stdout
        var lines = File.ReadAllLines(rec);                            // in the file instead
        var written = Assert.Single(lines, l => l.Contains("\"outcome\":\"written\""));
        Assert.Contains("\"parts\":\"dacl,sacl\"", written);          // the one combined write, both parts
        Assert.Contains(lines, l => l.Contains("\"outcome\":\"ok\""));
    }

    [Fact]
    public void NoCombinedWriteRecordsGoToTheRecordsFileLikeTheCombinedOnes()
    {
        // The split opt-out with --records PATH: the two-part object's one record (its two writes
        // in --write-order order, sacl-first by default) lands in the file, not on stdout.
        var tree = TwoPart();
        var rec = Temp("records") + ".jsonl";
        _temp.Add(rec);
        var r = Run(tree, "apply", "--no-combined-write", "--records", rec, PlanFile(AuditedPlan()), "R");
        Assert.Equal(0, r.Code);
        Assert.Contains($"apply: records: {rec}", r.Err);
        Assert.DoesNotContain("\"outcome\":\"written\"", r.Out);      // no per-object records on stdout
        var lines = File.ReadAllLines(rec);                            // in the file instead
        var written = Assert.Single(lines, l => l.Contains("\"outcome\":\"written\""));
        Assert.Contains("\"parts\":\"sacl,dacl\"", written);          // two writes, sacl first
        Assert.Contains(lines, l => l.Contains("\"outcome\":\"ok\""));
    }

    static Result RunVolume(FakeTree tree, FakeTree elsewhere, Func<string, VolumeFacts?>? volume, params string[] args)
    {
        var deps = new CheckDeps(_ => { }, r => r.Contains("other") ? elsewhere : tree, _ => null, Volume: volume);
        var o = new StringWriter();
        var e = new StringWriter();
        int code = Cli.Run([args[0], "--records", "-", .. args[1..]], o, e, check: deps);
        return new Result(code, o.ToString(), e.ToString(), [], []);
    }

    [Fact]
    public void ApplyRefusesAProbeDirOnAnotherVolumeBeforeAnyWrite()
    {
        var tree = Flattened();
        var elsewhere = new FakeTree([]);
        var r = RunVolume(tree, elsewhere,
            p => new VolumeFacts(ArrayKind.FlashArray, "array01", null, p.Contains("other") ? "fs2" : "fs1", 1),
            "apply", "--probe-dir", @"\array\other\p", PlanFile(Usual), @"\array\share\dept");
        Assert.Equal(1, r.Code);
        Assert.Contains("not on ROOT's volume", r.Err);
        Assert.Contains("nothing in the tree was written", r.Err);
        Assert.Empty(elsewhere.Objs);
        Assert.Empty(tree.Writes);
    }

    [Fact]
    public void ApplyRefusesAProbeDirItCannotProve()
    {
        var tree = Flattened();
        var elsewhere = new FakeTree([]);
        var r = RunVolume(tree, elsewhere, null, "apply", "--probe-dir", @"\array\other\p", PlanFile(Usual), @"\array\share\dept");
        Assert.Equal(1, r.Code);
        Assert.Contains("cannot prove", r.Err);
        Assert.Empty(elsewhere.Objs);
        Assert.Empty(tree.Writes);
    }

    [Fact]
    public void ApplyAcceptsAProbeDirUnderRootAndOneOnTheSameVolume()
    {
        var under = RunVolume(Flattened(), new FakeTree([]), null, "apply", "--probe-dir", @"\array\share\dept\probe", PlanFile(Usual), @"\array\share\dept");
        Assert.Equal(0, under.Code);
        var same = RunVolume(Flattened(), Flattened(), p => new VolumeFacts(ArrayKind.FlashBlade, "fb", null, null, 9),
            "apply", "--probe-dir", @"\array\share\dept\..\sib", PlanFile(Usual), @"\array\share\dept");
        Assert.Equal(0, same.Code);
    }

    [Theory]
    [InlineData("apply")]
    [InlineData("check")]
    public void WriteOrderRejectsAnUnknownValue(string cmd) =>
        Assert.Equal(2, Run(Flattened(), cmd, "--write-order", "bogus", "plan.json", "R").Code);

    [Fact]
    public void ApplyRefusesWhenTheProbeFindsNoAuditBypass()
    {
        // K12/design 5 layer 2 on the wired path: the full preflight stops at step 2, and nothing
        // in the tree is written.
        var tree = NeverAudited();
        tree.RefuseSaclAccess = true;
        var r = Run(tree, "apply", PlanFile(AuditedPlan()), "R");
        Assert.Equal(1, r.Code);
        Assert.Contains("audit bypass", r.Err);
        Assert.Contains("nothing in the tree was written", r.Err);
        // No walk record; only decision 18's probe record (no --evidence-dir), which says it failed.
        using (var p = JsonDocument.Parse(Assert.Single(r.Out.Split('\n', StringSplitOptions.RemoveEmptyEntries))))
            Assert.False(p.RootElement.GetProperty("probe").GetProperty("passed").GetBoolean());
        Assert.False(TreeWritten(tree));
        Assert.DoesNotContain(tree.Writes, w => (w.Info & SecurityInformation.Sacl) != 0);   // K12: no SACL was stored
        Assert.DoesNotContain(tree.Objs.Keys, k => k.StartsWith(Preflight.Prefix));
    }

    // smb/DESIGN-sacl-write.md 2.1: a schema 2 plan with a sacl rule predates this tool and is
    // refused at load, not reinterpreted.
    [Fact]
    public void ASchema2PlanThatSetsSaclIsRefusedWithARebuildMessage()
    {
        var plan = Usual with { Default = Usual.Default with { SaclSet = true } };
        var tree = Flattened();
        var r = Run(tree, "apply", PlanFile(plan), "R");
        Assert.Equal(1, r.Code);
        Assert.Contains("rebuild", r.Err);
        Assert.Empty(tree.Writes);
    }

    [Fact]
    public void CheckTakesRootProtected()
    {
        var tree = new FakeTree(new() { [""] = new(true, DirInherited, false) });
        var plan = PlanFile(Usual);
        Assert.Equal(0, Run(tree, "check", "--validate", plan, "R").Code);
        Assert.Equal(1, Run(tree, "check", "--validate", "--root-protected", plan, "R").Code);
    }

    // ---- phase 3: checkpoint v2 (smb/DESIGN-sacl-write.md 7.1) -----------------------------------------

    [Fact]
    public void ASaclPlanCheckpointResumesAndItsHeaderBindsTheRun()
    {
        var cp = Temp("cp");
        var plan = PlanFile(AuditedPlan());
        var tree = NeverAudited();
        Assert.Equal(0, Run(tree, "apply", "--checkpoint", cp, plan, "R").Code);
        var header = File.ReadLines(cp).First();
        Assert.Contains("checkpoint v2 ", header);
        Assert.Contains("root-sacl-protected=False", header);
        Assert.Contains("principals=", header);
        Assert.Contains("sai-rule=protected-clear,unprotected-set", header);
        Assert.Contains(File.ReadLines(cp), l => l.StartsWith("{\"dir\":"));   // the per-directory records

        var resumed = Run(tree, "apply", "--checkpoint", cp, "--resume", plan, "R");
        Assert.Equal(0, resumed.Code);
        Assert.Contains("apply: complete", resumed.Err);
    }

    [Fact]
    public void AV1CheckpointIsRefusedOnResumeAndNothingIsWritten()
    {
        var cp = Temp("cp");
        File.WriteAllText(cp, "permissionreset-smb checkpoint v1 plan=x root=R root-protected=False\n\"\"\n");
        var tree = NeverAudited();
        var r = Run(tree, "apply", "--checkpoint", cp, "--resume", PlanFile(AuditedPlan()), "R");
        Assert.Equal(1, r.Code);
        Assert.Contains("checkpoint v1", r.Err);
        Assert.Contains("never resumes a v1 checkpoint", r.Err);
        Assert.False(TreeWritten(tree));
    }

    [Theory]
    [InlineData("apply")]
    [InlineData("apply", "plan.json")]
    [InlineData("apply", "--resume", "plan.json", "R")]
    [InlineData("apply", "--workers", "0", "plan.json", "R")]
    [InlineData("apply", "--probe-dir")]
    [InlineData("apply", "--frobnicate", "plan.json", "R")]
    public void UsageErrorsExitTwo(params string[] args) =>
        Assert.Equal(2, Run(Flattened(), args).Code);
}

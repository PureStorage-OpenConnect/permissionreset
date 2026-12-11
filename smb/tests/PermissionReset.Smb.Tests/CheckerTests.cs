using PermissionReset.Smb.Core;

namespace PermissionReset.Smb.Tests;

public class CheckerTests
{
    internal const string Users = "S-1-5-21-1-2-3-1001", Admins = "S-1-5-21-1-2-3-1002", Other = "S-1-5-21-1-2-3-1003";
    const byte OI = AceFlags.ObjectInherit, CI = AceFlags.ContainerInherit, ID = AceFlags.Inherited;
    const ushort SelfRelative = 0x8000, DaclPresent = 0x0004, DaclProtected = 0x1000;

    // ---- fixture: an in-memory tree ------------------------------------------------------------

    // A null Dacl is an absent DACL (SE_DACL_PRESENT clear: everyone full control), not an empty one.
    // OpenedIsDir/OpenedReparse simulate an object whose type changed between listing and open
    // (smb/DESIGN-write-path.md, 5.3): List reports IsDir/Reparse, Read reports the opened kind.
    // A null Sacl with SaclEverWritten false is a never-ACL-written object (smb/DESIGN-sacl-write.md,
    // K9: it reads S:AI empty); SaclProtected is S:P, set by a protected SACL write or by
    // MarkNfsAclWritten (K3).
    internal sealed record Obj(bool IsDir, Ace[]? Dacl, bool Protected, string Owner = Admins, bool Reparse = false,
        Ace[]? Sacl = null, string Group = Admins, ushort ExtraControl = 0, bool? OpenedIsDir = null, bool OpenedReparse = false,
        bool SaclProtected = false, bool SaclEverWritten = false);

    // FakeTree is an in-memory array. Its writes model what FlashArray was measured to do
    // (smb/DESIGN-write-path.md, section 1; smb/DESIGN-sacl-write.md, section 1): it stores exactly
    // the DACL written (F1), and a DACL write to a directory re-derives every unprotected
    // descendant whose inherited part matched what the directory passed down before (F2, F3); one
    // that didn't match is a frozen copy and keeps its ACEs. The SACL side is the same model
    // (K4): a SACL write stores exactly what was sent (DropSaclAceTypes excepted), an empty one
    // reads back present-empty (K9), the AI bit comes from protection (K11), never-ACL-written
    // objects (S:AI empty) and matching-ID ones follow a parent's SACL change while protected and
    // mismatching-ID ones stay frozen (K10, K16). ArrayInherit is the array's inheritance
    // function: the tool's by default, replaceable to model an array that disagrees.
    internal sealed class FakeTree(Dictionary<string, Obj> objs) : IWritableTree
    {
        public HashSet<string> ReadFails = [], ListFails = [], WriteFails = [], DeleteFails = [], SaclReadFails = [];
        public bool RefuseSaclAccess;                  // K12: no audit bypass; SACL-bit reads/writes fail with error 5, nothing returned or stored
        public Action<string>? BeforeSaclRead;                 // runs before each read with the SACL
        public Action<string>? BeforeRead;                     // runs at the start of every read (run-control stop hooks)
        public readonly List<string> SaclReads = [];
        public Func<IReadOnlyList<Ace>, bool, List<Ace>> ArrayInherit = Inheritance.Inherit;
        public bool ProtectUnderNonInheriting;
        public bool DropSacl;                                  // accept SACL writes, keep nothing
        public readonly HashSet<byte> DropSaclAceTypes = [];   // accept SACL writes, silently drop these ACE types (K13)
        public Action<string>? AfterWrite;                     // runs after each write, to corrupt it
        public readonly List<(string Rel, uint Info)> Writes = [];
        public readonly List<(string Rel, uint Info, byte[] Sd)> SentWrites = [];   // exact bytes, for the phase 2 byte-equality check
        public readonly Dictionary<string, ushort> SentControl = [];  // the control word of each object's last write
        public readonly Dictionary<string, Obj> Objs = objs;

        public IReadOnlyList<TreeEntry> List(string rel)
        {
            if (ListFails.Contains(rel)) throw new IOException("Access is denied.");
            return Children(rel).Select(kv => new TreeEntry(kv.Key[(rel.Length == 0 ? 0 : rel.Length + 1)..], kv.Value.IsDir, kv.Value.Reparse)).ToList();
        }

        List<KeyValuePair<string, Obj>> Children(string rel)
        {
            var prefix = rel.Length == 0 ? "" : rel + "/";
            lock (Objs)
                return Objs.Where(kv => kv.Key.Length > prefix.Length && kv.Key.StartsWith(prefix, StringComparison.Ordinal) && !kv.Key[prefix.Length..].Contains('/'))
                    .OrderBy(kv => kv.Key, StringComparer.Ordinal).ToList();
        }

        public TreeObject Read(string rel, bool withSacl)
        {
            BeforeRead?.Invoke(rel);
            if (ReadFails.Contains(rel)) throw new IOException("Access is denied.");
            if (withSacl)
            {
                lock (SaclReads) SaclReads.Add(rel);
                if (RefuseSaclAccess) throw new System.ComponentModel.Win32Exception(5, "open: Access is denied.");   // as Win32Tree throws it
                if (SaclReadFails.Contains(rel)) throw new IOException("A required privilege is not held by the client.");
                BeforeSaclRead?.Invoke(rel);
            }
            Obj o;
            lock (Objs) o = Objs[rel];
            var dacl = o.Dacl is null ? null : DescriptorTests.Acl(o.Dacl.Select(a => DescriptorTests.Ace((byte)a.Type, a.Flags, a.Mask, Sid(a.Sid))).ToArray());
            // K9: FlashArray always stores a present SACL, so a read that asks for it gets one:
            // present-empty for a never-ACL-written object (S:AI empty), the stored ACEs otherwise.
            byte[]? sacl = withSacl
                ? DescriptorTests.Acl((o.Sacl ?? []).Select(a => DescriptorTests.Ace((byte)a.Type, a.Flags, a.Mask, Sid(a.Sid))).ToArray())
                : null;
            ushort saclControl = 0;
            if (sacl is not null)
            {
                saclControl = (ushort)(0x0010 | (o.SaclProtected ? 0x2000 : 0));
                // K11: the array decides the AI bit from protection. It is derived for written
                // SACLs and never-written ones; a fixture SACL put in by hand states it through
                // ExtraControl, as before.
                if (o.SaclEverWritten || o.Sacl is null)
                    saclControl |= o.SaclProtected ? (ushort)0 : (ushort)0x0800;
            }
            ushort control = (ushort)(SelfRelative | (dacl is null ? 0 : DaclPresent) | (o.Protected ? DaclProtected : 0) | saclControl | o.ExtraControl);
            var sd = DescriptorTests.Sd(control, Sid(o.Owner), Sid(o.Group), sacl, dacl);
            return new TreeObject(sd, o.OpenedIsDir ?? o.IsDir, o.OpenedReparse);
        }

        public void Write(string rel, uint info, byte[] sd)
        {
            if (WriteFails.Contains(rel)) throw new IOException("set security: Access is denied.");
            if (RefuseSaclAccess && (info & SecurityInformation.Sacl) != 0) throw new System.ComponentModel.Win32Exception(5, "set security: Access is denied.");
            var d = Descriptor.Decode(sd);
            lock (Objs)
            {
                Writes.Add((rel, info));
                SentWrites.Add((rel, info, sd));
                SentControl[rel] = d.Control;
                var o = Objs[rel];
                if ((info & SecurityInformation.Owner) != 0) o = o with { Owner = d.Owner! };
                if ((info & SecurityInformation.Group) != 0) o = o with { Group = d.Group! };
                if ((info & SecurityInformation.Sacl) != 0 && !DropSacl)
                {
                    // The array stores exactly the SACL written (F1's SACL analogue, K4), a
                    // present-empty one reading back present-empty (K9); it can also return
                    // success and drop ACE types it doesn't store (K13), which DropSaclAceTypes
                    // models: only the read-back shows what was stored.
                    var oldSacl = o.Sacl?.ToList() ?? [];
                    var newSacl = d.Sacl!.Aces.Where(a => !DropSaclAceTypes.Contains(a.TypeCode)).Select(a => Ace.FromView(a)!.Value).ToArray();
                    o = o with
                    {
                        Sacl = newSacl,
                        SaclProtected = (info & SecurityInformation.ProtectedSacl) != 0,
                        SaclEverWritten = true,
                        // K11: the exposure of the AI bit follows protection at write time, so a
                        // stale AI in ExtraControl (a created child carries one) does not leak in.
                        ExtraControl = (ushort)((o.ExtraControl & ~Control.SaclAutoInherited)
                            | ((info & SecurityInformation.ProtectedSacl) != 0 ? 0 : Control.SaclAutoInherited)),
                    };
                    Objs[rel] = o;
                    // A SACL write to a directory re-derives every unprotected descendant whose
                    // ID part matched what the directory passed down before, S:AI empty ones
                    // included (K10, K16); a frozen or protected one keeps its ACEs.
                    if (o.IsDir) PropagateSacl(rel, oldSacl, newSacl.ToList());
                }
                if ((info & SecurityInformation.Dacl) != 0)
                {
                    var old = o.Dacl?.ToList() ?? [];
                    o = o with
                    {
                        Dacl = d.Dacl!.Aces.Select(a => Ace.FromView(a)!.Value).ToArray(),
                        Protected = (info & SecurityInformation.ProtectedDacl) != 0,
                    };
                    // F5: the array stores D:AI on an unprotected DACL and drops it on a protected
                    // one, whatever the control word sent says.
                    o = o with { ExtraControl = (ushort)((o.ExtraControl & ~Control.DaclAutoInherited) | (o.Protected ? 0 : Control.DaclAutoInherited)) };
                    Objs[rel] = o;
                    if (o.IsDir) Propagate(rel, old, o.Dacl!.ToList());
                }
                Objs[rel] = o;
            }
            AfterWrite?.Invoke(rel);
        }

        void Propagate(string dir, List<Ace> oldAcl, List<Ace> newAcl)
        {
            foreach (var (rel, c) in Children(dir))
            {
                if (c.Protected || c.Reparse || c.Dacl is null) continue;
                var id = c.Dacl.Where(a => a.Inherited).ToList();
                if (!id.SequenceEqual(ArrayInherit(oldAcl, c.IsDir))) continue;   // a frozen copy (F2)
                var updated = c with { Dacl = c.Dacl.Where(a => !a.Inherited).Concat(ArrayInherit(newAcl, c.IsDir)).ToArray() };
                Objs[rel] = updated;
                if (c.IsDir) Propagate(rel, c.Dacl.ToList(), updated.Dacl.ToList());
            }
        }

        // PropagateSacl is Propagate for the SACL (K4, K10, K16). Never-ACL-written children
        // (S:AI empty) and ones whose ID part matched what the directory passed down before
        // follow; an explicit-only SACL does not (no record says so; Q-EXP for the DACL); a
        // protected SACL (S:P, sacl: [] and NFS-ACL-written objects included) does not follow and
        // blocks its children from a later ancestor change until it is itself written; a
        // mismatching ID part stays frozen.
        void PropagateSacl(string dir, List<Ace> oldSacl, List<Ace> newSacl)
        {
            foreach (var (rel, c) in Children(dir))
            {
                if (c.SaclProtected || c.Reparse) continue;
                var aces = c.Sacl?.ToList() ?? [];                       // never written: S:AI empty (K9)
                var id = aces.Where(a => a.Inherited).ToList();
                if (!id.SequenceEqual(ArrayInherit(oldSacl, c.IsDir))) continue;   // a frozen copy (K10)
                // Explicit audit ACEs only: no record says this follows (K10 covers S:AI empty and
                // matching ID parts), and the DACL's explicit-only objects do not (Q-EXP).
                if (aces.Count > 0 && id.Count == 0) continue;
                var newAces = aces.Where(a => !a.Inherited).Concat(ArrayInherit(newSacl, c.IsDir)).ToArray();
                var updated = c;
                // A write that changes nothing the child inherits leaves the child untouched; a
                // followed child still reads S:AI, so a hand-built fixture states the bit here.
                if (!newAces.SequenceEqual(aces))
                    updated = c with { Sacl = newAces, ExtraControl = (ushort)(c.ExtraControl | Control.SaclAutoInherited) };
                Objs[rel] = updated;
                if (c.IsDir) PropagateSacl(rel, aces, (updated.Sacl ?? []).ToList());
            }
        }

        // MarkNfsAclWritten models what an NFS ACL write leaves on FlashArray (K3: S:AI to S:P,
        // D:AI to D:P): the object is S:P, does not follow a later parent SACL change and needs
        // its own conversion (K16).
        public void MarkNfsAclWritten(string rel)
        {
            lock (Objs)
            {
                var o = Objs[rel];
                Objs[rel] = o with
                {
                    Protected = true,
                    SaclProtected = true,
                    SaclEverWritten = true,
                    Sacl = o.Sacl ?? [],
                    ExtraControl = (ushort)(o.ExtraControl & ~(Control.DaclAutoInherited | Control.SaclAutoInherited)),
                };
            }
        }

        public void CreateDirectory(string rel) => Create(rel, true);
        public void CreateFile(string rel) => Create(rel, false);

        void Create(string rel, bool isDir)
        {
            lock (Objs)
            {
                var parent = rel.Contains('/') ? rel[..rel.LastIndexOf('/')] : "";
                if (!Objs.TryGetValue(parent, out var p) || !p.IsDir) throw new IOException("create: The system cannot find the path specified.");
                if (Objs.ContainsKey(rel)) throw new IOException("create: Cannot create a file when that file already exists.");
                // A new object holds its parent's inheritable ACEs as ID, on both ACLs, and is
                // never ACL-written, so it follows later parent changes (K10, K18). A parent that
                // passes nothing down leaves a never-written SACL (null: S:AI empty, K9).
                var sacl = ArrayInherit(p.Sacl ?? [], isDir);
                // F16: FlashArray stores a child created under a parent that passes nothing down
                // protected, and a later write to the parent does not clear it. Off by default.
                bool noneFromParent = ArrayInherit(p.Dacl ?? [], isDir).Count == 0;
                Objs[rel] = new Obj(isDir, ArrayInherit(p.Dacl ?? [], isDir).ToArray(), ProtectUnderNonInheriting && noneFromParent, Owner: Users,
                    Sacl: sacl.Count > 0 ? sacl.ToArray() : null, ExtraControl: Control.SaclAutoInherited);
            }
        }

        public void Delete(string rel, bool isDir)
        {
            if (DeleteFails.Contains(rel)) throw new IOException("delete: Access is denied.");
            lock (Objs)
            {
                if (!Objs.ContainsKey(rel)) throw new FileNotFoundException("delete: not found", rel);
                if (Children(rel).Count > 0) throw new IOException("delete: The directory is not empty.");
                Objs.Remove(rel);
            }
        }
    }

    static byte[] Sid(string s)
    {
        var p = s.Split('-');
        return DescriptorTests.SidBytes(ulong.Parse(p[2]), p[3..].Select(uint.Parse).ToArray());
    }

    internal static Ace A(byte flags, string sid, uint mask = 0x1200a9) => new(AceTypes.Allow, flags, mask, sid);

    // The spec guide's usual shape: directories get two fd ACEs, files the same principals with none.
    internal static readonly Ace[] DirWant = [A(OI | CI, Users), A(OI | CI, Admins, 0x1f01ff)];
    internal static readonly Ace[] FileWant = [A(0, Users), A(0, Admins, 0x1f01ff)];
    internal static readonly Ace[] DirInherited = [A(ID | OI | CI, Users), A(ID | OI | CI, Admins, 0x1f01ff)];
    internal static readonly Ace[] FileInherited = [A(ID, Users), A(ID, Admins, 0x1f01ff)];

    internal static PlanAce PA(Ace a, string principal = "") =>
        new("line", 0, 0, a.Type, a.Flags, a.Mask, principal, false, principal.Length > 0 ? "" : a.Sid, "");

    internal static PlanRule Rule(string label, string type, string pattern, Ace[]? dacl, string owner = "") =>
        new(label, new PlanMatch(type, pattern), false, false, dacl is not null, false, false, owner, "", [], dacl?.Select(a => PA(a)).ToList());

    internal static Plan MakePlan(params PlanRule[] rules) =>
        new(Plan.SmbSchema, "t.yaml", "nfsv4", new PlanExclude(["skip"], ["skip"], []),
            Rule("default", "", "", FileWant), rules);

    internal static readonly Plan Usual = MakePlan(Rule("rule[0]", "directory", "", DirWant), Rule("rule[1]", "file", "", FileWant));

    internal static (List<CheckRecord> Records, CheckSummary Summary) Run(Plan plan, FakeTree tree, int workers = 1, string rootName = "root")
    {
        var recs = new List<CheckRecord>();
        var s = new Checker(plan, tree, rootName, _ => null).Run(recs.Add, workers);
        return (recs.OrderBy(r => r.Path, StringComparer.Ordinal).ToList(), s);
    }

    internal static CheckRecord At(List<CheckRecord> recs, string path) => Assert.Single(recs, r => r.Path == path);

    // ---- the walk ------------------------------------------------------------------------------

    [Fact]
    public void ARightTreeIsAllOk()
    {
        var tree = new FakeTree(new()
        {
            [""] = new(true, DirWant, true),                       // root: parent passes nothing here
            ["a"] = new(true, DirInherited, false),
            ["a/f.txt"] = new(false, FileInherited, false),
            ["g.txt"] = new(false, FileInherited, false),
        });
        var (recs, s) = Run(Usual, tree);
        Assert.All(recs, r => Assert.Equal(Outcome.Ok, r.Outcome));
        Assert.Equal(Form.Inherits, At(recs, "a").Form);
        Assert.Equal(Form.Inherits, At(recs, "a/f.txt").Form);
        Assert.Equal(4, s.Count(Outcome.Ok));
    }

    [Fact]
    public void AnNfsFlattenedTreeNeedsAWriteOnEveryObject()
    {
        // What an NFS reset leaves on FlashArray: every object D:P with explicit ACEs.
        var tree = new FakeTree(new()
        {
            [""] = new(true, DirWant, true),
            ["a"] = new(true, DirWant, true),
            ["a/f.txt"] = new(false, FileWant, true),
        });
        var (recs, _) = Run(Usual, tree);
        Assert.Equal(Outcome.Ok, At(recs, "").Outcome);
        Assert.Equal(Outcome.Write, At(recs, "a").Outcome);
        Assert.Contains("want unprotected", At(recs, "a").Detail);
        // Its child is protected too, so it does not follow; it needs its own write.
        Assert.Equal(Outcome.Write, At(recs, "a/f.txt").Outcome);
    }

    [Fact]
    public void ChildrenThatOnlyInheritFollowAWrittenParent()
    {
        var old = new[] { A(OI | CI, Other) };
        var tree = new FakeTree(new()
        {
            [""] = new(true, old, true),
            ["a"] = new(true, [A(ID | OI | CI, Other)], false),
            ["a/f.txt"] = new(false, [A(ID, Other)], false),
        });
        var (recs, s) = Run(Usual, tree);
        Assert.Equal(Outcome.Write, At(recs, "").Outcome);
        Assert.Equal(Outcome.Follows, At(recs, "a").Outcome);
        Assert.Equal(Outcome.Follows, At(recs, "a/f.txt").Outcome);
        Assert.Equal(1, s.Count(Outcome.Write));
    }

    [Fact]
    public void AFrozenInheritedCopyIsAWriteAndSaysSo()
    {
        // The parent is right, so nothing above will change, yet the child's ID ACEs differ.
        var tree = new FakeTree(new()
        {
            [""] = new(true, DirWant, true),
            ["f.txt"] = new(false, [A(ID, Other)], false),
        });
        var r = At(Run(Usual, tree).Records, "f.txt");
        Assert.Equal(Outcome.Write, r.Outcome);
        Assert.Contains("frozen copy", r.Detail);
    }

    [Fact]
    public void ARuleThatDiffersFromItsParentIsProtected()
    {
        var plan = MakePlan(Rule("rule[0]", "directory", "", DirWant), Rule("rule[1]", "file", "*.db", [A(0, Admins, 0x1f01ff)]),
            Rule("rule[2]", "file", "", FileWant));
        var tree = new FakeTree(new()
        {
            [""] = new(true, DirWant, true),
            ["x.db"] = new(false, [A(0, Admins, 0x1f01ff)], true),
        });
        var r = At(Run(plan, tree).Records, "x.db");
        Assert.Equal(Form.Protected, r.Form);
        Assert.Equal(Outcome.Ok, r.Outcome);
    }

    [Fact]
    public void RootInheritsWhatTheArraySaysItInherits()
    {
        // The root's stored ID ACEs equal its rule, so it is Inherits and keeps following its real parent.
        var tree = new FakeTree(new() { [""] = new(true, DirInherited, false) });
        var r = At(Run(Usual, tree).Records, "");
        Assert.Equal(Form.Inherits, r.Form);
        Assert.Equal(Outcome.Ok, r.Outcome);
    }

    [Fact]
    public void KeepRuleChildrenInheritFromTheStoredDacl()
    {
        // A directory with no acl: rule is left alone; its child is classified against it.
        var plan = MakePlan(Rule("rule[0]", "directory", "keep*", null), Rule("rule[1]", "directory", "", DirWant),
            Rule("rule[2]", "file", "", FileWant));
        var tree = new FakeTree(new()
        {
            [""] = new(true, DirWant, true),
            ["keepme"] = new(true, [A(OI | CI, Other)], true),
            ["keepme/f.txt"] = new(false, [A(ID, Other)], false),
        });
        var (recs, _) = Run(plan, tree);
        Assert.Equal(Outcome.Keep, At(recs, "keepme").Outcome);
        var f = At(recs, "keepme/f.txt");
        Assert.Equal(Form.Protected, f.Form);      // FileWant isn't what keepme passes down
        Assert.Equal(Outcome.Write, f.Outcome);
    }

    [Fact]
    public void SkipsExcludedAndReparseAndReportsErrors()
    {
        var tree = new FakeTree(new()
        {
            [""] = new(true, DirWant, true),
            ["skip"] = new(true, DirWant, true),
            ["skip/x"] = new(false, FileWant, true),
            ["link"] = new(true, DirWant, true, Reparse: true),
            ["bad.txt"] = new(false, FileInherited, false),
            ["locked"] = new(true, DirInherited, false),
            ["locked/f"] = new(false, FileInherited, false),
        });
        tree.ReadFails.Add("bad.txt");
        tree.ListFails.Add("locked");
        var (recs, s) = Run(Usual, tree);
        Assert.Equal(Outcome.Excluded, At(recs, "skip").Outcome);
        Assert.DoesNotContain(recs, r => r.Path == "skip/x");                 // pruned whole
        Assert.Equal(Outcome.Reparse, At(recs, "link").Outcome);
        Assert.Contains("read:", At(recs, "bad.txt").Detail);
        Assert.Contains(recs, r => r.Path == "locked" && r.Outcome == Outcome.Error && r.Detail!.StartsWith("list:"));
        Assert.Equal(1, s.NotProcessed);
    }

    [Fact]
    public void AKeepRuleStillReportsAnOwnerDifference()
    {
        // No acl:, so the DACL is kept, but the rule names an owner: ownership is checked
        // independently of the DACL, and a difference is a write, not a keep.
        var plan = MakePlan(Rule("rule[0]", "directory", "keep*", null, owner: "owner@example.net"),
            Rule("rule[1]", "directory", "", DirWant), Rule("rule[2]", "file", "", FileWant));
        var tree = new FakeTree(new()
        {
            [""] = new(true, DirWant, true),
            ["keepme"] = new(true, [A(OI | CI, Other)], true, Owner: Users),
        });
        var recs = new List<CheckRecord>();
        new Checker(plan, tree, "root", n => n == "owner@example.net" ? Admins : null).Run(recs.Add);
        var r = At(recs, "keepme");
        Assert.Equal(Outcome.Write, r.Outcome);
        Assert.Contains("owner is", r.Detail);
    }

    [Fact]
    public void ApplyReportsAKeepRuleOwnerDifferenceAsAnErrorAndWritesNothing()
    {
        // Apply writes nothing on a rule without acl:, so an owner difference there is an error
        // the operator sees, never a silent Keep, and no write is sent for it.
        var plan = MakePlan(Rule("rule[0]", "directory", "keep*", null, owner: "owner@example.net"),
            Rule("rule[1]", "directory", "", DirWant), Rule("rule[2]", "file", "", FileWant));
        var tree = new FakeTree(new()
        {
            [""] = new(true, DirWant, true),
            ["keepme"] = new(true, [A(OI | CI, Other)], true, Owner: Users),
        });
        var recs = new List<CheckRecord>();
        new Checker(plan, tree, "root", n => n == "owner@example.net" ? Admins : null, new WalkOptions(Apply: true)).Run(recs.Add);
        var r = At(recs, "keepme");
        Assert.Equal(Outcome.Error, r.Outcome);
        Assert.Contains("owner is", r.Detail);
        Assert.DoesNotContain(tree.Writes, w => w.Rel == "keepme");
        Assert.Equal(Users, tree.Objs["keepme"].Owner);
    }

    [Fact]
    public void AnExplicitOnlyChildDoesNotFollowAWrittenParent()
    {
        // The root will be written and the child wants explicit ACEs plus the inherited part, but
        // it stores only the explicit one: Q-EXP found an unprotected explicit-only object does
        // not pick up parent changes, so nothing above re-derives it. It needs its own write.
        var plan = MakePlan(Rule("rule[0]", "directory", "", DirWant),
            Rule("rule[1]", "file", "", [A(0, Other), .. FileWant]));
        var tree = new FakeTree(new()
        {
            [""] = new(true, [A(OI | CI, Other)], true),
            ["f.txt"] = new(false, [A(0, Other)], false),
        });
        var (recs, _) = Run(plan, tree);
        Assert.Equal(Outcome.Write, At(recs, "").Outcome);
        var f = At(recs, "f.txt");
        Assert.Equal(Form.ExplicitPlusInherits, f.Form);
        Assert.Equal(Outcome.Write, f.Outcome);
    }

    [Fact]
    public void AFrozenIdCopyDoesNotFollowAWrittenParent()
    {
        // The root will be written, but the child's ID part is a frozen copy of an unrelated ACL:
        // it does not equal what the stored root currently passes down (F2), so the array will not
        // re-derive it when the root changes. It needs its own write.
        var tree = new FakeTree(new()
        {
            [""] = new(true, [A(OI | CI, Other)], true),
            ["f.txt"] = new(false, [A(ID, Users)], false),
        });
        var (recs, _) = Run(Usual, tree);
        Assert.Equal(Outcome.Write, At(recs, "").Outcome);
        var f = At(recs, "f.txt");
        Assert.Equal(Outcome.Write, f.Outcome);
        Assert.Contains("frozen copy", f.Detail);
    }

    [Fact]
    public void AnUnprotectedKeepDirectoryPassesDownOnlyItsStoredDacl()
    {
        // Nothing above writes; the kept directory's children are classified against the DACL it
        // actually stores, not against its explicit ACEs plus a re-derived inherited part.
        var plan = MakePlan(Rule("rule[0]", "directory", "keep*", null), Rule("rule[1]", "directory", "", DirWant),
            Rule("rule[2]", "file", "", [A(0, Other)]));
        var tree = new FakeTree(new()
        {
            [""] = new(true, DirWant, true),
            ["keepme"] = new(true, [A(OI | CI, Other)], false),
            ["keepme/f.txt"] = new(false, [A(ID, Other)], false),
        });
        var (recs, _) = Run(plan, tree);
        Assert.Equal(Outcome.Keep, At(recs, "keepme").Outcome);
        var f = At(recs, "keepme/f.txt");
        Assert.Equal(Form.Inherits, f.Form);
        Assert.Equal(Outcome.Ok, f.Outcome);
    }

    [Fact]
    public void ATrackingKeepDirectoryUnderAWrittenAncestorLetsItsRederivedPartDown()
    {
        // The root will be written, and the kept directory's inherited part equals what the stored
        // root currently passes down: it tracks (F2), so after the root's write the array
        // re-derives it from the root's desired DACL, and the tracking child follows.
        var plan = MakePlan(Rule("rule[0]", "directory", "keep*", null), Rule("rule[1]", "directory", "", DirWant),
            Rule("rule[2]", "file", "", FileWant));
        var tree = new FakeTree(new()
        {
            [""] = new(true, [A(OI | CI, Other)], true),
            ["keepme"] = new(true, [A(ID | OI | CI, Other)], false),
            ["keepme/f.txt"] = new(false, [A(ID, Other)], false),
        });
        var (recs, _) = Run(plan, tree);
        Assert.Equal(Outcome.Write, At(recs, "").Outcome);
        Assert.Equal(Outcome.Keep, At(recs, "keepme").Outcome);
        Assert.Equal(Outcome.Follows, At(recs, "keepme/f.txt").Outcome);
    }

    [Fact]
    public void AFileThatBecomesADirectoryBetweenListingAndOpenIsSkippedAndCounted()
    {
        var tree = new FakeTree(new()
        {
            [""] = new(true, DirWant, true),
            ["moved"] = new(false, FileInherited, false, OpenedIsDir: true),
            ["moved/inside"] = new(false, FileInherited, false),
        });
        var (recs, s) = Run(Usual, tree);
        var m = At(recs, "moved");
        Assert.Equal(Outcome.Error, m.Outcome);
        Assert.Contains("type changed", m.Detail);
        Assert.Contains("a directory", m.Detail);
        Assert.DoesNotContain(recs, r => r.Path == "moved/inside");     // the new subtree was never walked
        Assert.Equal(1, s.NotProcessed);
    }

    [Fact]
    public void AListentryThatBecomesAReparsePointAtOpenIsSkippedAndCounted()
    {
        var tree = new FakeTree(new()
        {
            [""] = new(true, DirWant, true),
            ["gone"] = new(true, DirInherited, false, OpenedReparse: true),
            ["gone/f"] = new(false, FileInherited, false),
        });
        var (recs, s) = Run(Usual, tree);
        var g = At(recs, "gone");
        Assert.Equal(Outcome.Error, g.Outcome);
        Assert.Contains("reparse point", g.Detail);
        Assert.DoesNotContain(recs, r => r.Path == "gone/f");
        Assert.Equal(1, s.NotProcessed);
    }

    [Fact]
    public void ChecksANamedOwner()
    {
        var plan = MakePlan(Rule("rule[0]", "directory", "", DirWant), Rule("rule[1]", "file", "", FileWant, owner: "owner@example.net"));
        var tree = new FakeTree(new()
        {
            [""] = new(true, DirWant, true),
            ["f.txt"] = new(false, FileInherited, false, Owner: Users),
        });
        var recs = new List<CheckRecord>();
        new Checker(plan, tree, "root", n => n == "owner@example.net" ? Admins : null).Run(recs.Add);
        var r = At(recs, "f.txt");
        Assert.Equal(Outcome.Write, r.Outcome);
        Assert.Contains("owner is", r.Detail);
        // Its DACL matched; the frozen-copy note explains a DACL difference, so it is not here.
        Assert.DoesNotContain("frozen copy", r.Detail);
    }

    // ---- the root's name (Go MatchRule: filepath.Base of the root; Set-SaclOnly: BaseName) ------

    [Fact]
    public void ARuleNamingTheRootAppliesToTheRoot()
    {
        var plan = MakePlan(Rule("rule[0]", "directory", "dept", DirWant), Rule("rule[1]", "directory", "", [A(OI | CI, Other)]),
            Rule("rule[2]", "file", "", FileWant));
        var tree = new FakeTree(new() { [""] = new(true, DirWant, true) });
        var r = At(Run(plan, tree, rootName: "dept").Records, "");
        Assert.Equal("rule[0]", r.Rule);
        Assert.Equal(Outcome.Ok, r.Outcome);
        // Under another name the same root falls through to rule[1].
        Assert.Equal("rule[1]", At(Run(plan, tree, rootName: "other").Records, "").Rule);
    }

    [Fact]
    public void AFileRuleNamingTheRootDoesNotApplyToIt()
    {
        var plan = MakePlan(Rule("rule[0]", "file", "dept", [A(0, Other)]), Rule("rule[1]", "directory", "", DirWant));
        var tree = new FakeTree(new() { [""] = new(true, DirWant, true) });
        var r = At(Run(plan, tree, rootName: "dept").Records, "");
        Assert.Equal("rule[1]", r.Rule);
        Assert.Equal(Outcome.Ok, r.Outcome);
    }

    [Fact]
    public void TheRootIsNeverExcludedEvenWhenItsNameIs()
    {
        // MakePlan excludes "skip" by base name; the root keeps being checked under that name.
        var tree = new FakeTree(new() { [""] = new(true, DirWant, true), ["f.txt"] = new(false, FileInherited, false) });
        var (recs, _) = Run(Usual, tree, rootName: "skip");
        Assert.Equal(Outcome.Ok, At(recs, "").Outcome);
        Assert.Equal(Outcome.Ok, At(recs, "f.txt").Outcome);
    }

    // ---- incomplete walks ---------------------------------------------------------------------

    [Fact]
    public void ADirectoryWhoseReadFailsMakesTheCheckIncomplete()
    {
        var tree = new FakeTree(new()
        {
            [""] = new(true, DirWant, true),
            ["locked"] = new(true, DirInherited, false),
            ["locked/f"] = new(false, FileInherited, false),
            ["bad.txt"] = new(false, FileInherited, false),
        });
        tree.ReadFails.Add("locked");
        tree.ReadFails.Add("bad.txt");
        var (recs, s) = Run(Usual, tree);
        Assert.Contains("read:", At(recs, "locked").Detail);
        Assert.DoesNotContain(recs, r => r.Path == "locked/f");     // its subtree was dropped
        Assert.Equal(1, s.NotProcessed);                            // the file's failure is not a dropped subtree
    }

    [Fact]
    public void AnUnreadableRootMakesTheCheckIncomplete()
    {
        var tree = new FakeTree(new() { [""] = new(true, DirWant, true) });
        tree.ReadFails.Add("");
        var (recs, s) = Run(Usual, tree);
        Assert.Equal(Outcome.Error, Assert.Single(recs).Outcome);
        Assert.Equal(1, s.NotProcessed);
    }

    // ---- an absent DACL (SE_DACL_PRESENT clear) -----------------------------------------------

    [Fact]
    public void AnAbsentDaclNeverFollows()
    {
        // The root is written, so its children would follow if their DACL had the re-derivable
        // shape. An absent DACL has no inherited part to re-derive: it is a write of its own.
        var tree = new FakeTree(new()
        {
            [""] = new(true, [A(OI | CI, Other)], true),
            ["f.txt"] = new(false, null, false),
        });
        var (recs, _) = Run(Usual, tree);
        Assert.Equal(Outcome.Write, At(recs, "").Outcome);
        var f = At(recs, "f.txt");
        Assert.Equal(Outcome.Write, f.Outcome);
        Assert.DoesNotContain("frozen copy", f.Detail);
    }

    [Fact]
    public void AKeepDirectoryWithAnAbsentDaclDropsItsSubtree()
    {
        var plan = MakePlan(Rule("rule[0]", "directory", "keep*", null), Rule("rule[1]", "directory", "", DirWant),
            Rule("rule[2]", "file", "", FileWant));
        var tree = new FakeTree(new()
        {
            [""] = new(true, DirWant, true),
            ["keepme"] = new(true, null, false),
            ["keepme/f.txt"] = new(false, FileInherited, false),
        });
        var (recs, s) = Run(plan, tree);
        Assert.Contains(recs, r => r.Path == "keepme" && r.Outcome == Outcome.Keep);
        Assert.Contains(recs, r => r.Path == "keepme" && r.Outcome == Outcome.Error && r.Detail!.Contains("DACL is absent"));
        Assert.DoesNotContain(recs, r => r.Path == "keepme/f.txt");
        Assert.Equal(1, s.NotProcessed);
    }

    // ---- F15: check under a root whose stored DACL has CREATOR OWNER --------------------------
    // A root written over NFS can store an inheritable CREATOR OWNER ACE. What a child will inherit
    // comes from the root's planned DACL, so a plan whose root template drops it has no error
    // there; only the stored parent's F2 evidence cannot be computed, and that is not an error.

    static readonly Ace CreatorOwnerInheritable = A(OI | CI | AceFlags.InheritOnly, "S-1-3-0", 0x1f01ff);

    static FakeTree CreatorOwnerRoot() => new(new()
    {
        [""] = new(true, [.. DirWant, CreatorOwnerInheritable], true),
        ["a"] = new(true, [.. DirInherited], false),
        ["a/f.txt"] = new(false, FileInherited, false),
    });

    [Fact]
    public void CheckDoesNotFailTheTreeForAStoredCreatorOwnerWhenThePlanDropsIt()
    {
        var (recs, _) = Run(Usual, CreatorOwnerRoot());
        Assert.DoesNotContain(recs, r => r.Detail is not null && r.Detail.Contains("creating account"));
        Assert.DoesNotContain(recs, r => r.Outcome == Outcome.Error);
        // The root differs from its template (the stored CREATOR OWNER ACE), so it is a write.
        Assert.Equal(Outcome.Write, At(recs, "").Outcome);
        Assert.Equal(Outcome.Ok, At(recs, "a").Outcome);
    }

    [Fact]
    public void CheckStillRefusesAPlanThatPassesCreatorOwnerDown()
    {
        var plan = MakePlan(Rule("rule[0]", "directory", "", [.. DirWant, CreatorOwnerInheritable]), Rule("rule[1]", "file", "", FileWant));
        var (recs, _) = Run(plan, CreatorOwnerRoot());
        Assert.Contains(recs, r => r.Path == "a" && r.Outcome == Outcome.Error && r.Detail!.Contains("creating account"));
    }

    // ---- a fault in the walk itself -----------------------------------------------------------
    // Nothing thrown inside the walk escapes Run: it stops the run the way a guard does, so the
    // caller still gets a summary (and apply can close its evidence with the reason).

    [Fact]
    public async Task AWorkerFaultStopsTheRunAndIsReported()
    {
        var objs = new Dictionary<string, Obj> { [""] = new(true, DirWant, true) };
        for (int d = 0; d < 20; d++)
        {
            objs[$"d{d}"] = new(true, DirInherited, false);
            for (int f = 0; f < 10; f++) objs[$"d{d}/f{f}"] = new(false, FileInherited, false);
        }
        // The fault is raised by the emit of d3. Core sets the stop after that emit throws, which is
        // a moment later: until then the other workers go on, however long the throwing thread is
        // descheduled in between (a count from the fault itself failed 1 in 30,000 under load). So
        // the count starts when the stop is set, read from the live summary the hooks expose, the
        // way ApplyTests counts from the G2 record. From then on every worker finishes the entry it
        // has in hand and checks the stop before the next, so at most workers - 1 more records may
        // come. How much the run emitted before is scheduling, not the stop. emit runs under
        // Core's lock, so these plain fields are safe.
        const int workers = 4;
        var hooks = new RunHooks();
        bool faulted = false;
        int afterStop = 0;
        var checker = new Checker(Usual, new FakeTree(objs), "root", _ => null);
        var run = Task.Run(() => checker.Run(r =>
        {
            if (hooks.Summary is { } live && Volatile.Read(ref live.Stop) is not null) afterStop++;
            if (r.Path == "d3")
            {
                faulted = true;
                throw new InvalidOperationException("boom");
            }
        }, workers: workers, hooks: hooks));
        // A regression that hangs fails here instead of hanging the suite.
        var done = await Task.WhenAny(run, Task.Delay(TimeSpan.FromSeconds(30)));
        Assert.Same(run, done);
        var s = await run;
        Assert.Contains("boom", s.Stop);
        Assert.False(s.Complete);
        Assert.True(faulted);
        Assert.True(afterStop <= workers - 1,
            $"the walk went on after the stop ({afterStop} records after it; at most {workers - 1} were in flight)");
    }

    [Fact]
    public void AFaultOnTheRootIsReported()
    {
        var tree = new FakeTree(new() { [""] = new(true, DirWant, true) });
        var s = new Checker(Usual, tree, "root", _ => null).Run(_ => throw new InvalidOperationException("boom"));
        Assert.Contains("boom", s.Stop);
        Assert.False(s.Complete);
    }

    [Fact]
    public void RefusesUnresolvedPrincipalsAndSchema1()
    {
        var named = new PlanRule("default", new PlanMatch("", ""), false, false, true, false, false, "", "", [],
            [PA(A(0, ""), "nobody-here@example.net")]);
        var plan = new Plan(Plan.SmbSchema, "t", "nfsv4", new PlanExclude([], [], []), named, []);
        var e = Assert.Throws<PlanException>(() => new Checker(plan, new FakeTree([]), "root", _ => null));
        Assert.Contains("nobody-here@example.net", e.Message);
        Assert.Throws<PlanException>(() => new Checker(plan with { Schema = Plan.SaclSchema }, new FakeTree([]), "root", _ => "S-1-1-0"));
    }

    // #78: one lookup per distinct principal, over DACL, ownership and sacl:-only names, the miss
    // cached as well. Principals that appear only in sacl: entries are resolved.
    [Fact]
    public void ResolvesEachDistinctPrincipalOnceAndSaclOnlyOnesToo()
    {
        var named = new PlanRule("default", new PlanMatch("", ""), false, false, true, false, false, "owner@example.net", "", [],
            [PA(A(0, ""), "user@example.net"), PA(A(0, ""), "user@example.net")]);
        var again = new PlanRule("rule[0]", new PlanMatch("file", "*.log"), false, false, true, false, false, "", "", [],
            [PA(A(0, ""), "user@example.net")]);
        var saclOnly = new PlanRule("rule[1]", new PlanMatch("file", "*.db"), true, true, false, false, false, "", "",
            [new PlanAce("line", 0, 0, AceTypes.Audit, AceFlags.SuccessfulAccess, 0x1f01ff, "audit@example.net", false, "", "")]);
        var plan = new Plan(Plan.SmbSchema, "t", "nfsv4", new PlanExclude([], [], []), named, [again, saclOnly]);
        var calls = new Dictionary<string, int>(StringComparer.Ordinal);
        string? Resolve(string name)
        {
            calls[name] = calls.GetValueOrDefault(name) + 1;
            return name switch
            {
                "user@example.net" => Users,
                "audit@example.net" => Admins,
                "owner@example.net" => Other,
                _ => null,
            };
        }

        var missing = new PlanRule("rule[2]", new PlanMatch("file", "*.tmp"), false, false, true, false, false, "", "", [],
            [PA(A(0, ""), "missing@example.net"), PA(A(0, ""), "missing@example.net")]);
        var bad = plan with { Rules = [.. plan.Rules, missing] };
        Assert.Throws<PlanException>(() => new Checker(bad, new FakeTree([]), "root", Resolve));
        Assert.All(calls, kv => Assert.Equal(1, kv.Value));      // the unresolved one is looked up once, too

        calls.Clear();
        var checker = new Checker(plan, new FakeTree([]), "root", Resolve);
        Assert.Equal(3, checker.Principals.Count);
        Assert.Equal(Admins, checker.Principals["audit@example.net"]);   // named only in sacl:
        Assert.All(calls, kv => Assert.Equal(1, kv.Value));
    }

    [Fact]
    public void ParallelWalkSeesEveryObjectOnce()
    {
        var objs = new Dictionary<string, Obj> { [""] = new(true, DirWant, true) };
        for (int d = 0; d < 20; d++)
        {
            objs[$"d{d}"] = new(true, DirInherited, false);
            for (int f = 0; f < 10; f++) objs[$"d{d}/f{f}"] = new(false, FileInherited, false);
        }
        var (recs, s) = Run(Usual, new FakeTree(objs), workers: 8);
        Assert.Equal(objs.Count, recs.Count);
        Assert.Equal(objs.Count, recs.Select(r => r.Path).Distinct().Count());
        Assert.Equal(objs.Count, s.Count(Outcome.Ok));
    }

    // ---- dacl_change (smb/README.md, check; Desired.Change) ---------------------------------------

    [Fact]
    public void AWriteRecordCarriesTheDaclChange()
    {
        // The root stores one foreign fd ACE where the reset wants the two usual ones.
        var tree = new FakeTree(new() { [""] = new(true, [A(OI | CI, Other)], true) });
        var r = At(Run(Usual, tree).Records, "");
        Assert.Equal(Outcome.Write, r.Outcome);
        var c = Assert.IsType<DaclChange>(r.DaclChange);
        Assert.Equal((true, true), (c.Protection.From, c.Protection.To));
        Assert.Equal(
            [
                (DaclChangeEntry.Add, 0, "A;OICI;0x1200a9;;;S-1-5-21-1-2-3-1001", false),
                (DaclChangeEntry.Add, 1, "A;OICI;0x1f01ff;;;S-1-5-21-1-2-3-1002", false),
                (DaclChangeEntry.Remove, 0, "A;OICI;0x1200a9;;;S-1-5-21-1-2-3-1003", false),
            ],
            c.Entries.Select(e => (e.Op, e.Index, e.Ace, e.Inherited)).ToArray());
    }

    [Fact]
    public void OkKeepExcludedReparseAndUnreadableRecordsCarryNoDaclChange()
    {
        var plan = MakePlan(Rule("rule[0]", "directory", "keep*", null), Rule("rule[1]", "directory", "", DirWant),
            Rule("rule[2]", "file", "", FileWant));
        var tree = new FakeTree(new()
        {
            [""] = new(true, DirWant, true),                       // ok
            ["ok.txt"] = new(false, FileInherited, false),         // ok
            ["keepme"] = new(true, [A(OI | CI, Other)], true),     // keep
            ["skip"] = new(true, DirWant, true),                   // excluded
            ["link"] = new(true, DirWant, true, Reparse: true),    // reparse
            ["bad.txt"] = new(false, FileInherited, false),        // error before the read
        });
        tree.ReadFails.Add("bad.txt");
        var recs = Run(plan, tree).Records;
        Assert.Equal([Outcome.Ok, Outcome.Error, Outcome.Keep, Outcome.Reparse, Outcome.Ok, Outcome.Excluded],
            recs.OrderBy(r => r.Path, StringComparer.Ordinal).Select(r => r.Outcome).ToArray());
        Assert.All(recs, r => Assert.Null(r.DaclChange));
    }

    [Fact]
    public void AFollowsRecordCarriesNoDaclChange()
    {
        var old = new[] { A(OI | CI, Other) };
        var tree = new FakeTree(new()
        {
            [""] = new(true, old, true),
            ["a"] = new(true, [A(ID | OI | CI, Other)], false),
        });
        var recs = Run(Usual, tree).Records;
        Assert.Equal(Outcome.Write, At(recs, "").Outcome);
        Assert.NotNull(At(recs, "").DaclChange);
        var f = At(recs, "a");
        Assert.Equal(Outcome.Follows, f.Outcome);
        Assert.Null(f.DaclChange);
    }
}

public class CheckerPathRuleTests
{
    // The departments demo over match.path, the docs/spec-guide.md example: one plan, one run
    // root, and each subtree exception as a RULE PAIR: a directory rule whose OI|CI ACEs are
    // written once (explicit, protected -- Desired.Classify's explicit form) at the subtree root,
    // and a file rule with the same principals and no inherit flags, so files under the subtree
    // classify as inheriting from it. A "type: directory" exception alone is the trap
    // ADirectoryOnlyExceptionLeavesFilesToTheBaseline documents: files skip it and fall to the
    // baseline, so the checker wants an explicit baseline write on every one of them.

    static PlanRule PathRule(string label, string type, string path, Ace[] dacl) =>
        new(label, new PlanMatch(type, "", path), false, false, true, false, false, "", "",
            [], dacl.Select(a => CheckerTests.PA(a)).ToList());

    static Ace A(byte flags, string sid, uint mask = 0x1200a9) => CheckerTests.A(flags, sid, mask);

    const byte OI = 0x01, CI = 0x02, ID = 0x10;
    const uint Full = 0x1f01ff;

    static Ace[] Dir(byte flags, string sid) => [A(flags, sid, Full)];

    // The demo plan: exceptions first (dir+file pairs), the Finance subtree behind its
    // exception, a baseline file rule, and the baseline default for directories.
    static Plan Demo()
    {
        return new Plan(Plan.SmbSchema, "t.yaml", "nfsv4", new PlanExclude([], [], []),
            CheckerTests.Rule("default", "", "", CheckerTests.DirWant),
            [PathRule("rule[0]", "directory", "Finance/Payroll/**", Dir((byte)(OI | CI), CheckerTests.Other)),
             PathRule("rule[1]", "file", "Finance/Payroll/**", Dir(0, CheckerTests.Other)),
             PathRule("rule[2]", "directory", "Legal/Privileged/**", Dir((byte)(OI | CI), CheckerTests.Admins)),
             PathRule("rule[3]", "file", "Legal/Privileged/**", Dir(0, CheckerTests.Admins)),
             PathRule("rule[4]", "directory", "Finance/**", Dir((byte)(OI | CI), CheckerTests.Users)),
             PathRule("rule[5]", "file", "Finance/**", Dir(0, CheckerTests.Users)),
             CheckerTests.Rule("rule[6]", "file", "", CheckerTests.FileWant)]);
    }

    static CheckerTests.FakeTree DemoTree()
    {
        return new CheckerTests.FakeTree(new()
        {
            [""] = new(true, CheckerTests.DirWant, true),
            ["Finance"] = new(true, Dir((byte)(OI | CI), CheckerTests.Users), true),          // exception ACL, explicit
            ["Finance/readme.txt"] = new(false, Dir(ID, CheckerTests.Users), false),          // inherits it
            ["Finance/Payroll"] = new(true, Dir((byte)(OI | CI), CheckerTests.Other), true),  // exception ACL, explicit
            ["Finance/Payroll/pay.txt"] = new(false, Dir(ID, CheckerTests.Other), false),     // inherits it
            ["Finance/Payroll/q4"] = new(true, Dir((byte)(ID | OI | CI), CheckerTests.Other), false),
            ["Finance/Payroll/q4/report.xlsx"] = new(false, Dir(ID, CheckerTests.Other), false),
            ["Legal"] = new(true, CheckerTests.DirInherited, false),
            ["Legal/Privileged"] = new(true, Dir((byte)(OI | CI), CheckerTests.Admins), true),
            ["Legal/Privileged/deal.docx"] = new(false, Dir(ID, CheckerTests.Admins), false),
            ["f.txt"] = new(false, CheckerTests.FileInherited, false),
        });
    }

    [Fact]
    public void DepartmentExceptionsCoverFilesToo()
    {
        var tree = DemoTree();
        var (recs, s) = CheckerTests.Run(Demo(), tree);
        Assert.All(recs, r => Assert.Equal(Outcome.Ok, r.Outcome));
        Assert.Empty(tree.Writes);                                    // nothing needs an explicit write

        Assert.Equal("rule[0]", CheckerTests.At(recs, "Finance/Payroll").Rule);
        Assert.Equal(Form.Protected, CheckerTests.At(recs, "Finance/Payroll").Form);
        Assert.Equal("rule[2]", CheckerTests.At(recs, "Legal/Privileged").Rule);
        Assert.Equal(Form.Protected, CheckerTests.At(recs, "Legal/Privileged").Form);
        Assert.Equal("rule[4]", CheckerTests.At(recs, "Finance").Rule);
        Assert.Equal(Form.Protected, CheckerTests.At(recs, "Finance").Form);

        // Dirs inside an exception inherit it under the exception's directory rule.
        var q4 = CheckerTests.At(recs, "Finance/Payroll/q4");
        Assert.Equal("rule[0]", q4.Rule);
        Assert.Equal(Form.Inherits, q4.Form);
        Assert.Equal("default", CheckerTests.At(recs, "Legal").Rule);
        Assert.Equal(Form.Inherits, CheckerTests.At(recs, "Legal").Form);

        // Every file under an exception matches the exception's file rule and only
        // inherits; the file rule is what makes that possible (a "type: directory"
        // exception alone would leave them to the baseline -- see the trap test below).
        foreach (var (path, label) in new[]
        {
            ("Finance/Payroll/pay.txt", "rule[1]"),
            ("Finance/Payroll/q4/report.xlsx", "rule[1]"),
            ("Legal/Privileged/deal.docx", "rule[3]"),
            ("Finance/readme.txt", "rule[5]"),
        })
        {
            var f = CheckerTests.At(recs, path);
            Assert.Equal(label, f.Rule);
            Assert.Equal(Form.Inherits, f.Form);
            Assert.Equal(Outcome.Ok, f.Outcome);
        }

        // A root-level file is the baseline's file rule.
        Assert.Equal("rule[6]", CheckerTests.At(recs, "f.txt").Rule);
        Assert.Equal(Form.Inherits, CheckerTests.At(recs, "f.txt").Form);
        Assert.Equal(11, s.Count(Outcome.Ok));
    }

    // The trap the docs warn about: with the exception restricted to type: directory,
    // a file under it matches no exception rule and falls to the baseline file rule.
    // Its stored ACL (inherited from the exception) then mismatches the baseline's
    // desired ACL, so instead of inheriting the exception every such file wants an
    // explicit baseline write -- payroll files end up with baseline access.
    [Fact]
    public void ADirectoryOnlyExceptionLeavesFilesToTheBaseline()
    {
        var plan = new Plan(Plan.SmbSchema, "t.yaml", "nfsv4", new PlanExclude([], [], []),
            CheckerTests.Rule("default", "", "", CheckerTests.DirWant),
            [PathRule("rule[0]", "directory", "Finance/Payroll/**", Dir((byte)(OI | CI), CheckerTests.Other)),
             CheckerTests.Rule("rule[1]", "file", "", CheckerTests.FileWant)]);
        var tree = new CheckerTests.FakeTree(new()
        {
            [""] = new(true, CheckerTests.DirWant, true),
            ["Finance"] = new(true, CheckerTests.DirInherited, false),
            ["Finance/Payroll"] = new(true, Dir((byte)(OI | CI), CheckerTests.Other), true),
            ["Finance/Payroll/pay.txt"] = new(false, Dir(ID, CheckerTests.Other), false),
        });
        var (recs, _) = CheckerTests.Run(plan, tree);
        var pay = CheckerTests.At(recs, "Finance/Payroll");
        Assert.Equal("rule[0]", pay.Rule);
        Assert.Equal(Outcome.Ok, pay.Outcome);
        var f = CheckerTests.At(recs, "Finance/Payroll/pay.txt");
        Assert.Equal("rule[1]", f.Rule);                  // the file missed the exception entirely
        Assert.Equal(Outcome.Write, f.Outcome);           // and wants an explicit baseline rewrite
    }
}

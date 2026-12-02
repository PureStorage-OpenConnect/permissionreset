using PermissionReset.Smb.Core;

namespace PermissionReset.Smb.Tests;

// Desired.Change builds the dacl_change field next to Matches (smb/README.md, check;
// docs/plan-smb-gui.md, open question 14): identical lists give null, otherwise the wanted ACEs
// walked in order (keep on the first unused equal stored ACE, else add), then the unused stored
// ACEs as removes. The duplicate and reorder cases pin the greedy rule exactly.
public class DaclChangeTests
{
    const string Users = "S-1-5-21-1-2-3-1001", Admins = "S-1-5-21-1-2-3-1002", Other = "S-1-5-21-1-2-3-1003";
    const byte OI = AceFlags.ObjectInherit, CI = AceFlags.ContainerInherit, ID = AceFlags.Inherited,
        SA = AceFlags.SuccessfulAccess, FA = AceFlags.FailedAccess;

    static Ace A(byte flags, string sid, uint mask = 0x1200a9) => new(AceTypes.Allow, flags, mask, sid);
    static Desired Want(bool prot, params Ace[] aces) => new(prot ? Form.Protected : Form.Inherits, aces, prot);
    static AceView V(Ace a) => new("Allow", (byte)a.Type, a.Flags, AceView.DescribeFlags(a.Flags), a.Mask, a.Sid, null);
    static AclView Stored(params Ace[] aces) => new(2, aces.Select(V).ToList());

    static void Entries(DaclChange c, params (string Op, int Index, string Ace, bool Inherited)[] want) =>
        Assert.Equal(want, c.Entries.Select(e => (e.Op, e.Index, e.Ace, e.Inherited)).ToArray());

    [Fact]
    public void IdenticalListsGiveNoChange()
    {
        var d = Want(true, A(OI | CI, Users), A(OI | CI, Admins, 0x1f01ff));
        Assert.Null(d.Change(Stored(A(OI | CI, Users), A(OI | CI, Admins, 0x1f01ff)), true));
    }

    [Fact]
    public void APureAddKeepsTheSharedEntries()
    {
        var d = Want(true, A(OI | CI, Users), A(OI | CI, Admins, 0x1f01ff));
        var c = d.Change(Stored(A(OI | CI, Users)), true)!;
        Assert.Equal((true, true), (c.Protection.From, c.Protection.To));
        Entries(c,
            (DaclChangeEntry.Keep, 0, "A;OICI;0x1200a9;;;S-1-5-21-1-2-3-1001", false),
            (DaclChangeEntry.Add, 1, "A;OICI;0x1f01ff;;;S-1-5-21-1-2-3-1002", false));
    }

    [Fact]
    public void APureRemoveDropsTheUnusedStoredEntries()
    {
        var d = Want(true, A(OI | CI, Users));
        var c = d.Change(Stored(A(OI | CI, Users), A(OI | CI, Admins, 0x1f01ff)), true)!;
        Entries(c,
            (DaclChangeEntry.Keep, 0, "A;OICI;0x1200a9;;;S-1-5-21-1-2-3-1001", false),
            (DaclChangeEntry.Remove, 1, "A;OICI;0x1f01ff;;;S-1-5-21-1-2-3-1002", false));
    }

    [Fact]
    public void AReorderKeepsOnTheFirstUnusedMatch()
    {
        // stored [a, b, x], wanted [b, a, y]: b matches stored 1, a matches stored 0, y is an add,
        // and stored 2 (x) is left over. A pure reorder of equal lists would be all keeps with no
        // adds or removes: the rule walks the wanted list, not the write's byte order.
        var a = A(OI | CI, Users);
        var b = A(OI | CI, Admins, 0x1f01ff);
        var x = A(0, Other);
        var y = A(0, Users, 0x1f01ff);
        var c = Want(false, b, a, y).Change(Stored(a, b, x), false)!;
        Entries(c,
            (DaclChangeEntry.Keep, 0, "A;OICI;0x1f01ff;;;S-1-5-21-1-2-3-1002", false),
            (DaclChangeEntry.Keep, 1, "A;OICI;0x1200a9;;;S-1-5-21-1-2-3-1001", false),
            (DaclChangeEntry.Add, 2, "A;;0x1f01ff;;;S-1-5-21-1-2-3-1001", false),
            (DaclChangeEntry.Remove, 2, "A;;0x1200a9;;;S-1-5-21-1-2-3-1003", false));
    }

    [Fact]
    public void DuplicateEqualAcesConsumeOneStoredEach()
    {
        // stored [a, a, b], wanted [a, b]: the wanted a takes the first stored a, b takes stored 2,
        // and the second stored a is the remove.
        var a = A(OI | CI, Users);
        var b = A(OI | CI, Admins, 0x1f01ff);
        var c = Want(true, a, b).Change(Stored(a, a, b), true)!;
        Entries(c,
            (DaclChangeEntry.Keep, 0, "A;OICI;0x1200a9;;;S-1-5-21-1-2-3-1001", false),
            (DaclChangeEntry.Keep, 1, "A;OICI;0x1f01ff;;;S-1-5-21-1-2-3-1002", false),
            (DaclChangeEntry.Remove, 1, "A;OICI;0x1200a9;;;S-1-5-21-1-2-3-1001", false));
    }

    [Fact]
    public void AProtectedFlipOnlyKeepsEveryEntry()
    {
        var d = Want(true, A(OI | CI, Users));
        var c = d.Change(Stored(A(OI | CI, Users)), false)!;
        Assert.Equal((false, true), (c.Protection.From, c.Protection.To));
        Entries(c, (DaclChangeEntry.Keep, 0, "A;OICI;0x1200a9;;;S-1-5-21-1-2-3-1001", false));
    }

    [Fact]
    public void InheritedAcesAreFlagged()
    {
        var d = Want(false, A(ID | OI | CI, Admins, 0x1f01ff), A(0, Users));
        var c = d.Change(Stored(A(ID | OI | CI, Admins, 0x1f01ff)), false)!;
        Entries(c,
            (DaclChangeEntry.Keep, 0, "A;OICIID;0x1f01ff;;;S-1-5-21-1-2-3-1002", true),
            (DaclChangeEntry.Add, 1, "A;;0x1200a9;;;S-1-5-21-1-2-3-1001", false));
    }

    [Fact]
    public void AnAbsentStoredDaclAddsEverything()
    {
        var d = Want(true, A(OI | CI, Users));
        var c = d.Change(null, false)!;
        Assert.Equal((false, true), (c.Protection.From, c.Protection.To));
        Entries(c, (DaclChangeEntry.Add, 0, "A;OICI;0x1200a9;;;S-1-5-21-1-2-3-1001", false));
    }

    [Fact]
    public void EntryTypesAndFlagsAreTheSddlFormatterStrings()
    {
        var deny = new Ace(AceTypes.Deny, 0, 0x1, Other);
        var audit = new Ace(AceTypes.Audit, SA | FA, 0x1f01ff, Admins);
        var d = Want(true, deny, audit);
        var c = d.Change(Stored(), true)!;
        Entries(c,
            (DaclChangeEntry.Add, 0, "D;;0x1;;;S-1-5-21-1-2-3-1003", false),
            (DaclChangeEntry.Add, 1, "AU;SAFA;0x1f01ff;;;S-1-5-21-1-2-3-1002", false));
    }
}

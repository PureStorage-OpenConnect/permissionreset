using PermissionReset.Smb.Core;

namespace PermissionReset.Smb.Tests;

// Plan 5.6: one row per mask set, per flag combination and per special case. The describer is
// display only, so these tests also pin that it never changes what it is given.
public sealed class AceDescriberTests
{
    const byte OI = 0x01, CI = 0x02, NP = 0x04, IO = 0x08, ID = 0x10, SA = 0x40, FA = 0x80;

    static AceView Ace(byte type, byte flags, uint mask, string sid) =>
        new(type switch { 0 => "Allow", 1 => "Deny", 2 => "Audit", 3 => "Alarm", _ => "x" }, type, flags, AceView.DescribeFlags(flags), mask, sid, null);

    static Descriptor Desc(ushort control, AclView? dacl, AclView? sacl = null, string owner = "S-1-5-32-544") =>
        new(owner, "S-1-5-18", control, Descriptor.DescribeControl(control), dacl, sacl, "AAAA");

    static AclView Acl(params AceView[] aces) => new(2, aces);

    [Theory]
    [InlineData(0x001F01FFu, "Full control")]
    [InlineData(0x001301BFu, "Modify (read, write, delete)")]
    [InlineData(0x001200A9u, "Read and execute")]
    [InlineData(0x00120089u, "Read")]
    [InlineData(0x00100116u, "Write")]
    [InlineData(0x10000000u, "Full control (generic)")]
    [InlineData(0x80000000u, "Read (generic)")]
    [InlineData(0x40000000u, "Write (generic)")]
    [InlineData(0x20000000u, "Execute (generic)")]
    public void NamedMasks_GetTheirNames(uint mask, string text) => Assert.Equal(text, AceDescriber.RightsText(mask, true));

    [Fact]
    public void AnythingElse_ListsTheBitsByName_ForADirectoryAndForAFile()
    {
        Assert.Equal("Special: list folder, create files, traverse folder", AceDescriber.RightsText(0x23, true));
        Assert.Equal("Special: read data, write data, execute", AceDescriber.RightsText(0x23, false));
        Assert.Equal("Special: delete, change permissions", AceDescriber.RightsText(0x50000, true));
        Assert.Equal("No rights", AceDescriber.RightsText(0, true));
        Assert.Contains("0x", AceDescriber.RightsText(0x00200000, true));   // a bit with no name is not dropped
    }

    [Theory]
    [InlineData(0, "This folder only")]
    [InlineData(CI, "This folder and subfolders")]
    [InlineData(OI, "This folder and files")]
    [InlineData(OI | CI, "This folder, subfolders and files")]
    [InlineData(CI | IO, "Subfolders only")]
    [InlineData(OI | IO, "Files only")]
    [InlineData(OI | CI | IO, "Subfolders and files only")]
    [InlineData(OI | CI | NP, "This folder, subfolders and files, one level only")]
    [InlineData(CI | NP, "This folder and subfolders, one level only")]
    [InlineData(OI | CI | ID, "This folder, subfolders and files")]   // ID is not an applies-to flag
    public void AppliesTo_UsesTheWordsExplorerUses(int flags, string text) => Assert.Equal(text, AceDescriber.AppliesTo((byte)flags, true));

    [Fact]
    public void OnAFile_InheritanceFlagsHaveNoEffect() => Assert.Equal("This file", AceDescriber.AppliesTo(OI | CI, false));

    [Fact]
    public void Allow_Deny_AndAuditSentences()
    {
        var allow = AceDescriber.DescribeAce(Ace(0, OI | CI, 0x001301BF, "S-1-5-32-544"), true);
        Assert.Equal("ALLOW", allow.Tag);
        Assert.Equal(@"BUILTIN\Administrators", allow.Principal);
        Assert.Equal("Can modify (read, write, delete) on this folder, subfolders and files.", allow.Sentence);
        Assert.Equal("A;OICI;0x1301bf;;;S-1-5-32-544", allow.Sddl);

        var deny = AceDescriber.DescribeAce(Ace(1, 0, 0x00120089, "S-1-1-0"), false);
        Assert.Equal("DENY", deny.Tag);
        Assert.Equal("Cannot read on this file.", deny.Sentence);

        var failed = AceDescriber.DescribeAce(Ace(2, FA | OI | CI, 0x00050000, "S-1-1-0"), true);
        Assert.Equal("AUDIT FAIL", failed.Tag);
        Assert.StartsWith("Log failed special: delete, change permissions", failed.Sentence);
        var ok = AceDescriber.DescribeAce(Ace(2, SA, 0x001F01FF, "S-1-1-0"), true);
        Assert.Equal("Log successful any access on this folder only.", ok.Sentence);
        Assert.Equal("AUDIT SUCCESS+FAIL", AceDescriber.DescribeAce(Ace(2, SA | FA, 1, "S-1-1-0"), true).Tag);
    }

    [Fact]
    public void ADenyEntry_GetsItsSecondSentenceOncePerDacl()
    {
        var d = Desc(0x8004, Acl(Ace(1, 0, 1, "S-1-1-0"), Ace(1, 0, 2, "S-1-1-0"), Ace(0, 0, 1, "S-1-1-0")));
        var r = AceDescriber.Describe(d, true, true);
        Assert.Contains("A deny entry wins over any allow entry.", r.Dacl.Aces[0].Sentence);
        Assert.DoesNotContain("wins", r.Dacl.Aces[1].Sentence);
    }

    [Fact]
    public void AnUnresolvedSid_IsShownAsTheSid_AndTagged()
    {
        var a = AceDescriber.DescribeAce(Ace(0, 0, 1, "S-1-5-21-1-2-3-1105"), true);
        Assert.True(a.Unresolved);
        Assert.Equal("S-1-5-21-1-2-3-1105", a.Principal);
        var named = AceDescriber.DescribeAce(Ace(0, 0, 1, "S-1-5-21-1-2-3-1105"), true, s => s == "S-1-5-21-1-2-3-1105" ? @"CORP\eng-rw" : null);
        Assert.False(named.Unresolved);
        Assert.Equal(@"CORP\eng-rw", named.Principal);
    }

    [Fact]
    public void AnEntryTypeItDoesNotModel_IsShownRaw_NotGuessed()
    {
        var odd = new AceView("0x05", 5, 0, [], null, null, "AAAA");
        var a = AceDescriber.DescribeAce(odd, true);
        Assert.True(a.RawOnly);
        Assert.Equal("This entry type is shown raw only.", a.Sentence);
        var label = new AceView("MandatoryLabel", 0x11, 0, [], 0x1, "S-1-16-4096", null);
        Assert.True(AceDescriber.DescribeAce(label, true).RawOnly);
    }

    [Theory]
    [InlineData(0x9004, DaclForm.Protected)]
    public void Form_Protected(ushort control, DaclForm form) =>
        Assert.Equal(form, AceDescriber.Form(Desc(control, Acl(Ace(0, ID, 1, "S-1-1-0")))));

    [Fact]
    public void Form_InheritsWhenEveryEntryIsInherited_ElseExplicitPlusInherited()
    {
        Assert.Equal(DaclForm.Inherits, AceDescriber.Form(Desc(0x8404, Acl(Ace(0, ID, 1, "S-1-1-0")))));
        Assert.Equal(DaclForm.ExplicitPlusInherits, AceDescriber.Form(Desc(0x8404, Acl(Ace(0, 0, 1, "S-1-1-0"), Ace(0, ID, 1, "S-1-1-0")))));
    }

    [Fact]
    public void NullEmptyAndUnreadAcls_SayWhatTheyAre()
    {
        var none = AceDescriber.Describe(Desc(0x8000, null), true, saclRead: true);
        Assert.Equal("No DACL. Everyone has full access.", none.Dacl.State);
        Assert.Equal("No DACL. Everyone has full access.", none.Summary);
        var empty = AceDescriber.Describe(Desc(0x8004, Acl()), true, saclRead: true);
        Assert.StartsWith("Empty DACL. Nobody has access", empty.Dacl.State);
        var unread = AceDescriber.Describe(Desc(0x8004, Acl(Ace(0, 0, 1, "S-1-1-0"))), true, saclRead: false);
        Assert.Equal("Not read. This identity lacks SeSecurityPrivilege.", unread.Sacl.State);
        var noAudit = AceDescriber.Describe(Desc(0x8004, Acl(Ace(0, 0, 1, "S-1-1-0"))), true, saclRead: true);
        Assert.Equal("No audit entries.", noAudit.Sacl.State);
    }

    [Fact]
    public void SummaryNamesTheForm()
    {
        var prot = AceDescriber.Describe(Desc(0x9004, Acl(Ace(0, OI | CI, 1, "S-1-1-0"))), true, true);
        Assert.StartsWith("Inheritance from the parent is blocked.", prot.Summary);
        Assert.Equal("protected", prot.FormLabel);
        var inh = AceDescriber.Describe(Desc(0x8404, Acl(Ace(0, ID, 1, "S-1-1-0"))), false, true);
        Assert.Equal("This file has no entries of its own: everything shown is inherited from its parent.", inh.Summary);
    }

    [Fact]
    public void AnInheritedEntry_NamesTheAncestorItWasCopiedFrom()
    {
        var parentAce = Ace(0, OI | CI, 0x001301BF, "S-1-5-32-544");
        var root = Desc(0x9004, Acl(parentAce));
        var mid = Desc(0x8404, Acl(Ace(0, OI | CI | ID, 0x001301BF, "S-1-5-32-544")));   // itself inherited
        var obj = Desc(0x8404, Acl(Ace(0, OI | CI | ID, 0x001301BF, "S-1-5-32-544")));
        var chain = new[] { new Ancestor(@"\\s\share\a", mid), new Ancestor(@"\\s\share", root) };
        var r = AceDescriber.Describe(obj, true, true, null, chain, ancestorsComplete: true);
        Assert.Equal(@"Copied from \\s\share. Not stored as its own entry here.", r.Dacl.Aces[0].Source);
    }

    [Fact]
    public void ASourceThatIsNotLoaded_IsSaidSo_NotGuessed()
    {
        var obj = Desc(0x8404, Acl(Ace(0, OI | CI | ID, 0x1, "S-1-1-0")));
        var partial = AceDescriber.Describe(obj, true, true, null, [], ancestorsComplete: false);
        Assert.StartsWith("Inherited. Its source is not loaded", partial.Dacl.Aces[0].Source);
        var above = AceDescriber.Describe(obj, true, true, null, [], ancestorsComplete: true);
        Assert.Equal("Inherited from above the share root.", above.Dacl.Aces[0].Source);
    }

    [Fact]
    public void AnEntryThatStopsAfterOneLevel_DoesNotReachADeeperObject()
    {
        var root = Desc(0x9004, Acl(Ace(0, OI | CI | NP, 0x1, "S-1-1-0")));
        var obj = Desc(0x8404, Acl(Ace(0, OI | CI | ID, 0x1, "S-1-1-0")));
        var chain = new[] { new Ancestor(@"\\s\share\a", Desc(0x8404, Acl())), new Ancestor(@"\\s\share", root) };
        var r = AceDescriber.Describe(obj, true, true, null, chain, ancestorsComplete: true);
        Assert.Equal("Inherited from above the share root.", r.Dacl.Aces[0].Source);
    }

    [Fact]
    public void ADirectorySourceForAFile_NeedsObjectInherit()
    {
        var root = Desc(0x9004, Acl(Ace(0, CI, 0x1, "S-1-1-0")));   // folders only
        var obj = Desc(0x8404, Acl(Ace(0, ID, 0x1, "S-1-1-0")));
        var r = AceDescriber.Describe(obj, false, true, null, [new Ancestor(@"\\s\share", root)], true);
        Assert.StartsWith("Inherited from above", r.Dacl.Aces[0].Source);
    }

    [Fact]
    public void Describing_DoesNotChangeTheDescriptor()
    {
        var d = Desc(0x9004, Acl(Ace(0, OI | CI, 0x1, "S-1-1-0"), Ace(1, 0, 0x2, "S-1-1-0")));
        var before = d.Dacl!.Aces.Select(a => a.Sid + a.Mask + a.Flags).ToArray();
        AceDescriber.Describe(d, true, true);
        Assert.Equal(before, d.Dacl.Aces.Select(a => a.Sid + a.Mask + a.Flags).ToArray());
    }
}

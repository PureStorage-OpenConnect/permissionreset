using System.Globalization;
using System.Text;

namespace PermissionReset.Smb.Core;

// AceDescriber turns a decoded descriptor into the plain-language text the console's inspector
// shows (docs/plan-smb-gui.md, section 5). It is display only: it reads a Descriptor and never
// changes it, and the raw ACE (as an SDDL-style fragment) is always returned beside the sentence.
// Nothing here is sorted, canonicalized or written back: what the array stored is what is shown.

public enum DaclForm { Inherits, ExplicitPlusInherits, Protected }

public sealed record AceDescription(
    string Tag,            // ALLOW, DENY, AUDIT SUCCESS, AUDIT FAIL, AUDIT, or the raw type name
    string Principal,      // a name, or the SID when it does not resolve
    string Sid,
    bool Unresolved,
    string Sentence,
    bool Inherited,
    string? Source,        // "Copied from ..." line for an inherited entry, or null
    string Sddl,           // the raw entry, e.g. A;OICIID;0x1f01ff;;;S-1-5-32-544
    bool RawOnly,          // a type this engine does not model
    string Rights = "",    // the rights alone, for a table cell: "Modify (read, write, delete)"
    string AppliesText = "");   // where it applies, for a table cell: "This folder, subfolders and files"

public sealed record AclDescription(IReadOnlyList<AceDescription> Aces, string? State);

public sealed record DescriptorDescription(
    string? Owner,
    string? Group,
    IReadOnlyList<string> Control,
    DaclForm? Form,
    string FormLabel,
    string Summary,
    AclDescription Dacl,
    AclDescription Sacl);

// An ancestor's descriptor, nearest parent first, for finding where an inherited entry came from.
public sealed record Ancestor(string Path, Descriptor Descriptor);

public static class AceDescriber
{
    const uint GenericAll = 0x10000000, GenericExecute = 0x20000000, GenericWrite = 0x40000000, GenericRead = 0x80000000;
    const byte ObjectInherit = 0x01, ContainerInherit = 0x02, NoPropagate = 0x04, InheritOnly = 0x08, InheritedFlag = 0x10, SuccessFlag = 0x40, FailureFlag = 0x80;

    public static string FormLabel(DaclForm form) => form switch
    {
        DaclForm.Inherits => "inherits",
        DaclForm.ExplicitPlusInherits => "explicit + inherited",
        _ => "protected",
    };

    // The three stored forms of DESIGN-write-path.md section 2.1, as build-spec reports them:
    // protected when the control word says so, else inherits when every DACL entry is inherited.
    public static DaclForm Form(Descriptor d)
    {
        if ((d.Control & 0x1000) != 0) return DaclForm.Protected;
        var aces = d.Dacl?.Aces ?? [];
        return aces.All(a => a.Inherited) ? DaclForm.Inherits : DaclForm.ExplicitPlusInherits;
    }

    // ----- rights (5.1) -----

    // RightsText is the label of the whole mask: a named set when one matches, else the rights by name.
    public static string RightsText(uint mask, bool isDir)
    {
        switch (mask)
        {
            case 0x001F01FF or GenericAll: return mask == GenericAll ? "Full control (generic)" : "Full control";
            case 0x001301BF: return "Modify (read, write, delete)";
            case 0x001200A9: return "Read and execute";
            case 0x00120089: return "Read";
            case 0x00100116: return "Write";
            case GenericRead: return "Read (generic)";
            case GenericWrite: return "Write (generic)";
            case GenericExecute: return "Execute (generic)";
        }
        var names = RightNames(mask, isDir);
        return names.Count == 0 ? "No rights" : "Special: " + string.Join(", ", names);
    }

    // RightsPhrase is the same, as the end of a sentence ("Can <phrase> on ...").
    public static string RightsPhrase(uint mask, bool isDir) => mask switch
    {
        0x001F01FF or GenericAll => "have full control",
        0x001301BF => "modify (read, write, delete)",
        0x001200A9 => "read and execute",
        0x00120089 => "read",
        0x00100116 => "write",
        GenericRead => "read (generic)",
        GenericWrite => "write (generic)",
        GenericExecute => "execute (generic)",
        _ => RightNames(mask, isDir) is { Count: > 0 } n ? "use these rights: " + string.Join(", ", n) : "do nothing (no rights)",
    };

    public static IReadOnlyList<string> RightNames(uint mask, bool isDir)
    {
        (uint Bit, string File, string Dir)[] table =
        [
            (0x00000001, "read data", "list folder"),
            (0x00000002, "write data", "create files"),
            (0x00000004, "append data", "create folders"),
            (0x00000008, "read extended attributes", "read extended attributes"),
            (0x00000010, "write extended attributes", "write extended attributes"),
            (0x00000020, "execute", "traverse folder"),
            (0x00000040, "delete child", "delete subfolders and files"),
            (0x00000080, "read attributes", "read attributes"),
            (0x00000100, "write attributes", "write attributes"),
            (0x00010000, "delete", "delete"),
            (0x00020000, "read permissions", "read permissions"),
            (0x00040000, "change permissions", "change permissions"),
            (0x00080000, "take ownership", "take ownership"),
            (0x00100000, "synchronize", "synchronize"),
            (0x01000000, "access system security", "access system security"),
            (GenericAll, "generic all", "generic all"),
            (GenericExecute, "generic execute", "generic execute"),
            (GenericWrite, "generic write", "generic write"),
            (GenericRead, "generic read", "generic read"),
        ];
        var names = new List<string>();
        uint known = 0;
        foreach (var (bit, file, dir) in table)
        {
            known |= bit;
            if ((mask & bit) != 0) names.Add(isDir ? dir : file);
        }
        if ((mask & ~known) != 0) names.Add($"0x{mask & ~known:x}");
        return names;
    }

    // ----- applies to (5.2) -----

    public static string AppliesTo(byte flags, bool isDir)
    {
        if (!isDir) return "This file";
        bool oi = (flags & ObjectInherit) != 0, ci = (flags & ContainerInherit) != 0, io = (flags & InheritOnly) != 0;
        string text;
        if (!oi && !ci) text = io ? "Nothing (inherit-only, but neither OI nor CI is set)" : "This folder only";
        else if (ci && !oi) text = io ? "Subfolders only" : "This folder and subfolders";
        else if (oi && !ci) text = io ? "Files only" : "This folder and files";
        else text = io ? "Subfolders and files only" : "This folder, subfolders and files";
        if ((flags & NoPropagate) != 0 && (oi || ci)) text += ", one level only";
        return text;
    }

    // ----- one entry -----

    public static string Sddl(AceView ace)
    {
        var type = ace.TypeCode switch { 0 => "A", 1 => "D", 2 => "AU", 3 => "AL", _ => $"0x{ace.TypeCode:x2}" };
        var f = new StringBuilder();
        foreach (var (bit, name) in new (byte, string)[] { (ObjectInherit, "OI"), (ContainerInherit, "CI"), (NoPropagate, "NP"), (InheritOnly, "IO"), (InheritedFlag, "ID"), (SuccessFlag, "SA"), (FailureFlag, "FA") })
            if ((ace.Flags & bit) != 0) f.Append(name);
        return ace.Mask is { } m && ace.Sid is { } sid
            ? string.Create(CultureInfo.InvariantCulture, $"{type};{f};0x{m:x};;;{sid}")
            : $"{type};{f};(not decoded)";
    }

    // The wanted-half overload (dacl_change entries): an Ace is always decoded, so this adapts it
    // to the AceView form and prints through the one formatter above, keeping the CLI's and the
    // GUI's ACE strings identical.
    public static string Sddl(Ace ace) =>
        Sddl(new AceView(ace.Type switch { AceTypes.Allow => "Allow", AceTypes.Deny => "Deny", _ => "Audit" },
            (byte)ace.Type, ace.Flags, AceView.DescribeFlags(ace.Flags), ace.Mask, ace.Sid, null));

    static readonly Dictionary<string, string> WellKnown = new()
    {
        ["S-1-1-0"] = "Everyone",
        ["S-1-3-0"] = "CREATOR OWNER",
        ["S-1-3-1"] = "CREATOR GROUP",
        ["S-1-5-2"] = @"NT AUTHORITY\NETWORK",
        ["S-1-5-4"] = @"NT AUTHORITY\INTERACTIVE",
        ["S-1-5-7"] = @"NT AUTHORITY\ANONYMOUS LOGON",
        ["S-1-5-11"] = @"NT AUTHORITY\Authenticated Users",
        ["S-1-5-18"] = @"NT AUTHORITY\SYSTEM",
        ["S-1-5-19"] = @"NT AUTHORITY\LOCAL SERVICE",
        ["S-1-5-20"] = @"NT AUTHORITY\NETWORK SERVICE",
        ["S-1-5-32-544"] = @"BUILTIN\Administrators",
        ["S-1-5-32-545"] = @"BUILTIN\Users",
        ["S-1-5-32-546"] = @"BUILTIN\Guests",
        ["S-1-5-32-547"] = @"BUILTIN\Power Users",
        ["S-1-5-32-551"] = @"BUILTIN\Backup Operators",
    };

    // Name returns the account for a SID: the well-known name, else what names gives, else null.
    public static string? Name(string sid, Func<string, string?>? names) =>
        WellKnown.TryGetValue(sid, out var w) ? w : names?.Invoke(sid);

    static string Lower(string s) => s.Length == 0 ? s : char.ToLowerInvariant(s[0]) + s[1..];

    public static AceDescription DescribeAce(AceView ace, bool isDir, Func<string, string?>? names = null, string? source = null)
    {
        var sddl = Sddl(ace);
        if (ace.Mask is not { } mask || ace.Sid is not { } sid || ace.TypeCode > 3)
        {
            return new AceDescription(ace.Type.ToUpperInvariant(), "", "", false,
                "This entry type is shown raw only.", ace.Inherited, source, sddl, true, "This entry type is shown raw only.", "");
        }
        var name = Name(sid, names);
        var rights = RightsPhrase(mask, isDir);
        var applies = Lower(AppliesTo(ace.Flags, isDir));
        string tag, sentence, auditCell = "";
        switch (ace.TypeCode)
        {
            case 0: tag = "ALLOW"; sentence = $"Can {rights} on {applies}."; break;
            case 1: tag = "DENY"; sentence = $"Cannot {rights} on {applies}."; break;
            default:
                // Audit and alarm entries: the success and failure flags say which outcome is logged.
                bool s = (ace.Flags & SuccessFlag) != 0, f = (ace.Flags & FailureFlag) != 0;
                var kind = (s, f) switch { (true, true) => "successful and failed", (true, false) => "successful", (false, true) => "failed", _ => "" };
                tag = (s, f) switch { (true, true) => "AUDIT SUCCESS+FAIL", (true, false) => "AUDIT SUCCESS", (false, true) => "AUDIT FAIL", _ => ace.TypeCode == 3 ? "ALARM" : "AUDIT" };
                var what = mask is 0x001F01FF or GenericAll ? "any access" : RightsText(mask, isDir).ToLowerInvariant();
                sentence = kind.Length == 0
                    ? $"Audit entry with neither success nor failure set: {what} on {applies}."
                    : $"Log {kind} {what} on {applies}.";
                auditCell = kind.Length == 0 ? what : $"{kind}: {what}";
                break;
        }
        string Up(string s) => s.Length == 0 ? s : char.ToUpperInvariant(s[0]) + s[1..];
        var cellRights = ace.TypeCode <= 1 ? Up(rights) : Up(auditCell);
        return new AceDescription(tag, name ?? sid, sid, name is null, sentence, ace.Inherited, source, sddl, false, cellRights, Up(applies));
    }

    // ----- where an inherited entry came from (5.4) -----

    // FindSource climbs the ancestors (nearest first) for the entry an inherited one was copied
    // from: same type, SID and mask, with inheritance flags that reach this object. An ancestor's
    // own copy (also inherited) is followed up to the first explicit one. Returns the ancestor's
    // path, "above the share root" when the ancestors are complete and none holds it, or a note that
    // the source was not read when they are not.
    public static string FindSource(AceView ace, bool isDir, IReadOnlyList<Ancestor> ancestors, bool ancestorsComplete)
    {
        string? last = null;
        for (int i = 0; i < ancestors.Count; i++)
        {
            // The entry must reach this object: CI for a folder, OI for a file, and not stop after one level.
            var reach = isDir ? ContainerInherit : ObjectInherit;
            var match = ancestors[i].Descriptor.Dacl?.Aces.FirstOrDefault(a =>
                a.TypeCode == ace.TypeCode && a.Sid == ace.Sid && a.Mask == ace.Mask
                && (a.Flags & reach) != 0 && (i == 0 || (a.Flags & NoPropagate) == 0));
            if (match is null) continue;
            last = ancestors[i].Path;
            if (!match.Inherited) return $"Copied from {last}. Not stored as its own entry here.";
        }
        if (last is not null && ancestorsComplete) return $"Copied from above the share root (nearest copy: {last}).";
        return ancestorsComplete
            ? "Inherited from above the share root."
            : "Inherited. Its source is not loaded (open the parent folders to see it).";
    }

    // ----- the whole descriptor -----

    public static DescriptorDescription Describe(Descriptor d, bool isDir, bool saclRead, Func<string, string?>? names = null,
        IReadOnlyList<Ancestor>? ancestors = null, bool ancestorsComplete = false)
    {
        var form = Form(d);
        var kind = isDir ? "folder" : "file";
        var dacl = DescribeAcl(d.Dacl, isDir, names, ancestors, ancestorsComplete, dacl: true);
        var dState = d.Dacl switch
        {
            null => "No DACL. Everyone has full access.",
            { Aces.Count: 0 } => "Empty DACL. Nobody has access, except the owner, who can change permissions.",
            _ => null,
        };
        dacl = dacl with { State = dState };
        var sacl = saclRead
            ? DescribeAcl(d.Sacl, isDir, names, ancestors, ancestorsComplete, dacl: false) with
            { State = d.Sacl is null ? "No audit entries." : d.Sacl.Aces.Count == 0 ? "No audit entries." : null }
            : new AclDescription([], "Not read. This identity lacks SeSecurityPrivilege.");
        var summary = d.Dacl is null ? dState! : form switch
        {
            DaclForm.Protected => $"Inheritance from the parent is blocked. This {kind} defines its own entries" +
                (isDir ? ", and what is below it inherits those marked to be inherited." : "."),
            DaclForm.Inherits => $"This {kind} has no entries of its own: everything shown is inherited from its parent.",
            _ => $"This {kind} has entries of its own and also inherits entries from its parent.",
        };
        if (d.Dacl is { Aces.Count: 0 }) summary = dState!;
        return new DescriptorDescription(
            d.Owner is null ? null : Name(d.Owner, names) ?? d.Owner,
            d.Group is null ? null : Name(d.Group, names) ?? d.Group,
            d.ControlFlags, form, FormLabel(form), summary, dacl, sacl);
    }

    static AclDescription DescribeAcl(AclView? acl, bool isDir, Func<string, string?>? names,
        IReadOnlyList<Ancestor>? ancestors, bool ancestorsComplete, bool dacl)
    {
        if (acl is null) return new AclDescription([], null);
        var list = new List<AceDescription>();
        bool denyNoted = false;
        foreach (var ace in acl.Aces)
        {
            string? source = ace.Inherited && ancestors is not null ? FindSource(ace, isDir, ancestors, ancestorsComplete) : null;
            var d = DescribeAce(ace, isDir, names, source);
            // A deny entry gets the second sentence once per DACL.
            if (dacl && d.Tag == "DENY" && !denyNoted)
            {
                d = d with { Sentence = d.Sentence + " A deny entry wins over any allow entry." };
                denyNoted = true;
            }
            list.Add(d);
        }
        return new AclDescription(list, null);
    }
}

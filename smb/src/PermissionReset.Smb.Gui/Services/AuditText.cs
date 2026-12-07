using System.Globalization;
using PermissionReset.Smb.Core;

namespace PermissionReset.Smb.Gui.Services;

// AuditText says an entry of the CLI's `sacl_change` or `dacl_change` in the words of the inspector
// ("Log successful and failed any access on this folder and everything inside it", "Everyone: Can modify
// (read, write, delete) on this folder and subfolders"), never as a bare SDDL; the raw fragment
// stays in the closed Raw record block. The CLI prints an entry as `type;flags;0xmask;;;sid`
// (AceDescriber.Sddl), so that string is read back into the Core ACE view and described by Core's own
// describer. Display only: nothing here decides what changes.
public static class AuditText
{
    static readonly (string Name, byte Bit)[] Flags =
        [("OI", 0x01), ("CI", 0x02), ("NP", 0x04), ("IO", 0x08), ("ID", 0x10), ("SA", 0x40), ("FA", 0x80)];

    // Describe returns the sentence for one entry, or the entry itself when it is not one the printer
    // decodes (an opaque entry the CLI shows as `type;flags;(not decoded)`).
    public static string Describe(ChangeEntry e, bool isDir, Func<string, string?>? names = null)
    {
        var view = Parse(e.Ace);
        var line = view is { } v
            ? AceDescriber.DescribeAce(v, isDir, names) is { RawOnly: false } d ? $"{d.Principal}: {d.Sentence}{Nfs4(v)}" : e.Ace
            : e.Ace;
        return e.Inherited ? $"{line}  (inherited)" : line;
    }

    // The NFSv4 spelling of the same access entry, "  [A:fd:rwaDdxtTnNcCoy]": type, inheritance flags, then the permission
    // letters, as nfs4_getfacl prints them. Each SMB right has one NFSv4 bit (the ACL mask bits are shared),
    // so this is a rename, not a translation. Nothing is shown when the mask has none of them.
    static readonly (uint Bit, char Letter)[] Nfs4Bits =
    [
        (0x1, 'r'), (0x2, 'w'), (0x4, 'a'), (0x8, 'n'), (0x10, 'N'), (0x20, 'x'), (0x40, 'D'), (0x80, 't'), (0x100, 'T'),
        (0x10000, 'd'), (0x20000, 'c'), (0x40000, 'C'), (0x80000, 'o'), (0x100000, 'y'),
    ];

    static string Nfs4(AceView v)
    {
        if (v.Mask is not { } mask || v.TypeCode > 1) return "";   // access entries only; audit entries keep the plain wording
        var letters = new string(Nfs4Bits.Where(b => (mask & b.Bit) != 0).Select(b => b.Letter).ToArray());
        if (letters.Length == 0) return "";
        var type = v.TypeCode == 0 ? "A" : "D";
        var flags = new string(new[] { (0x01, 'f'), (0x02, 'd'), (0x04, 'n'), (0x08, 'i'), (0x10, 'I'), (0x40, 'S'), (0x80, 'F') }
            .Where(f => (v.Flags & f.Item1) != 0).Select(f => f.Item2).ToArray());
        return $"  [{type}:{flags}:{letters}]";
    }

    static AceView? Parse(string sddl)
    {
        var p = sddl.Split(';');
        if (p.Length != 6 || !p[2].StartsWith("0x", StringComparison.Ordinal)) return null;
        var (typeName, typeCode) = p[0] switch { "A" => ("Allow", 0), "D" => ("Deny", 1), "AU" => ("Audit", 2), "AL" => ("Audit", 3), _ => ("", -1) };
        if (typeCode < 0) return null;
        if (!uint.TryParse(p[2].AsSpan(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var mask)) return null;
        byte flags = 0;
        for (var i = 0; i < p[1].Length; i += 2)
        {
            if (i + 2 > p[1].Length) return null;
            var tok = p[1].Substring(i, 2);
            var f = Flags.FirstOrDefault(x => x.Name == tok);
            if (f.Name is null) return null;
            flags |= f.Bit;
        }
        return new AceView(typeName, (byte)typeCode, flags,AceView.DescribeFlags(flags), mask, p[5], null);
    }
}

namespace PermissionReset.Smb.Core;

// ProbeVolume decides whether a --probe-dir is on the same volume as ROOT (docs/plan-smb-gui.md,
// 7.8, open question 24). The audit-bypass proof is a property of the volume's server, so a probe on
// another volume proves nothing about the target. The logic is portable: the Win32 reads sit behind
// the facts function, which tests replace.
//
//  1. A probe that is ROOT or under ROOT is accepted from the path alone; no server call is made.
//  2. Otherwise both locations must report their facts, and the array decides the key:
//       FlashArray  (array identity, first component of the share path), compared case-insensitively.
//                   The identity is the file server's computer name; the SMB2 NEGOTIATE ServerGuid
//                   stands in only when the name could not be read.
//       FlashBlade  the volume serial number (it differs per share). The share path is not used there:
//                   a non-admin cannot read it (a failed path read is "unavailable", not an error).
//     The volume serial is never used on FlashArray, where every share reports the same one.
//  3. If the volume cannot be proven the same (a read failed, the array is unknown, or the two ends
//     disagree on the array), the probe is refused. Under ROOT is the only way in then.
//
// Known limit: two FlashArray file systems with the same bare name in different pods share one key,
// and the path cannot tell them apart.

public enum ArrayKind { Unknown, FlashArray, FlashBlade }

// VolumeFacts is what the CLI could read about one location. A null field means "could not be read".
// ServerName is NetServerGetInfo level 101's name; ServerGuid is read only when the name is not.
// ShareFirstComponent is the first component of NetShareGetInfo level 2's path.
public sealed record VolumeFacts(ArrayKind Kind, string? ServerName, string? ServerGuid, string? ShareFirstComponent, uint? VolumeSerial,
    uint? MaxComponentLength = null, string? VolumeLabel = null, string? FileSystemName = null);

// TargetReading is the CLI's reading of what array a target is on, for the console (plan 7.8, 5). Array is
// "flasharray", "flashblade" or "unknown"; Basis says why, in plain words, and is never a claim of
// certainty: the reading is a hint from a small sample. Fields the read did not give are omitted.
public sealed record TargetReading(string Array, string Basis, uint? MaxComponentLength = null, string? VolumeLabel = null, string? FileSystemName = null);

public enum VolumeVerdict { SameLocation, SameVolume, DifferentVolume, Unproven }

public sealed record VolumeDecision(VolumeVerdict Verdict, string Reason)
{
    public bool Accepted => Verdict is VolumeVerdict.SameLocation or VolumeVerdict.SameVolume;
}

public static class ProbeVolume
{
    const uint FileSupportsEncryption = 0x00020000, FileSupportsUsnJournal = 0x02000000;

    // Classify reads the array from what GetVolumeInformation reports for a share: a maximum component
    // length of 1040 with an empty volume label is a FlashArray, 255 with a label a FlashBlade, anything
    // else unknown (plan 7.8, 5; a hint from a small sample, so "unknown" is a real answer).
    public static ArrayKind Classify(uint maxComponentLength, string? volumeLabel, string? fileSystemName = null, uint flags = 0)
    {
        // A non-Pure share must never read as an array: a Windows NTFS admin share also reports 255 and
        // a label. Both arrays report the file system name NTFS (plan 7.8, 5), so a different name is out; and a
        // volume that is really NTFS supports EFS and the USN journal, which a NAS emulating NTFS does not.
        if (fileSystemName is not null && !string.Equals(fileSystemName, "NTFS", StringComparison.OrdinalIgnoreCase)) return ArrayKind.Unknown;
        if ((flags & (FileSupportsEncryption | FileSupportsUsnJournal)) != 0) return ArrayKind.Unknown;
        bool empty = string.IsNullOrEmpty(volumeLabel);
        if (maxComponentLength == 1040 && empty) return ArrayKind.FlashArray;
        if (maxComponentLength == 255 && !empty) return ArrayKind.FlashBlade;
        return ArrayKind.Unknown;
    }

    // Reading turns what was read for ROOT into the reading the console shows. Null (the read failed) and
    // an unrecognized volume are both "unknown", so the console falls back to the operator's choice.
    public static TargetReading Reading(VolumeFacts? f)
    {
        if (f is null) return new("unknown", "the target's volume could not be read");
        string fs = f.FileSystemName is null ? "" : $", file system {f.FileSystemName}";
        string basis = f.MaxComponentLength is { } m
            ? $"maximum name length {m}, volume label {(string.IsNullOrEmpty(f.VolumeLabel) ? "empty" : "set")}{fs}"
            : "the volume's name length and label were not read";
        return f.Kind switch
        {
            ArrayKind.FlashArray => new("flasharray", basis, f.MaxComponentLength, f.VolumeLabel, f.FileSystemName),
            ArrayKind.FlashBlade => new("flashblade", basis, f.MaxComponentLength, f.VolumeLabel, f.FileSystemName),
            _ => new("unknown", "not recognized as a FlashArray or FlashBlade: " + basis, f.MaxComponentLength, f.VolumeLabel, f.FileSystemName),
        };
    }

    // FirstComponent returns the first non-empty component of a share path, ignoring a drive prefix
    // ("D:") and the extended-length prefix, or null when there is none.
    public static string? FirstComponent(string? sharePath)
    {
        if (string.IsNullOrWhiteSpace(sharePath)) return null;
        return sharePath.Replace('/', '\\').Split('\\', StringSplitOptions.RemoveEmptyEntries)
            .FirstOrDefault(p => p != "?" && p != "." && !(p.Length == 2 && p[1] == ':'));
    }

    // IsSameOrUnder: the probe is ROOT or below it, by path alone ("." and ".." resolved, case-insensitive,
    // either slash). A ".." that climbs above ROOT is not under it.
    public static bool IsSameOrUnder(string root, string probe)
    {
        var r = Normalize(root);
        var p = Normalize(probe);
        if (r is null || p is null || r.Count == 0 || p.Count < r.Count) return false;
        for (int i = 0; i < r.Count; i++)
            if (!string.Equals(r[i], p[i], StringComparison.OrdinalIgnoreCase)) return false;
        return true;
    }

    static List<string>? Normalize(string path)
    {
        var parts = new List<string>();
        foreach (var seg in path.Replace('/', '\\').Split('\\', StringSplitOptions.RemoveEmptyEntries))
        {
            if (seg == ".") continue;
            if (seg == "..")
            {
                if (parts.Count == 0) return null;
                parts.RemoveAt(parts.Count - 1);
                continue;
            }
            parts.Add(seg);
        }
        return parts;
    }

    // Decide returns the verdict and a one-line reason that names both locations. The facts function may
    // throw or return null for a location; either is "could not be read", never an acceptance.
    public static VolumeDecision Decide(string root, string probe, Func<string, VolumeFacts?> facts)
    {
        if (IsSameOrUnder(root, probe))
            return new(VolumeVerdict.SameLocation, $"the probe location {probe} is ROOT or under it");

        VolumeFacts? r = Read(facts, root), p = Read(facts, probe);
        if (r is null || p is null)
            return Unproven(root, probe, "the volume facts of " + (r is null ? "ROOT" : "the probe location") + " could not be read");
        if (r.Kind == ArrayKind.Unknown || p.Kind == ArrayKind.Unknown)
            return Unproven(root, probe, "the array behind " + (r.Kind == ArrayKind.Unknown ? "ROOT" : "the probe location") + " is not recognized");
        if (r.Kind != p.Kind)
            return Different(root, probe, "the two are on different array types");

        if (r.Kind == ArrayKind.FlashBlade)
        {
            if (r.VolumeSerial is not { } rs || p.VolumeSerial is not { } ps)
                return Unproven(root, probe, "a volume serial number could not be read");
            return rs == ps
                ? new(VolumeVerdict.SameVolume, "same volume serial number")
                : Different(root, probe, "the volume serial numbers differ");
        }

        // FlashArray: (identity, first component of the share path).
        if (r.ShareFirstComponent is not { } rc || p.ShareFirstComponent is not { } pc)
            return Unproven(root, probe, "a share path could not be read");
        bool? sameServer = r.ServerName is not null && p.ServerName is not null
            ? string.Equals(r.ServerName, p.ServerName, StringComparison.OrdinalIgnoreCase)
            : r.ServerGuid is not null && p.ServerGuid is not null
                ? string.Equals(r.ServerGuid, p.ServerGuid, StringComparison.OrdinalIgnoreCase)
                : null;
        if (sameServer is null) return Unproven(root, probe, "the file server could not be identified for both locations");
        if (sameServer == false) return Different(root, probe, "the file servers differ");
        return string.Equals(rc, pc, StringComparison.OrdinalIgnoreCase)
            ? new(VolumeVerdict.SameVolume, "same file server and first share-path component")
            : Different(root, probe, "the first share-path components differ");
    }

    static VolumeFacts? Read(Func<string, VolumeFacts?> facts, string path)
    {
        try { return facts(path); }
        catch (Exception e) when (e is not OutOfMemoryException) { return null; }
    }

    static VolumeDecision Different(string root, string probe, string why) =>
        new(VolumeVerdict.DifferentVolume, $"the probe location {probe} is not on ROOT's volume {root} ({why}); a probe elsewhere proves nothing about the target");

    static VolumeDecision Unproven(string root, string probe, string why) =>
        new(VolumeVerdict.Unproven, $"cannot prove the probe location {probe} is on ROOT's volume {root} ({why}); use a --probe-dir that is ROOT or under it");
}

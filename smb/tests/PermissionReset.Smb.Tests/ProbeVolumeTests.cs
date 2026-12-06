using PermissionReset.Smb.Core;
using Xunit;

namespace PermissionReset.Smb.Tests;

// ProbeVolume (plan 7.8, open question 24): which --probe-dir is accepted. Every server and share call
// is a fake here; nothing reads an array.
public class ProbeVolumeTests
{
    const string Root = @"\\array\share\dept";
    const string Other = @"\\array\share2\x";

    static VolumeFacts Fa(string? server, string? first, string? guid = null) => new(ArrayKind.FlashArray, server, guid, first, 7);
    static VolumeFacts Fb(uint? serial, string? first = null) => new(ArrayKind.FlashBlade, "fbserver", null, first, serial);

    static VolumeDecision Decide(string probe, VolumeFacts? root, VolumeFacts? other) =>
        ProbeVolume.Decide(Root, probe, p => p == Root ? root : other);

    [Theory]
    [InlineData(@"\\array\share\dept")]
    [InlineData(@"\\ARRAY\Share\Dept\")]
    [InlineData(@"\\array\share\dept\sub\probe")]
    [InlineData("//array/share/dept/sub")]
    [InlineData(@"\\array\share\dept\sub\..\probe")]
    public void RootOrUnderRootIsAcceptedWithoutAnyServerCall(string probe)
    {
        var d = ProbeVolume.Decide(Root, probe, _ => throw new InvalidOperationException("no server call expected"));
        Assert.True(d.Accepted);
        Assert.Equal(VolumeVerdict.SameLocation, d.Verdict);
    }

    [Theory]
    [InlineData(@"\\array\share\dept2")]                  // a sibling with the same prefix
    [InlineData(@"\\array\share")]                        // above ROOT
    [InlineData(@"\\array\share\dept\..\other")]          // climbs out
    [InlineData(@"\\array\share\dept\..\..\..\..\x")]
    public void NotUnderRootIsNotAcceptedByPath(string probe) =>
        Assert.False(ProbeVolume.IsSameOrUnder(Root, probe));

    [Fact]
    public void FlashArraySameKeyIsTheSameVolumeEvenOnAnotherShare()
    {
        // Two shares on one file system: same server, same first component, case-insensitively.
        var d = Decide(Other, Fa("ARRAY01", "FS1"), Fa("array01", "fs1"));
        Assert.Equal(VolumeVerdict.SameVolume, d.Verdict);
    }

    [Fact]
    public void FlashArrayDifferentFirstComponentIsADifferentVolume()
    {
        var d = Decide(Other, Fa("array01", "fs1"), Fa("array01", "fs2"));
        Assert.Equal(VolumeVerdict.DifferentVolume, d.Verdict);
        Assert.Contains(Other, d.Reason);
        Assert.Contains(Root, d.Reason);
    }

    [Fact]
    public void FlashArrayDifferentServerIsADifferentVolumeEvenWithTheSameComponent()
    {
        // File system names repeat across arrays: the identity is part of the key.
        var d = Decide(Other, Fa("array01", "fs1"), Fa("array02", "fs1"));
        Assert.Equal(VolumeVerdict.DifferentVolume, d.Verdict);
    }

    [Fact]
    public void FlashArrayFallsBackToTheNegotiateGuidOnlyWhenBothNamesAreMissing()
    {
        var g = Guid.NewGuid().ToString();
        Assert.Equal(VolumeVerdict.SameVolume, Decide(Other, Fa(null, "fs1", g), Fa(null, "fs1", g.ToUpperInvariant())).Verdict);
        Assert.Equal(VolumeVerdict.DifferentVolume, Decide(Other, Fa(null, "fs1", g), Fa(null, "fs1", Guid.NewGuid().ToString())).Verdict);
        // A name on one side and only a guid on the other cannot be compared: unproven, not refused as different.
        Assert.Equal(VolumeVerdict.Unproven, Decide(Other, Fa("array01", "fs1"), Fa(null, "fs1", g)).Verdict);
        Assert.Equal(VolumeVerdict.Unproven, Decide(Other, Fa(null, "fs1"), Fa(null, "fs1")).Verdict);
    }

    [Fact]
    public void FlashArrayIgnoresTheVolumeSerial()
    {
        // Every FlashArray share reports one serial; equal serials must not make two file systems "the same".
        var d = Decide(Other, new(ArrayKind.FlashArray, "a", null, "fs1", 99), new(ArrayKind.FlashArray, "a", null, "fs2", 99));
        Assert.Equal(VolumeVerdict.DifferentVolume, d.Verdict);
    }

    [Fact]
    public void FlashArrayWithoutASharePathIsUnproven() =>
        Assert.Equal(VolumeVerdict.Unproven, Decide(Other, Fa("a", null), Fa("a", "fs1")).Verdict);

    [Fact]
    public void KnownLimitTwoPodsWithTheSameBareFileSystemNameShareOneKey()
    {
        // Documented in plan 7.8: the path cannot tell them apart, so the key says "same volume".
        var d = Decide(Other, Fa("array01", "fs1"), Fa("array01", "fs1"));
        Assert.Equal(VolumeVerdict.SameVolume, d.Verdict);
    }

    [Fact]
    public void FlashBladeComparesTheVolumeSerialAndNeverNeedsTheSharePath()
    {
        Assert.Equal(VolumeVerdict.SameVolume, Decide(Other, Fb(5), Fb(5)).Verdict);
        Assert.Equal(VolumeVerdict.DifferentVolume, Decide(Other, Fb(5), Fb(6)).Verdict);
        // The share path is "unavailable" for a non-admin; that is not an error and not a difference.
        Assert.Equal(VolumeVerdict.SameVolume, Decide(Other, Fb(5, first: null), Fb(5, first: "x")).Verdict);
        Assert.Equal(VolumeVerdict.Unproven, Decide(Other, Fb(null), Fb(5)).Verdict);
    }

    [Fact]
    public void ADifferentArrayTypeIsDifferent() =>
        Assert.Equal(VolumeVerdict.DifferentVolume, Decide(Other, Fa("a", "fs1"), Fb(7)).Verdict);

    [Fact]
    public void UnknownArrayOrUnreadableFactsAreUnprovenAndRefused()
    {
        var unknown = new VolumeFacts(ArrayKind.Unknown, "a", null, "fs1", 1);
        foreach (var d in new[]
        {
            Decide(Other, unknown, Fa("a", "fs1")),
            Decide(Other, Fa("a", "fs1"), unknown),
            Decide(Other, null, Fa("a", "fs1")),
            Decide(Other, Fa("a", "fs1"), null),
            ProbeVolume.Decide(Root, Other, _ => throw new IOException("denied")),
        })
        {
            Assert.Equal(VolumeVerdict.Unproven, d.Verdict);
            Assert.False(d.Accepted);
            Assert.Contains("--probe-dir that is ROOT or under it", d.Reason);
        }
    }

    [Theory]
    [InlineData(255u, "OS", "NTFS", 0x03E700FFu)]            // a Windows NTFS share (admin share of a local disk)
    [InlineData(255u, "OS", "NTFS", 0x00020000u)]
    [InlineData(255u, "OS", "NTFS", 0x02000000u)]
    [InlineData(255u, "data", "ReFS", 0u)]
    [InlineData(255u, "data", "FAT32", 0u)]
    [InlineData(1040u, "", "exFAT", 0u)]
    public void ANonPureShareIsNeverAnArray(uint max, string label, string fs, uint flags) =>
        Assert.Equal(ArrayKind.Unknown, ProbeVolume.Classify(max, label, fs, flags));

    [Theory]
    [InlineData(1040u, "", ArrayKind.FlashArray)]
    [InlineData(255u, "fs1", ArrayKind.FlashBlade)]
    public void ArraysStillReadWhenTheyReportNtfsWithoutEfsOrUsn(uint max, string label, ArrayKind want) =>
        Assert.Equal(want, ProbeVolume.Classify(max, label, "NTFS", 0x0000008Fu));

    [Fact]
    public void AnNtfsStyleShareIsUnprovenAndRefusedButAcceptedUnderRoot()
    {
        var ntfs = new VolumeFacts(ProbeVolume.Classify(255, "OS", "NTFS", 0x03E700FFu), "winhost", null, null, 5);
        Assert.Equal(ArrayKind.Unknown, ntfs.Kind);
        Assert.Equal(VolumeVerdict.Unproven, Decide(Other, ntfs, ntfs).Verdict);
        Assert.True(ProbeVolume.Decide(Root, Root + @"\p", _ => ntfs).Accepted);
    }

    [Theory]
    [InlineData(1040u, "", ArrayKind.FlashArray)]
    [InlineData(1040u, null, ArrayKind.FlashArray)]
    [InlineData(255u, "fs1", ArrayKind.FlashBlade)]
    [InlineData(255u, "", ArrayKind.Unknown)]
    [InlineData(1040u, "x", ArrayKind.Unknown)]
    [InlineData(260u, "", ArrayKind.Unknown)]
    public void ClassifyUsesMaxComponentLengthAndLabel(uint max, string? label, ArrayKind want) =>
        Assert.Equal(want, ProbeVolume.Classify(max, label));

    [Theory]
    [InlineData(@"fs1\dir\sub", "fs1")]
    [InlineData(@"\fs1\dir", "fs1")]
    [InlineData(@"D:\fs1\dir", "fs1")]
    [InlineData("pod/fs1", "pod")]
    [InlineData(@"\\?\fs1\x", "fs1")]
    [InlineData("", null)]
    [InlineData(null, null)]
    public void FirstComponentOfASharePath(string? path, string? want) =>
        Assert.Equal(want, ProbeVolume.FirstComponent(path));
}

public class Smb2NegotiateTests
{
    [Fact]
    public void TheRequestIsAWellFormedNegotiate()
    {
        var req = Smb2Negotiate.BuildRequest(Guid.Parse("11111111-2222-3333-4444-555555555555"));
        int len = (req[1] << 16) | (req[2] << 8) | req[3];
        Assert.Equal(req.Length - 4, len);
        Assert.Equal(new byte[] { 0xFE, (byte)'S', (byte)'M', (byte)'B' }, req[4..8]);
        Assert.Equal(0, BitConverter.ToUInt16(req, 4 + 12));                 // command: NEGOTIATE
        Assert.Equal(36, BitConverter.ToUInt16(req, 4 + 64));                // body StructureSize
        Assert.Equal(2, BitConverter.ToUInt16(req, 4 + 64 + 2));             // two dialects
        Assert.Equal(0x0202, BitConverter.ToUInt16(req, 4 + 64 + 36));
    }

    static byte[] Response(Guid guid, uint status = 0, ushort command = 0, ushort size = 65)
    {
        var b = new byte[64 + 65 + 3];
        b[0] = 0xFE; b[1] = (byte)'S'; b[2] = (byte)'M'; b[3] = (byte)'B';
        BitConverter.GetBytes(status).CopyTo(b, 8);
        BitConverter.GetBytes(command).CopyTo(b, 12);
        BitConverter.GetBytes(size).CopyTo(b, 64);
        guid.TryWriteBytes(b.AsSpan(64 + 8));
        return b;
    }

    [Fact]
    public void TheServerGuidIsReadFromASuccessfulResponse()
    {
        var g = Guid.NewGuid();
        Assert.Equal(g, Smb2Negotiate.ParseServerGuid(Response(g)));
    }

    [Fact]
    public void AnythingElseIsNull()
    {
        var g = Guid.NewGuid();
        Assert.Null(Smb2Negotiate.ParseServerGuid(Response(g, status: 0xC0000016)));    // an error status
        Assert.Null(Smb2Negotiate.ParseServerGuid(Response(g, command: 1)));
        Assert.Null(Smb2Negotiate.ParseServerGuid(Response(g, size: 9)));
        Assert.Null(Smb2Negotiate.ParseServerGuid(Response(g)[..80]));                  // truncated
        var bad = Response(g); bad[0] = 0xFF;
        Assert.Null(Smb2Negotiate.ParseServerGuid(bad));
    }
}

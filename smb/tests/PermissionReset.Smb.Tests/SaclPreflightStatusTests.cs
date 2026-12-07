using System.Text.Json;
using PermissionReset.Smb.Core;
using static PermissionReset.Smb.Tests.CheckerTests;

namespace PermissionReset.Smb.Tests;

// status.json's probe result and array reading (plan-smb-gui 7.8, 3 and 5), through the check CLI with
// fakes for the tree and the volume reads. Nothing here touches a share.
public partial class SaclPreflightTests
{
    static JsonElement Status(string dir)
    {
        using var d = JsonDocument.Parse(File.ReadAllText(Path.Combine(dir, "status.json")));
        return d.RootElement.Clone();
    }

    (int Code, string Err, string Dir) RunWithState(FakeTree tree, Func<string, VolumeFacts?>? volume, Plan? plan = null, params string[] extra)
    {
        var dir = NewDir();
        var deps = new CheckDeps(_ => { }, _ => tree, _ => null, Volume: volume);
        var e = new StringWriter();
        var code = Cli.Run(["check", "--state-dir", dir, .. extra, PlanFile(plan), @"\array\share\dept"], new StringWriter(), e, check: deps);
        return (code, e.ToString(), dir);
    }

    [Fact]
    public void StatusJsonCarriesAPassedProbeAndAFlashArrayReading()
    {
        var (code, err, dir) = RunWithState(Tree(), SameFaVolume);
        Assert.True(code == 0, err);
        var s = Status(dir);
        Assert.True(s.GetProperty("probe").GetProperty("passed").GetBoolean());
        Assert.Equal(@"\array\share\dept", s.GetProperty("probe").GetProperty("location").GetString());
        Assert.False(string.IsNullOrEmpty(s.GetProperty("probe").GetProperty("detail").GetString()));
        Assert.Equal("flasharray", s.GetProperty("target").GetProperty("array").GetString());
        Assert.Contains("check: target: flasharray", err);
    }

    [Fact]
    public void StatusJsonCarriesAFailedProbeWhenThePreflightIsRefused()
    {
        var (code, _, dir) = RunWithState(Tree(), TwoVolumes(), null, "--probe-dir", @"\array\other\x");
        Assert.Equal(1, code);
        var p = Status(dir).GetProperty("probe");
        Assert.False(p.GetProperty("passed").GetBoolean());
        Assert.Contains("not on ROOT", p.GetProperty("detail").GetString());
        Assert.Equal(@"\array\other\x", p.GetProperty("location").GetString());
    }

    [Fact]
    public void AcceptUnprovenReadIsRecordedAsNotProven()
    {
        var (code, _, dir) = RunWithState(Tree(), SameFaVolume, null, "--accept-unproven-read");
        Assert.Equal(0, code);
        Assert.False(Status(dir).GetProperty("probe").GetProperty("passed").GetBoolean());
    }

    [Fact]
    public void ANonPureTargetAndAnUnreadableOneBothReadAsUnknown()
    {
        var ntfs = new VolumeFacts(ArrayKind.Unknown, "winhost", null, null, 5, 255, "OS", "NTFS");
        var (_, _, d1) = RunWithState(Tree(), _ => ntfs);
        var t = Status(d1).GetProperty("target");
        Assert.Equal("unknown", t.GetProperty("array").GetString());
        Assert.Equal(255, t.GetProperty("max_component_length").GetInt32());
        Assert.Equal("NTFS", t.GetProperty("file_system_name").GetString());
        var (_, _, d2) = RunWithState(Tree(), _ => throw new IOException("denied"));
        Assert.Equal("unknown", Status(d2).GetProperty("target").GetProperty("array").GetString());
        var (_, _, d3) = RunWithState(Tree(), null);
        Assert.Equal("unknown", Status(d3).GetProperty("target").GetProperty("array").GetString());
    }

    [Fact]
    public void AFlashBladeReadingNamesItsBasisWithoutClaimingCertainty()
    {
        var (_, _, dir) = RunWithState(Tree(), _ => new VolumeFacts(ArrayKind.FlashBlade, "fb", null, null, 9, 255, "share1", "NTFS"));
        var t = Status(dir).GetProperty("target");
        Assert.Equal("flashblade", t.GetProperty("array").GetString());
        Assert.Equal("maximum name length 255, volume label set, file system NTFS", t.GetProperty("basis").GetString());
    }

    [Fact]
    public void ARefusedRunCarriesNoPreviousTotalEvenWithACompletedSibling()
    {
        var (c1, e1, first) = RunWithState(Tree(), SameFaVolume);
        Assert.True(c1 == 0, e1);
        Assert.True(Status(first).GetProperty("objects").GetInt64() > 0);
        // A second state dir beside the first, same plan and root, refused at the preflight.
        var second = Path.Combine(Path.GetDirectoryName(first)!, "refused-" + Guid.NewGuid().ToString("N")[..6]);
        var deps = new CheckDeps(_ => { }, _ => Tree(), _ => null, Volume: TwoVolumes());
        var code = Cli.Run(["check", "--state-dir", second, "--probe-dir", @"\array\other\x", PlanFile(null), @"\array\share\dept"],
            new StringWriter(), new StringWriter(), check: deps);
        Assert.Equal(1, code);
        var s = Status(second);
        Assert.Equal("failed", s.GetProperty("state").GetString());
        Assert.False(s.TryGetProperty("previous_total", out _), "a refused run has no progress to measure");
        // A run that did read objects keeps it.
        var third = Path.Combine(Path.GetDirectoryName(first)!, "third-" + Guid.NewGuid().ToString("N")[..6]);
        Assert.Equal(0, Cli.Run(["check", "--state-dir", third, PlanFile(null), @"\array\share\dept"],
            new StringWriter(), new StringWriter(), check: new CheckDeps(_ => { }, _ => Tree(), _ => null, Volume: SameFaVolume)));
        Assert.True(Status(third).TryGetProperty("previous_total", out _));
    }

    [Fact]
    public void ADaclOnlyPlanStatusHasNeitherProbeNorTarget()
    {
        var (_, _, dir) = RunWithState(Tree(), SameFaVolume, Usual);
        var s = Status(dir);
        Assert.False(s.TryGetProperty("probe", out _));
        Assert.False(s.TryGetProperty("target", out _));
    }
}

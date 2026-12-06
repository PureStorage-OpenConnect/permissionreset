using System.ComponentModel;
using System.Text.Json;

namespace PermissionReset.Smb.Tests;

// `permissionreset-smb privileges` (plan-smb-gui 7.8, 2): one JSON line per privilege, exit 0 only when
// both are enabled. A fake reader stands in for the process token; nothing is read or written.
public class PrivilegesCliTests
{
    sealed class FakeToken(Dictionary<string, int> failures) : IDescriptorReader
    {
        public List<string> Tried { get; } = [];
        public void EnablePrivilege(string name)
        {
            Tried.Add(name);
            if (failures.TryGetValue(name, out var code)) throw new Win32Exception(code, $"cannot enable {name}");
        }
        public byte[] Read(string path, bool withSacl) => throw new InvalidOperationException("privileges reads nothing");
    }

    static (int Code, List<JsonElement> Lines, string Err) Run(FakeToken t, params string[] args)
    {
        var o = new StringWriter();
        var e = new StringWriter();
        int code = Cli.Run(["privileges", .. args], o, e, t);
        var lines = o.ToString().Split('\n', StringSplitOptions.RemoveEmptyEntries).Select(l => { using var d = JsonDocument.Parse(l); return d.RootElement.Clone(); }).ToList();
        return (code, lines, e.ToString());
    }

    [Fact]
    public void BothEnabledExitsZeroWithOneLineEach()
    {
        var t = new FakeToken([]);
        var (code, lines, _) = Run(t);
        Assert.Equal(0, code);
        Assert.Equal(["SeBackupPrivilege", "SeSecurityPrivilege"], t.Tried);
        Assert.Equal(["SeBackupPrivilege", "SeSecurityPrivilege"], lines.Select(l => l.GetProperty("privilege").GetString()));
        Assert.All(lines, l =>
        {
            Assert.True(l.GetProperty("held").GetBoolean());
            Assert.True(l.GetProperty("enabled").GetBoolean());
            Assert.False(l.TryGetProperty("error", out _));
        });
    }

    [Fact]
    public void ATokenWithoutSeSecurityExitsOneAndStillReportsBoth()
    {
        var (code, lines, _) = Run(new FakeToken(new() { ["SeSecurityPrivilege"] = 1300 }));
        Assert.Equal(1, code);
        Assert.Equal(2, lines.Count);
        Assert.True(lines[0].GetProperty("enabled").GetBoolean());
        Assert.False(lines[1].GetProperty("held").GetBoolean());
        Assert.False(lines[1].GetProperty("enabled").GetBoolean());
        Assert.Contains("1300", lines[1].GetProperty("error").GetString());
    }

    [Fact]
    public void AnyOtherFailureIsNotHeldAndNotEnabled()
    {
        // Conservative: an error that is not "the token lacks it" does not prove the privilege is held.
        var (code, lines, _) = Run(new FakeToken(new() { ["SeBackupPrivilege"] = 5, ["SeSecurityPrivilege"] = 5 }));
        Assert.Equal(1, code);
        Assert.All(lines, l => { Assert.False(l.GetProperty("held").GetBoolean()); Assert.False(l.GetProperty("enabled").GetBoolean()); });
    }

    [Fact]
    public void ArgumentsAreAUsageError()
    {
        var (code, lines, err) = Run(new FakeToken([]), "--all");
        Assert.Equal(2, code);
        Assert.Empty(lines);
        Assert.Contains("takes no arguments", err);
    }
}

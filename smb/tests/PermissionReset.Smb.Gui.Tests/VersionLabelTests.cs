using System.Reflection;
using System.Windows;
using PermissionReset.Smb.Gui.Services;

namespace PermissionReset.Smb.Gui.Tests;

// The console shows its own version, read from the assembly, on every page and in the title bar.
public class VersionLabelTests
{
    [Theory]
    [InlineData("0.4.0+77f512f763de6583c09d4e53117b4b2e6f41bcd6", "v0.4.0 (77f512f)")]
    [InlineData("0.4.0+77f512f", "v0.4.0 (77f512f)")]
    [InlineData("0.4.0", "v0.4.0")]
    [InlineData("0.5.0-rc1+abc", "v0.5.0-rc1 (abc)")]
    public void Format_ShowsTheReleaseAndTheShortCommit(string informational, string label) =>
        Assert.Equal(label, ConsoleVersion.Format(informational));

    [Fact]
    public void TheLabel_MatchesTheAssemblyInformationalVersion()
    {
        var asm = typeof(App).Assembly;
        var info = asm.GetCustomAttribute<AssemblyInformationalVersionAttribute>()!.InformationalVersion;
        var label = new Rig().Vm.VersionLabel;
        Assert.Equal(ConsoleVersion.Format(info), label);
        Assert.StartsWith("v" + asm.GetName().Version!.ToString(3), label);
        Assert.DoesNotContain("+", label);
    }

    [Fact]
    public void TheLabel_IsShownInTheHeaderOnEveryTab_AndInTheTitle()
    {
        foreach (var tab in new[] { 0, 1, 2 })
        {
            using var rig = new Rig();
            rig.Vm.SelectedTab = tab;
            var (texts, title) = Sta.Run(() =>
            {
                var w = new MainWindow(rig.Vm);
                var root = (FrameworkElement)w.Content;
                Sta.Layout(root, 1500, 900);
                return (Sta.Texts(root).ToList(), w.Title);
            });
            Assert.Contains(rig.Vm.VersionLabel, texts);
            Assert.EndsWith(rig.Vm.VersionLabel, title);
        }
    }
}

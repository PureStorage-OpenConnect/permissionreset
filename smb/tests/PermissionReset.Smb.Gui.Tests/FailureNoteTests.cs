using PermissionReset.Smb.Gui.Services;
using PermissionReset.Smb.Gui.ViewModels;

namespace PermissionReset.Smb.Gui.Tests;

public class FailureNoteTests
{
    [Fact]
    public async Task ARefusedApply_SaysWhyInItsOwnNote_AndNamesThePaneThatExists()
    {
        using var rig = await new Rig().WithCheckAsync();
        rig.Vm.ConfirmText = rig.Vm.ConfirmationPhrase;
        rig.Host.Script = s =>
        {
            if (s.Name != "permissionreset-smb apply") return rig.Cli.Run(s);
            File.WriteAllText(s.Stdout, "apply: principal BUILTIN\\Users = S-1-5-32-545\napply: preflight refused: the inheritance function disagrees with this array; nothing in the tree was written\n");
            return 1;
        };
        await rig.Vm.ApplyAsync();

        var note = rig.Vm.Step(StepKind.Apply).Note;
        Assert.Contains("The apply exited 1", note);
        Assert.Contains("preflight refused", note);
        Assert.Contains("nothing in the tree was written", note);
        Assert.Contains("CLI OUTPUT pane", note);
        Assert.DoesNotContain("log pane", note);
    }

    [Fact]
    public void LogReason_ReadsTheEndOfTheFile_AndToleratesAMissingOne()
    {
        var f = Path.Combine(Path.GetTempPath(), "prsmb-logreason-" + Guid.NewGuid().ToString("N") + ".log");
        try
        {
            File.WriteAllText(f, string.Concat(Enumerable.Range(0, 5000).Select(i => $"line {i}\n")));
            Assert.Equal("line 4998 line 4999", LogReason.Last(f));
            Assert.Equal("", LogReason.Last(f + ".missing"));
            Assert.Equal("", LogReason.Last(null));
        }
        finally { File.Delete(f); }
    }
}

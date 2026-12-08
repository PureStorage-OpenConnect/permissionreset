using PermissionReset.Smb.Gui.ViewModels;

namespace PermissionReset.Smb.Gui.Tests;

// G-1.2 (docs/plan-smb-gui.md 7.9.1, 7.9.2): the checklist is a summary line plus a row for each open gate, it closes by
// itself while the console works, and the apply is the button, not a gate.
public class ChecklistG12Tests : IDisposable
{
    readonly Rig rig = new();
    MainViewModel Vm => rig.Vm;
    public void Dispose() => rig.Dispose();

    [Fact]
    public async Task ADoneGate_IsOneWordInTheSummary_AndOnlyAnOpenGateHasARow()
    {
        await rig.WithCheckAsync();
        Assert.Equal(["Root name"], Vm.OpenGates.Select(g => g.Key).ToArray());
        Assert.Equal("3 done: check, errors, writes", Vm.DoneSummary);
        Vm.ConfirmText = Vm.ConfirmationPhrase;
        // The root-name row the operator was typing in stays until the run moves on; it is not in the summary twice.
        Assert.Equal(["Root name"], Vm.OpenGates.Select(g => g.Key).ToArray());
        Assert.True(Vm.OpenGates[0].Done);
        Assert.Equal("3 done: check, errors, writes", Vm.DoneSummary);
        Assert.Equal(("Before apply · 4 of 4 done", "Apply…"), (Vm.ChecklistTitle, Vm.ApplyButtonText));
    }

    // Robert's G-1.2 bug: after the first character the box lost focus. The rows were a new list on every keystroke, so
    // WPF built a new TextBox. The list is now one collection of one item per gate, changed in place.
    [Fact]
    public async Task TypingTheRootName_NeverRebuildsTheRow_NotEvenWhenTheGateTurnsDone()
    {
        await rig.WithCheckAsync();
        var list = Vm.OpenGates;
        var row = list.Single();
        var changes = 0;
        ((System.Collections.Specialized.INotifyCollectionChanged)list).CollectionChanged += (_, _) => changes++;
        var sources = 0;
        Vm.PropertyChanged += (_, e) => { if (e.PropertyName == nameof(MainViewModel.OpenGates)) sources++; };
        var phrase = Vm.ConfirmationPhrase;
        for (var i = 1; i <= phrase.Length; i++) Vm.ConfirmText = phrase[..i];
        Assert.Same(list, Vm.OpenGates);
        Assert.Same(row, Vm.OpenGates.Single());
        Assert.True(row.Done);
        Assert.Equal(0, changes);
        Assert.Equal(0, sources);
        Vm.ConfirmText = phrase[..1];                        // typing on after it was done: still the same row, now open again
        Assert.False(row.Done);
        Assert.Same(row, Vm.OpenGates.Single());
        Assert.Equal(0, changes);
    }

    [Fact]
    public async Task TheChecklist_OpensWhenAGateNeedsTheOperator_AndClosesWhileAStepRuns()
    {
        await rig.WithCheckAsync();
        Assert.True(Vm.ShowChecklist);                       // the root name is open: it opens by itself
        Vm.ToggleChecklistCommand.Execute(null);
        Assert.False(Vm.ShowChecklist);                      // the operator can close it
        Assert.Equal(Vm.ApplyBlockedReason, Vm.BarReason);   // and the bar then says what is left
        Vm.ToggleChecklistCommand.Execute(null);
        Assert.Equal("", Vm.BarReason);                      // open: the list says it, the bar does not repeat it
    }

    [Fact]
    public async Task AfterTheApply_TheApplyIsNotARow_TheChecklistIsGone_AndTheNextActionIsTheValidation()
    {
        await rig.WithCheckAsync();
        Vm.ConfirmText = Vm.ConfirmationPhrase;
        await Vm.ApplyAsync();
        Assert.DoesNotContain(Vm.ApplyGates, g => g.Key == "Apply");
        Assert.True(Vm.ApplyStarted);
        Assert.False(Vm.HasApplyBar);
        Assert.False(Vm.ShowChecklist);
        Assert.False(Vm.CanApply);                           // a second start of the apply is still refused
        Assert.Contains("The apply finished", Vm.ApplyBlockedReason);
    }

    [Fact]
    public async Task AFailedApply_IsNotARow_EitherAndItsReasonStays()
    {
        await rig.WithCheckAsync();
        rig.Cli.ApplyExit = 1;
        Vm.ConfirmText = Vm.ConfirmationPhrase;
        await Vm.ApplyAsync();
        Assert.Equal(4, Vm.GatesTotal);
        Assert.False(Vm.CanApply);
        Assert.Contains("did not finish", Vm.ApplyBlockedReason);
        Assert.False(Vm.HasApplyBar);
    }
}

// 7.9.1 and the identity chip: no mis-decoded middle dot anywhere in the console's sources.
public class SourceEncodingTests
{
    [Fact]
    public void NoGuiSourceHasAMisDecodedMiddleDot()
    {
        for (var d = new DirectoryInfo(AppContext.BaseDirectory); d is not null; d = d.Parent)
            if (File.Exists(Path.Combine(d.FullName, "PermissionResetSmb.Gui.sln")))
            {
                var src = Path.Combine(d.FullName, "src", "PermissionReset.Smb.Gui");
                var bad = Directory.EnumerateFiles(src, "*.*", SearchOption.AllDirectories)
                    .Where(f => !f.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}") && !f.Contains($"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}")
                                && Path.GetExtension(f) is ".xaml" or ".cs")
                    .Where(f => File.ReadAllText(f).Contains('Â'))      // "Â": a UTF-8 middle dot read as Latin-1
                    .ToList();
                Assert.Empty(bad);
                return;
            }
        throw new DirectoryNotFoundException("PermissionResetSmb.Gui.sln not found above the test binaries");
    }
}

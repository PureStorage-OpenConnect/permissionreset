using System.Text;
using PermissionReset.Smb.Gui.Services;
using PermissionReset.Smb.Gui.ViewModels;

namespace PermissionReset.Smb.Gui.Tests;

// G-1.1, Next 4 and open question 14: every record, filters, sort, group, a detail panel that shows
// the CLI's dacl_change and computes nothing, CSV export.
public class ResultsTests : TempDirTests
{
    static string Rec(string path, string outcome, bool dir = false, string form = "inherits", string detail = "", string? change = null) =>
        "{\"path\":" + System.Text.Json.JsonSerializer.Serialize(path) + ",\"is_dir\":" + (dir ? "true" : "false") + ",\"rule\":\"default\",\"form\":\"" + form +
        "\",\"outcome\":\"" + outcome + "\",\"detail\":" + System.Text.Json.JsonSerializer.Serialize(detail) + (change is null ? "" : ",\"dacl_change\":" + change) + "}";

    string Write(params string[] lines)
    {
        var p = Path.Combine(Temp, Guid.NewGuid().ToString("N") + ".jsonl");
        File.WriteAllText(p, string.Join("\n", lines) + "\n", new UTF8Encoding(false));
        return p;
    }

    const string Change = "{\"protected\":{\"from\":false,\"to\":true},\"entries\":[" +
        "{\"op\":\"keep\",\"index\":0,\"ace\":\"A;OICI;FA;;;BA\",\"inherited\":false}," +
        "{\"op\":\"add\",\"index\":1,\"ace\":\"A;OICI;0x1200a9;;;S-1-5-11\",\"inherited\":false}," +
        "{\"op\":\"remove\",\"index\":2,\"ace\":\"A;ID;0x1301bf;;;S-1-1-0\",\"inherited\":true}]}";

    [Fact]
    public void ReadAll_ReadsEveryRecord_SkipsProbeAndTornLines_AndRemembersEachOffset()
    {
        var p = Path.Combine(Temp, "r.jsonl");
        var good = Rec("\\\\s\\a", "write");
        File.WriteAllText(p, "{\"probe\":{}}\n" + good + "\n" + Rec("\\\\s\\b", "ok") + "\n{\"path\":\"torn", new UTF8Encoding(false));
        var all = ResultsFile.ReadAll(p).ToList();
        Assert.Equal(["\\\\s\\a", "\\\\s\\b"], all.Select(r => r.Path).ToArray());
        Assert.Equal(good, ResultsFile.ReadLine(p, all[0].Offset));
    }

    [Fact]
    public async Task ItReadsAllRecords_NotATail_AndChecksTheOutcomesThatNeedADecision()
    {
        var lines = Enumerable.Range(0, 2000).Select(i => Rec($"\\\\s\\f{i}", i % 100 == 0 ? "write" : "ok")).Append(Rec("\\\\s\\bad", "error")).ToArray();
        var vm = new ResultsViewModel();
        await vm.LoadAsync(Write(lines));
        Assert.Equal(2001, vm.TotalRecords);
        Assert.Equal(["Errors (1)", "Would write (20)", "Already right (1,980)"], vm.Outcomes.Select(o => o.Text).ToArray());
        Assert.Equal([true, true, false], vm.Outcomes.Select(o => o.IsOn).ToArray());
        Assert.Equal(21, vm.Rows.Count);
        Assert.Equal("21 of 2,001 records shown", vm.Summary);
    }

    [Fact]
    public async Task TheFilters_Combine_PathContains_AndOneCheckboxPerOutcome()
    {
        var vm = new ResultsViewModel();
        await vm.LoadAsync(Write(Rec("\\\\s\\hr\\a.txt", "write"), Rec("\\\\s\\eng\\b.txt", "write"), Rec("\\\\s\\eng\\c.txt", "ok"), Rec("\\\\s\\eng\\d.txt", "error")));
        vm.PathFilter = "ENG";
        Assert.Equal(["\\\\s\\eng\\d.txt", "\\\\s\\eng\\b.txt"], vm.Rows.Select(r => r.Path).ToArray());
        vm.Outcomes.Single(o => o.Name == "ok").IsOn = true;
        Assert.Equal(3, vm.Rows.Count);
        vm.Outcomes.Single(o => o.Name == "error").IsOn = false;
        Assert.Equal(2, vm.Rows.Count);
    }

    [Fact]
    public async Task ATileClick_ShowsOnlyThatOutcome_AndClearsThePathFilter()
    {
        var vm = new ResultsViewModel();
        await vm.LoadAsync(Write(Rec("\\\\s\\a", "write"), Rec("\\\\s\\b", "error"), Rec("\\\\s\\c", "ok")));
        vm.PathFilter = "zzz";
        vm.ShowOnly("error");
        Assert.Equal(["\\\\s\\b"], vm.Rows.Select(r => r.Path).ToArray());
        Assert.Equal("", vm.PathFilter);
        vm.ShowAll();
        Assert.Equal(3, vm.Rows.Count);
    }

    [Fact]
    public async Task SortByResult_PutsWhatNeedsAttentionFirst_AndPathSortsAndFlips()
    {
        var vm = new ResultsViewModel();
        await vm.LoadAsync(Write(Rec("\\\\s\\b", "ok"), Rec("\\\\s\\a", "write"), Rec("\\\\s\\c", "error")));
        vm.ShowAll();
        Assert.Equal(["error", "write", "ok"], vm.Rows.Select(r => r.Outcome).ToArray());
        vm.Sort("path");
        Assert.Equal(["\\\\s\\a", "\\\\s\\b", "\\\\s\\c"], vm.Rows.Select(r => r.Path).ToArray());
        vm.Sort("path");
        Assert.Equal(["\\\\s\\c", "\\\\s\\b", "\\\\s\\a"], vm.Rows.Select(r => r.Path).ToArray());
    }

    [Fact]
    public async Task GroupByFolder_KeepsEachFoldersRecordsTogether()
    {
        var vm = new ResultsViewModel();
        await vm.LoadAsync(Write(Rec("\\\\s\\b\\1", "write"), Rec("\\\\s\\a\\2", "write"), Rec("\\\\s\\b\\3", "error"), Rec("\\\\s\\a\\4", "write")));
        vm.GroupByFolder = true;
        Assert.Equal(["\\\\s\\a", "\\\\s\\a", "\\\\s\\b", "\\\\s\\b"], vm.Rows.Select(r => r.Folder).ToArray());
        Assert.Equal("error", vm.Rows[2].Outcome);                       // inside a folder, the worst first
    }

    [Fact]
    public async Task TheDetail_ShowsTheClisDaclChange_AsGiven()
    {
        var vm = new ResultsViewModel();
        await vm.LoadAsync(Write(Rec("\\\\s\\x.txt", "write", detail: "ACE 2 is X, want Y", form: "protected", change: Change)));
        vm.Selected = vm.Rows[0];
        var d = vm.Detail!;
        Assert.True(d.HasChange);
        // Read / Modify / Full control wording, never SDDL; an entry the printer does not decode stays as the CLI wrote it.
        Assert.Equal(["Everyone: Can modify (read, write, delete) on this file.  [A:I:rwanNxtTdcy]  (inherited)"], d.Remove.ToArray());
        Assert.Equal(["A;OICI;FA;;;BA"], d.Keep.ToArray());
        Assert.Equal([@"NT AUTHORITY\Authenticated Users: Can read and execute on this file.  [A:fd:rnxtcy]"], d.Add.ToArray());
        Assert.Equal("Inheritance from the parent becomes blocked.", d.ProtectedLine);
        Assert.Equal("The rule wants the file to be: protected.", d.FormLine);
        Assert.Equal("First difference the check found: ACE 2 is X, want Y", d.DifferenceLine);
        Assert.Contains("\"dacl_change\"", d.Raw);
        Assert.Equal("x.txt · Would write", d.Title);
    }

    [Fact]
    public async Task ARecordWithNoDaclChange_ShowsTheFormAndTheDifferenceOnly()
    {
        var vm = new ResultsViewModel();
        await vm.LoadAsync(Write(Rec("\\\\s\\d", "error", dir: true, detail: "Access is denied")));
        vm.ShowAll();
        vm.Selected = vm.Rows[0];
        Assert.False(vm.Detail!.HasChange);
        Assert.Empty(vm.Detail.Remove);
        Assert.Equal("The rule wants the folder to be: inherits.", vm.Detail.FormLine);
    }

    [Fact]
    public async Task TheCsv_HasTheFilteredRowsInOrder_AndDefusesFormulas()
    {
        var vm = new ResultsViewModel();
        await vm.LoadAsync(Write(Rec("\\\\s\\=cmd,evil", "write", detail: "has \"quotes\""), Rec("\\\\s\\ok", "ok")));
        var csv = vm.ToCsv().Split(Environment.NewLine, StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal("result,path,kind,rule,expected state,detail", csv[0]);
        Assert.Equal(2, csv.Length);                                        // only the shown row
        Assert.Equal("Would write,\"\\\\s\\=cmd,evil\",file,default,inherits,\"has \"\"quotes\"\"\"", csv[1]);
        Assert.Equal("'=1+1", ResultsViewModel.Cell("=1+1"));
        Assert.Equal("'-2", ResultsViewModel.Cell("-2"));
        Assert.Equal("\"a,b\"", ResultsViewModel.Cell("a,b"));
        var path = Path.Combine(Temp, "out.csv");
        await vm.ExportCsvAsync(path);
        Assert.StartsWith("result,path", File.ReadAllText(path));
        Assert.Contains("Exported 1 records", vm.Status);
    }

    [Fact]
    public async Task ACheck_LoadsItsRecordsIntoResults_AndANewRunClearsThem()
    {
        using var rig = new Rig();
        await rig.WithCheckAsync();
        Assert.Equal(1, rig.Vm.Results.TotalRecords);
        Assert.Equal("Apply 3 writes to " + rig.DataRoot, rig.Vm.ApplyBarText);
        rig.Vm.NewRun();
        Assert.Equal(0, rig.Vm.Results.TotalRecords);
        Assert.Equal("", rig.Vm.ApplyBarText);
    }

    [Fact]
    public async Task OpeningAnEarlierRun_LoadsItsCheckRecordsIntoResults()
    {
        using var rig = new Rig();
        await rig.WithCheckAsync();
        rig.Vm.NewRun();
        Assert.Equal(0, rig.Vm.Results.TotalRecords);
        rig.Vm.RefreshRuns();
        rig.Vm.SelectedRun = rig.Vm.Runs.Single();
        await rig.Vm.OpenRunAsync();
        Assert.Equal(1, rig.Vm.Results.TotalRecords);
    }

    [Fact]
    public async Task ShowResults_OpensTheResultsTab_FilteredToTheOutcome()
    {
        using var rig = new Rig();
        await rig.WithCheckAsync();
        rig.Vm.ShowResultsCommand.Execute("write");
        Assert.Equal(2, rig.Vm.SelectedTab);
        Assert.Equal(["write"], rig.Vm.Results.Outcomes.Where(o => o.IsOn).Select(o => o.Name).ToArray());
    }
}

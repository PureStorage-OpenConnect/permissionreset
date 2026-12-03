using System.Collections.ObjectModel;
using System.IO;
using System.Text;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using PermissionReset.Smb.Gui.Services;

namespace PermissionReset.Smb.Gui.ViewModels;

// One checkbox of the results filter: an outcome, its plain name and how many records have it.
public sealed partial class OutcomeFilter(string name, string label, long count, bool on, Action changed) : ObservableObject
{
    public string Name { get; } = name;
    public string Label { get; } = label;
    public long Count { get; } = count;
    public string Text => $"{Label} ({Count:N0})";
    [ObservableProperty] bool isOn = on;
    partial void OnIsOnChanged(bool value) => changed();
}

// What the detail panel shows for the selected record. The remove/keep/add lists are the CLI's
// `dacl_change` and nothing more: this class never compares two ACLs.
public sealed record ResultDetail(string Title, string FormLine, string DifferenceLine, string ProtectedLine, bool HasChange,
    IReadOnlyList<string> Remove, IReadOnlyList<string> Keep, IReadOnlyList<string> Add, string Raw);

// ResultsViewModel is the Results view (G-1.1, Next 4): every record of a run's records file (not a
// tail), a path filter, one checkbox per outcome, sort by result or path, group by folder, a detail
// panel from the CLI's own `dacl_change`, and CSV export. It only reads the file the CLI wrote.
public sealed partial class ResultsViewModel : ObservableObject
{
    // Worst first, so a sort by result puts what needs attention at the top.
    static readonly string[] Order = ["error", "write", "written", "stopped", "follows", "keep", "ok", "excluded", "reparse"];

    static readonly (string Name, string Label)[] Names =
    [
        ("error", "Errors"), ("write", "Would write"), ("written", "Written"), ("stopped", "Stopped"), ("follows", "Follows a parent"),
        ("keep", "Kept as is"), ("ok", "Already right"), ("excluded", "Skipped"), ("reparse", "Not followed"),
    ];

    // The outcomes that are shown until the operator says otherwise: what needs a decision.
    static readonly HashSet<string> ShownAtFirst = ["error", "write", "written", "stopped"];

    List<ResultRecord> all = [];
    string? file;
    bool loading;

    public ObservableCollection<OutcomeFilter> Outcomes { get; } = [];

    [ObservableProperty] IReadOnlyList<ResultRecord> rows = [];
    [ObservableProperty] string pathFilter = "";
    [ObservableProperty] bool groupByFolder;
    [ObservableProperty] string sortBy = "result";
    [ObservableProperty] bool sortDescending;
    [ObservableProperty] ResultRecord? selected;
    [ObservableProperty] ResultDetail? detail;
    [ObservableProperty] string status = "";

    public int TotalRecords => all.Count;
    public bool HasRecords => all.Count > 0;
    public string RecordsPath => file ?? "";

    public ResultsViewModel()
    {
        ClearCommand = new RelayCommand(Clear);
    }

    public IRelayCommand ClearCommand { get; }

    partial void OnPathFilterChanged(string value) => Refresh();
    partial void OnGroupByFolderChanged(bool value) => Refresh();
    partial void OnSortByChanged(string value) => Refresh();
    partial void OnSortDescendingChanged(bool value) => Refresh();
    partial void OnSelectedChanged(ResultRecord? value) => Detail = value is null ? null : Describe(value);

    public void Clear()
    {
        all = []; file = null;
        Outcomes.Clear();
        Rows = [];
        Selected = null; Detail = null; Status = "";
        OnPropertyChanged(nameof(TotalRecords)); OnPropertyChanged(nameof(HasRecords)); OnPropertyChanged(nameof(RecordsPath));
    }

    // Load reads every record of the file. The outcomes that need a decision are checked first.
    public async Task LoadAsync(string recordsFile)
    {
        Status = "Reading the records…";
        var read = await Task.Run(() => ResultsFile.ReadAll(recordsFile).ToList());
        file = recordsFile;
        all = read;
        loading = true;
        Outcomes.Clear();
        var counts = read.GroupBy(r => r.Outcome).ToDictionary(g => g.Key, g => (long)g.Count());
        foreach (var (name, label) in Names)
            if (counts.TryGetValue(name, out var n)) Outcomes.Add(new OutcomeFilter(name, label, n, ShownAtFirst.Contains(name), Refresh));
        foreach (var (name, n) in counts.Where(c => !Names.Any(x => x.Name == c.Key)))       // an outcome a newer CLI adds
            Outcomes.Add(new OutcomeFilter(name, name, n, true, Refresh));
        loading = false;
        Status = "";
        OnPropertyChanged(nameof(TotalRecords)); OnPropertyChanged(nameof(HasRecords)); OnPropertyChanged(nameof(RecordsPath));
        Refresh();
    }

    // ShowOnly makes one outcome the whole filter: what a click on the Would write or Errors tile does.
    public void ShowOnly(string outcome)
    {
        loading = true;
        foreach (var o in Outcomes) o.IsOn = o.Name == outcome;
        PathFilter = "";
        loading = false;
        Refresh();
    }

    public void ShowAll()
    {
        loading = true;
        foreach (var o in Outcomes) o.IsOn = true;
        loading = false;
        Refresh();
    }

    // Sort by result or path; choosing the same one again flips the direction.
    public void Sort(string by)
    {
        if (SortBy == by) SortDescending = !SortDescending; else { SortBy = by; SortDescending = false; }
    }

    void Refresh()
    {
        if (loading) return;
        var on = Outcomes.Where(o => o.IsOn).Select(o => o.Name).ToHashSet();
        IEnumerable<ResultRecord> q = all.Where(r => on.Contains(r.Outcome));
        if (PathFilter.Trim().Length > 0)
        {
            var f = PathFilter.Trim();
            q = q.Where(r => r.Path.Contains(f, StringComparison.OrdinalIgnoreCase));
        }
        static int Rank(ResultRecord r) { var i = Array.IndexOf(Order, r.Outcome); return i < 0 ? Order.Length : i; }
        var cmp = StringComparer.OrdinalIgnoreCase;
        IOrderedEnumerable<ResultRecord> sorted;
        if (GroupByFolder)
            sorted = SortDescending ? q.OrderByDescending(r => r.Folder, cmp).ThenBy(r => Rank(r)).ThenBy(r => r.Name, cmp)
                                    : q.OrderBy(r => r.Folder, cmp).ThenBy(r => Rank(r)).ThenBy(r => r.Name, cmp);
        else if (SortBy == "path")
            sorted = SortDescending ? q.OrderByDescending(r => r.Path, cmp) : q.OrderBy(r => r.Path, cmp);
        else
            sorted = SortDescending ? q.OrderByDescending(Rank).ThenBy(r => r.Path, cmp) : q.OrderBy(Rank).ThenBy(r => r.Path, cmp);
        Rows = sorted.ToList();
        if (Selected is not null && !Rows.Contains(Selected)) Selected = null;
        OnPropertyChanged(nameof(Summary));
    }

    public string Summary => HasRecords ? $"{Rows.Count:N0} of {all.Count:N0} records shown" : "No records yet. Run a check first.";

    // ----- the detail of one record -----

    ResultDetail Describe(ResultRecord r)
    {
        var raw = file is null ? null : ResultsFile.ReadLine(file, r.Offset);
        var change = ResultsFile.ParseChange(raw);
        var title = $"{r.Name} · {Label(r.Outcome)}";
        var form = r.Form.Length == 0 ? "" : $"The rule wants the {r.Kind} to be: {r.Form}.";
        var diff = r.Detail.Length == 0 ? "" : $"First difference the check found: {r.Detail}";
        if (change is null)
            return new ResultDetail(title, form, diff, "", false, [], [], [], raw ?? "");
        string Line(ChangeEntry e) => $"{e.Ace}{(e.Inherited ? "  (inherited)" : "")}";
        var prot = change.ProtectedFrom == change.ProtectedTo
            ? $"Inheritance from the parent stays {(change.ProtectedTo ? "blocked" : "allowed")}."
            : change.ProtectedTo ? "Inheritance from the parent becomes blocked." : "Inheritance from the parent becomes allowed.";
        return new ResultDetail(title, form, diff, prot, true,
            change.Removed.Select(Line).ToList(), change.Kept.Select(Line).ToList(), change.Added.Select(Line).ToList(), raw ?? "");
    }

    public static string Label(string outcome) => Names.FirstOrDefault(n => n.Name == outcome).Label ?? outcome;

    // ----- export -----

    // The rows as they are filtered and sorted, as CSV. A cell that a spreadsheet would read as a
    // formula (it starts with =, +, - or @) gets a leading apostrophe, so a hostile file name cannot run.
    public string ToCsv()
    {
        var sb = new StringBuilder();
        sb.AppendLine("result,path,kind,rule,wanted form,detail");
        foreach (var r in Rows)
            sb.AppendLine(string.Join(',', new[] { Label(r.Outcome), r.Path, r.Kind, r.Rule, r.Form, r.Detail }.Select(Cell)));
        return sb.ToString();
    }

    internal static string Cell(string s)
    {
        if (s.Length > 0 && s[0] is '=' or '+' or '-' or '@' or '\t' or '\r') s = "'" + s;
        return s.IndexOfAny([',', '"', '\n', '\r']) >= 0 ? "\"" + s.Replace("\"", "\"\"") + "\"" : s;
    }

    public async Task ExportCsvAsync(string path)
    {
        await File.WriteAllTextAsync(path, ToCsv(), new UTF8Encoding(true));
        Status = $"Exported {Rows.Count:N0} records to {path}";
    }
}

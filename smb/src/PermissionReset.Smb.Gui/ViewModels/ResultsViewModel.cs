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
// One line of the detail panel: a tag (Remove, Keep, Add) and the entry (7.9.5).
public sealed record ChangeRow(string Tag, string Text);

public sealed record ResultDetail(string Title, string FormLine, string DifferenceLine, string ProtectedLine, bool HasChange,
    IReadOnlyList<string> Remove, IReadOnlyList<string> Keep, IReadOnlyList<string> Add, string Raw, AuditPart? Audit = null)
{
    // Two columns, DACL and Audit (SACL), on a schema 3 record; one column otherwise (plan 7.8, 4).
    public bool HasAudit => Audit is not null;
    public IReadOnlyList<ChangeRow> Rows => ToRows(Remove, Keep, Add);
    public static IReadOnlyList<ChangeRow> ToRows(IReadOnlyList<string> remove, IReadOnlyList<string> keep, IReadOnlyList<string> add) =>
        [.. remove.Select(t => new ChangeRow("Remove", t)), .. keep.Select(t => new ChangeRow("Keep", t)), .. add.Select(t => new ChangeRow("Add", t))];
}

// The audit column of a schema 3 record: the CLI's `sacl_change`, said in plain words. HasChange is false
// when the record carries no sacl_change (an older CLI, or an audit part that does not change).
public sealed record AuditPart(string OutcomeLine, string ProtectedLine, bool HasChange,
    IReadOnlyList<string> Remove, IReadOnlyList<string> Keep, IReadOnlyList<string> Add)
{
    public IReadOnlyList<ChangeRow> Rows => ResultDetail.ToRows(Remove, Keep, Add);
}

// One choice of the Part filter: which part of a record would change.
public sealed record PartChoice(string Key, string Label);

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
    // Part filter (plan 7.8, 4): which part of a schema 3 record would change. "any" is no filter.
    [ObservableProperty] string partFilter = "any";

    public static IReadOnlyList<PartChoice> Parts { get; } =
        [new("any", "Any part"), new("dacl", "Access entries (DACL) only"), new("audit", "Audit entries (SACL) only"), new("both", "Both")];

    // A schema 3 run has per-part verdicts on its records; a DACL-only run is unchanged.
    public bool IsSaclRun => all.Any(r => r.IsSacl);

    public IReadOnlyList<PartChoice> PartChoices => Parts;

    // Names a SID for the detail panel (well-known accounts are named without it). Null: the SID is shown.
    public Func<string, string?>? NameOf { get; set; }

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
    partial void OnPartFilterChanged(string value) => Refresh();
    partial void OnSortByChanged(string value) => Refresh();
    partial void OnSortDescendingChanged(bool value) => Refresh();
    partial void OnSelectedChanged(ResultRecord? value) => Detail = value is null ? null : Describe(value);

    public void Clear()
    {
        all = []; file = null;
        Outcomes.Clear();
        Rows = [];
        Selected = null; Detail = null; Status = ""; PartFilter = "any";
        OnPropertyChanged(nameof(TotalRecords)); OnPropertyChanged(nameof(HasRecords)); OnPropertyChanged(nameof(RecordsPath)); OnPropertyChanged(nameof(IsSaclRun));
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
        PartFilter = "any";
        OnPropertyChanged(nameof(TotalRecords)); OnPropertyChanged(nameof(HasRecords)); OnPropertyChanged(nameof(RecordsPath)); OnPropertyChanged(nameof(IsSaclRun));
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
        q = PartFilter switch
        {
            "dacl" => q.Where(r => r.DaclChanges && !r.SaclChanges),
            "audit" => q.Where(r => r.SaclChanges && !r.DaclChanges),
            "both" => q.Where(r => r.DaclChanges && r.SaclChanges),
            _ => q,
        };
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
        var audit = r.IsSacl ? DescribeAudit(r, ResultsFile.ParseChange(raw, "sacl_change")) : null;
        if (change is null)
            return new ResultDetail(title, form, diff, "", false, [], [], [], raw ?? "", audit);
        // Read, Modify, Full control (or the rights by name), never the CLI's SDDL; the raw record stays below.
        string Line(ChangeEntry e) => AuditText.Describe(e, r.IsDir, NameOf);
        return new ResultDetail(title, form, diff, ProtectedText(change, "Inheritance from the parent"), true,
            change.Removed.Select(Line).ToList(), change.Kept.Select(Line).ToList(), change.Added.Select(Line).ToList(), raw ?? "", audit);
    }

    static string ProtectedText(DaclChange change, string what) => change.ProtectedFrom == change.ProtectedTo
        ? $"{what} stays {(change.ProtectedTo ? "blocked" : "allowed")}."
        : change.ProtectedTo ? $"{what} becomes blocked." : $"{what} becomes allowed.";

    // The audit column: the CLI's sacl_change in the words of the inspector (AuditText), never a bare SDDL.
    AuditPart DescribeAudit(ResultRecord r, DaclChange? change)
    {
        var outcome = $"The audit part is: {Label(r.SaclOutcome)}.";
        if (change is null) return new AuditPart(outcome, "", false, [], [], []);
        string Line(ChangeEntry e) => AuditText.Describe(e, r.IsDir, NameOf);
        return new AuditPart(outcome, ProtectedText(change, "Inheritance of audit entries from the parent"), true,
            change.Removed.Select(Line).ToList(), change.Kept.Select(Line).ToList(), change.Added.Select(Line).ToList());
    }

    public static string Label(string outcome) => Names.FirstOrDefault(n => n.Name == outcome).Label ?? outcome;

    // ----- export -----

    // The rows as they are filtered and sorted, as CSV. A cell that a spreadsheet would read as a
    // formula (it starts with =, +, - or @) gets a leading apostrophe, so a hostile file name cannot run.
    public string ToCsv()
    {
        var sb = new StringBuilder();
        // A schema 3 run gains the audit part's outcome and its planned change; a DACL-only run is unchanged.
        var sacl = IsSaclRun;
        sb.AppendLine(sacl ? "result,path,kind,rule,expected state,detail,sacl outcome,sacl change" : "result,path,kind,rule,expected state,detail");
        foreach (var r in Rows)
        {
            var cells = new List<string> { Label(r.Outcome), r.Path, r.Kind, r.Rule, r.Form, r.Detail };
            if (sacl) { cells.Add(r.SaclOutcome.Length == 0 ? "" : Label(r.SaclOutcome)); cells.Add(SaclChangeCell(r)); }
            sb.AppendLine(string.Join(',', cells.Select(Cell)));
        }
        return sb.ToString();
    }

    // The sacl_change of one record as one cell: `add AU;...` entries and the protected flag, as the CLI wrote them.
    string SaclChangeCell(ResultRecord r)
    {
        if (!r.IsSacl || file is null) return "";
        if (ResultsFile.ParseChange(ResultsFile.ReadLine(file, r.Offset), "sacl_change") is not { } c) return "";
        var parts = c.Entries.Where(e => e.Op != "keep").Select(e => $"{e.Op} {e.Ace}").ToList();
        if (c.ProtectedFrom != c.ProtectedTo) parts.Add($"protected {(c.ProtectedFrom ? "yes" : "no")} to {(c.ProtectedTo ? "yes" : "no")}");
        return string.Join("; ", parts);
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

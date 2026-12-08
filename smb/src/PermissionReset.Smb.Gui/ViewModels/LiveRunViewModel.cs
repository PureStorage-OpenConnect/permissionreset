using System.IO;
using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Globalization;
using CommunityToolkit.Mvvm.ComponentModel;
using PermissionReset.Smb.Gui.Services;

namespace PermissionReset.Smb.Gui.ViewModels;

public sealed partial class OutcomeTile(string name, string label, bool alwaysShown) : ObservableObject
{
    // The CLI's outcome name (the tile's identity) and the plain name the screen shows.
    public string Name { get; } = name;
    public string Label { get; } = label;
    public bool AlwaysShown { get; } = alwaysShown;

    [ObservableProperty] long count;
    [ObservableProperty] bool visible = alwaysShown;

    partial void OnCountChanged(long value) => Visible = AlwaysShown || value > 0;
}

// LiveRunViewModel is what the right pane shows while a step runs: counts, rate, the tail of the
// records file and of the child's log. It only reads files the child writes (status.json,
// records.jsonl, the log the shell opened for it); it never holds a pipe. A check with a state dir
// has a status.json. An apply has none, so its tally is counted from its records and labelled as
// such: after a resume an object in an incomplete directory is recorded twice (README, check), so
// the final numbers are the CLI's own summary in the log.
public sealed partial class LiveRunViewModel : ObservableObject
{
    public const int MaxRows = 500;
    const int RingSize = 5000;
    const int MaxLogLines = 300;
    const int MaxBytesPerPoll = 4 * 1024 * 1024;

    static readonly string[] WriteAndError = ["write", "written", "error", "stopped"];
    // Outcome names are the CLI's (Outcome enum, snake_case). Written and stopped appear only once
    // they happen; the rest are always on screen so a zero is visible as a zero.
    static readonly (string Name, string Label, bool Always)[] TileOrder =
        [("ok", "Already right", true), ("write", "Would write", true), ("follows", "Follows a parent", true),
         ("written", "Written", false), ("stopped", "Stopped", false), ("keep", "Kept as is", true),
         ("excluded", "Skipped", true), ("reparse", "Not followed", true), ("error", "Errors", true)];

    readonly Queue<RecordRow> ring = new();
    readonly Queue<string> logLines = new();
    readonly Dictionary<string, long> tally = new();
    readonly SemaphoreSlim pollGate = new(1, 1);
    readonly Stopwatch clock = new();
    FileTail? recordsTail, logTail;
    string? stateDir;
    long recordCount;

    // The time since Begin; a test replaces it to make the rate exact.
    internal Func<TimeSpan>? Now { get; set; }

    public LiveRunViewModel()
    {
        foreach (var (name, label, always) in TileOrder) Tiles.Add(new OutcomeTile(name, label, always));
    }

    public ObservableCollection<RecordRow> Rows { get; } = [];
    public ObservableCollection<OutcomeTile> Tiles { get; } = [];

    [ObservableProperty] bool onlyWriteAndError = true;
    [ObservableProperty] string logText = "";
    [ObservableProperty] long objects;
    [ObservableProperty] long ratePerSec;
    [ObservableProperty] string nowIn = "";
    [ObservableProperty] string elapsed = "";
    // Progress is a fraction only when the CLI gave previous_total; otherwise it is null and the
    // bar is indeterminate. The console never invents a total.
    [ObservableProperty] double? progress;
    [ObservableProperty] string progressText = "";
    [ObservableProperty] string tallySource = "";

    partial void OnOnlyWriteAndErrorChanged(bool value) => Rebuild();

    public void Begin(string? stateDir, string? recordsPath, string? logPath)
    {
        this.stateDir = stateDir;
        // A state dir keeps the run's records beside its status.
        recordsPath ??= stateDir is null ? null : Path.Combine(stateDir, "records.jsonl");
        recordsTail = recordsPath is null ? null : new FileTail(recordsPath);
        logTail = logPath is null ? null : new FileTail(logPath);
        ring.Clear();
        logLines.Clear();
        tally.Clear();
        recordCount = 0;
        Rows.Clear();
        LogText = "";
        Objects = 0;
        RatePerSec = 0;
        NowIn = "";
        Progress = null;
        ProgressText = "";
        TallySource = stateDir is not null ? "" : recordsPath is not null ? "live tally counted from the records; the CLI's summary in the log is final" : "";
        foreach (var t in Tiles) t.Count = 0;
        clock.Restart();
        Elapsed = "0:00";
    }

    public void End() => clock.Stop();

    sealed record Polled(RunStatus? Status, List<RecordRow> Rows, int RecordLines, List<string> Log);

    // final is the poll after the process has exited: a last line the child never ended with a
    // newline is shown, as the log of a finished step should be complete.
    public async Task PollAsync(bool final = false)
    {
        await pollGate.WaitAsync();
        try
        {
            // File reads and JSON parsing run off the caller's thread, so a large records file
            // cannot make the window stutter.
            var polled = await Task.Run(() =>
            {
                var st = stateDir is null ? null : RunStatus.Read(stateDir);
                var rows = new List<RecordRow>();
                var lines = (recordsTail?.ReadLines(MaxBytesPerPoll, out _) ?? []).ToList();
                if (final && recordsTail?.TakePending() is { } torn) lines.Add(torn);
                foreach (var l in lines) if (RecordRow.Parse(l) is { } r) rows.Add(r);
                var log = (logTail?.ReadLines(256 * 1024, out _) ?? []).ToList();
                if (final && logTail?.TakePending() is { } last) log.Add(last);
                return new Polled(st, rows, lines.Count, log);
            });
            Apply(polled);
        }
        finally { pollGate.Release(); }
    }

    void Apply(Polled p)
    {
        Elapsed = FormatElapsed(clock.Elapsed);

        foreach (var r in p.Rows)
        {
            recordCount++;
            tally[r.Outcome] = tally.GetValueOrDefault(r.Outcome) + 1;
            ring.Enqueue(r);
            if (ring.Count > RingSize) ring.Dequeue();
        }
        AppendRows(p.Rows);

        if (p.Log.Count > 0)
        {
            foreach (var l in p.Log) logLines.Enqueue(l);
            while (logLines.Count > MaxLogLines) logLines.Dequeue();
            LogText = string.Join(Environment.NewLine, logLines);
        }

        if (p.Status is { } s)
        {
            Objects = s.Objects;
            RatePerSec = s.RatePerSec;
            foreach (var t in Tiles) t.Count = s.Count(t.Name);
            if (s.Current.Count > 0) NowIn = s.Current[0];
            if (s.PreviousTotal is > 0)
            {
                Progress = Math.Min(1.0, (double)s.Objects / s.PreviousTotal.Value);
                ProgressText = string.Create(CultureInfo.InvariantCulture,
                    $"{Progress * 100:0}% · from the previous check of this plan on this target ({s.PreviousTotal.Value:N0} objects)");
            }
            else
            {
                Progress = null;
                ProgressText = "";
            }
        }
        else if (recordsTail is not null)
        {
            Objects = recordCount;
            // An apply writes no status.json, so there is no CLI rate: it is the records counted so far over the time
            // since the step began, the same objects-per-second the status file would carry.
            var secs = (Now ?? (() => clock.Elapsed))().TotalSeconds;
            RatePerSec = secs > 0 ? (long)Math.Round(recordCount / secs) : 0;
            foreach (var t in Tiles) t.Count = tally.GetValueOrDefault(t.Name);
            if (p.Rows.Count > 0) NowIn = p.Rows[^1].Path;
        }
    }

    bool Matches(RecordRow r) => !OnlyWriteAndError || Array.IndexOf(WriteAndError, r.Outcome) >= 0;

    void AppendRows(List<RecordRow> fresh)
    {
        var matching = fresh.Where(Matches).ToList();
        if (matching.Count == 0) return;
        if (matching.Count > MaxRows) matching = matching[^MaxRows..];
        var overflow = Rows.Count + matching.Count - MaxRows;
        for (var i = 0; i < overflow; i++) Rows.RemoveAt(0);
        foreach (var r in matching) Rows.Add(r);
    }

    void Rebuild()
    {
        Rows.Clear();
        foreach (var r in ring.Where(Matches).TakeLast(MaxRows)) Rows.Add(r);
    }

    public static string FormatElapsed(TimeSpan t) =>
        t.TotalHours >= 1 ? string.Create(CultureInfo.InvariantCulture, $"{(int)t.TotalHours}:{t.Minutes:00}:{t.Seconds:00}")
                          : string.Create(CultureInfo.InvariantCulture, $"{t.Minutes}:{t.Seconds:00}");
}

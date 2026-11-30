using System.Text.Json;
using PermissionReset.Smb.Core;
using static PermissionReset.Smb.Tests.CheckerTests;

namespace PermissionReset.Smb.Tests;

// The record file behind check and apply (src/PermissionReset.Smb/RecordWriter.cs), through the
// CLI: every object exactly once under many workers, the record file matching the old stdout, the
// defaults (state dir, checkpoint, timestamped is covered by the parse-level tests), the
// status-tick durable flush, a stop mid-walk still draining, the record-failure stop, the usage
// errors, and byte-identity of --records - with one WriteLine per line.
public sealed class StdoutWriterCliTests : IDisposable
{
    readonly List<string> _planFiles = [];
    readonly List<string> _dirs = [];

    string PlanFile(Plan p)
    {
        var f = Path.Combine(Path.GetTempPath(), $"smbplan-{Guid.NewGuid():N}.json");
        _planFiles.Add(f);
        File.WriteAllText(f, JsonSerializer.Serialize(p));
        return f;
    }

    public void Dispose()
    {
        foreach (var f in _planFiles) File.Delete(f);
        foreach (var d in _dirs)
            try { Directory.Delete(d, recursive: true); } catch (IOException) { }
    }

    string FreshDir()
    {
        var d = Path.Combine(Path.GetTempPath(), $"smbstate-{Guid.NewGuid():N}");
        _dirs.Add(d);
        return d;
    }

    // FlatTree is dirs directories of filesPer files each, all right: 1 + dirs * (1 + filesPer)
    // objects, every outcome ok.
    static FakeTree FlatTree(int dirs, int filesPer)
    {
        var objs = new Dictionary<string, Obj> { [""] = new(true, DirWant, true) };
        for (int d = 0; d < dirs; d++)
        {
            objs[$"d{d}"] = new(true, DirInherited, false);
            for (int f = 0; f < filesPer; f++) objs[$"d{d}/f{f}"] = new(false, FileInherited, false);
        }
        return new FakeTree(objs);
    }

    static CheckDeps Deps(FakeTree tree, CancellationToken stop = default, Func<string, bool, Stream>? openRecords = null) =>
        new(_ => { }, _ => tree, _ => null,
            Stop: stop, OpenRecords: openRecords,
            Identity: () => @"TESTDOMAIN\testuser", Elevated: () => false);

    static CancellationTokenSource StopAfterReads(FakeTree tree, int stopAfter)
    {
        var cts = new CancellationTokenSource();
        if (stopAfter <= 0) { cts.Cancel(); return cts; }
        long reads = 0;
        tree.BeforeRead = _ => { if (Interlocked.Increment(ref reads) == stopAfter) cts.Cancel(); };
        return cts;
    }

    // Root is deliberately not "R": PreviousCompletedTotal scans a state dir's siblings (the
    // shared temp root) for a completed run with the same root and plan, and RunControlCliTests
    // runs in parallel on root "R" — this class must not be its matching sibling.
    const string Root = "SW-ROOT";

    static string[] Lines(string text) =>
        text.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    static string[] RecordLines(string path) => File.ReadAllLines(path);

    static (int Code, string Out, string Err) RunCli(FakeTree tree, CheckDeps deps, params string[] args)
    {
        var o = new StringWriter();
        var e = new StringWriter();
        int code = Cli.Run(args, o, e, check: deps);
        return (code, o.ToString(), e.ToString());
    }

    // The old stdout, by construction: --records - writes exactly the lines the per-line stdout
    // used to carry, on the writer's TextWriter adapter.
    [Fact]
    public void StdoutDashBytesEqualOneWriteLinePerLine()
    {
        var plan = Usual;
        var referenceTree = FlatTree(12, 4);
        var emitted = new List<CheckRecord>();
        new Checker(plan, referenceTree, RuleSelector.RootName(Root), _ => null, new WalkOptions())
            .Run(r => emitted.Add(r), workers: 1);
        var expected = new StringWriter();
        foreach (var r in emitted)
            expected.WriteLine(JsonSerializer.Serialize(r with { Path = FullPath(Root, r.Path) }, Cli.Json));

        var tree = FlatTree(12, 4);
        var (code, o, e) = RunCli(tree, Deps(tree), ["check", "--workers", "1", "--records", "-", PlanFile(plan), Root]);
        Assert.True(code == 0, e);
        Assert.Equal(expected.ToString(), o);
    }

    // One worker: the record file is exactly the old stdout sequence. Sixteen workers: the same
    // records, every object exactly once, every line whole JSON, as a set.
    [Fact]
    public void ManyWorkersEveryObjectOnceAndRecordsMatchTheSingleWorkerRun()
    {
        const int dirs = 200, filesPer = 20;
        const int objects = 1 + dirs * (1 + filesPer);
        var plan = PlanFile(Usual);

        var reference = RunCli(FlatTree(dirs, filesPer), Deps(FlatTree(dirs, filesPer)),
            ["check", "--workers", "1", "--records", "-", plan, Root]);
        Assert.True(reference.Code == 0, reference.Err);
        var referenceLines = Lines(reference.Out);
        Assert.Equal(objects, referenceLines.Length);

        // --workers 1 to a record file: the exact same sequence.
        var oneTree = FlatTree(dirs, filesPer);
        var oneDir = FreshDir();
        Directory.CreateDirectory(oneDir);
        var onePath = Path.Combine(oneDir, "r.jsonl");
        var one = RunCli(oneTree, Deps(oneTree), ["check", "--workers", "1", "--records", onePath, plan, Root]);
        Assert.True(one.Code == 0, one.Err);
        Assert.Empty(Lines(one.Out));   // records left stdout for the file
        Assert.Equal(referenceLines, RecordLines(onePath));

        // --workers 16 to a state dir: the same records as a set, every object exactly once.
        var tree = FlatTree(dirs, filesPer);
        var dir = FreshDir();
        var many = RunCli(tree, Deps(tree), ["check", "--workers", "16", "--state-dir", dir, plan, Root]);
        Assert.True(many.Code == 0, many.Err);
        Assert.DoesNotContain("\"path\"", many.Out);   // nothing per-object on stdout
        var lines = RecordLines(Path.Combine(dir, "records.jsonl"));
        Assert.Equal(objects, lines.Length);
        var paths = new List<string>(lines.Length);
        foreach (var line in lines)
        {
            using var doc = JsonDocument.Parse(line);
            paths.Add(doc.RootElement.GetProperty("path").GetString()!);
        }
        Assert.Equal(objects, new HashSet<string>(paths, StringComparer.Ordinal).Count);
        Assert.Equal(new HashSet<string>(referenceLines, StringComparer.Ordinal),
            new HashSet<string>(lines, StringComparer.Ordinal));
        Assert.Equal(new HashSet<string>(referenceLines, StringComparer.Ordinal),
            new HashSet<string>(RecordLines(onePath), StringComparer.Ordinal));
    }

    [Fact]
    public void AStopMidWalkStillDrainsEveryEmittedRecord()
    {
        var tree = FlatTree(10, 5);   // 61 objects
        var cts = StopAfterReads(tree, 30);
        var dir = FreshDir();
        var plan = PlanFile(Usual);
        var (code, o, e) = RunCli(tree, Deps(tree, cts.Token), ["check", "--workers", "1", "--state-dir", dir, plan, Root]);
        Assert.Equal(3, code);
        Assert.DoesNotContain("\"path\"", o);
        var lines = RecordLines(Path.Combine(dir, "records.jsonl"));
        // Nothing stopped before the root: some records came out, and every one is whole JSON
        // (the run's end flushes even on a stop).
        Assert.NotEmpty(lines);
        foreach (var l in lines) { using var _ = JsonDocument.Parse(l); }
    }

    // The status tick makes the record file durable while the walk still runs: the first read
    // holds the walk until a flush (the writer's durable flush; on this non-FileStream seam, a
    // plain Flush) from the status timer is observed.
    [Fact]
    public async Task TheStatusTickFlushesTheRecordFileDuringTheWalk()
    {
        var tree = FlatTree(50, 10);
        var gate = new ManualResetEventSlim(false);
        int blocked = 0;
        tree.BeforeRead = _ =>
        {
            if (Interlocked.Exchange(ref blocked, 1) == 0) gate.Wait();
        };
        var sink = new RecordWriterTests.CountingStream();
        var dir = FreshDir();
        bool flushObserved = false;
        var releaser = Task.Run(async () =>
        {
            var deadline = DateTime.UtcNow + TimeSpan.FromSeconds(60);
            while (sink.FlushCount == 0 && DateTime.UtcNow < deadline)
                await Task.Delay(5);
            flushObserved = sink.FlushCount > 0;
            gate.Set();
        });
        try
        {
            var (code, _, err) = RunCli(tree, Deps(tree, openRecords: (_, append) =>
            {
                Assert.False(append);
                return sink;
            }), ["check", "--state-dir", dir, "--status-interval", "0.05", PlanFile(Usual), Root]);
            Assert.True(code == 0, err);
        }
        finally
        {
            gate.Set();
        }
        await releaser;
        Assert.True(flushObserved, "the status-tick flush must reach the record file while the walk is still running");
    }

    [Fact]
    public void ASinkFailureStopsTheRunWithTheCouldNotRecordPath()
    {
        var tree = FlatTree(50, 10);
        var dir = FreshDir();
        Directory.CreateDirectory(dir);
        var (code, _, err) = RunCli(tree, Deps(tree, openRecords: (_, _) => new RecordWriterTests.ThrowingStream()),
            ["check", "--workers", "4", "--records", Path.Combine(dir, "r.jsonl"), PlanFile(Usual), Root]);
        Assert.Equal(1, code);
        Assert.Contains("check: stopped: ", err);
        Assert.Contains("could not record", err);
        Assert.Contains("the pipe is broken", err);
        Assert.Contains("the check is incomplete", err);
    }

    // ---- defaults and usage errors ---------------------------------------------------------------

    [Fact]
    public void CheckWithStateDirWritesRecordsJsonlAndNothingPerObjectOnStdout()
    {
        var tree = FlatTree(4, 3);
        var dir = FreshDir();
        var (code, o, e) = RunCli(tree, Deps(tree), ["check", "--state-dir", dir, PlanFile(Usual), Root]);
        Assert.True(code == 0, e);
        Assert.DoesNotContain("\"path\"", o);
        Assert.Contains($"check: records: {Path.Combine(dir, "records.jsonl")}", e);
        var lines = RecordLines(Path.Combine(dir, "records.jsonl"));
        Assert.Equal(1 + 4 * (1 + 3), lines.Length);
    }

    [Fact]
    public void ApplyWithCheckpointWritesTheRecordsFileBesideItAndNothingPerObjectOnStdout()
    {
        var tree = FlatTree(4, 3);
        var dir = FreshDir();
        Directory.CreateDirectory(dir);
        var cp = Path.Combine(dir, "cp");
        var (code, o, e) = RunCli(tree, Deps(tree), ["apply", "--checkpoint", cp, PlanFile(Usual), Root]);
        Assert.True(code == 0, e);
        Assert.DoesNotContain("\"path\"", o);
        Assert.Contains($"apply: records: {cp}.records.jsonl", e);
        var lines = RecordLines(cp + ".records.jsonl");
        Assert.Equal(1 + 4 * (1 + 3), lines.Length);
        foreach (var l in lines) { using var _ = JsonDocument.Parse(l); }
    }

    [Fact]
    public void ApplyRecordsDashKeepsRecordsOnStdout()
    {
        var tree = FlatTree(4, 3);
        var (code, o, e) = RunCli(tree, Deps(tree), ["apply", "--records", "-", PlanFile(Usual), Root]);
        Assert.True(code == 0, e);
        Assert.Contains("apply: records: -", e);
        Assert.Equal(1 + 4 * (1 + 3), Lines(o).Count(l => l.Contains("\"path\"")));
    }

    [Fact]
    public void RecordsWithStateDirIsAUsageError()
    {
        var tree = FlatTree(2, 2);
        var plan = PlanFile(Usual);
        var dir = FreshDir();
        Assert.Equal(2, RunCli(tree, Deps(tree), ["check", "--state-dir", dir, "--records", Path.Combine(FreshDir(), "r.jsonl"), plan, Root]).Code);
        Assert.Equal(2, RunCli(tree, Deps(tree), ["check", "--state-dir", dir, "--records", "-", plan, Root]).Code);
        Assert.False(File.Exists(Path.Combine(dir, "records.jsonl")));
    }

    [Fact]
    public void AnExistingNonEmptyRecordFileIsRefusedWithoutResume()
    {
        var tree = FlatTree(2, 2);
        var plan = PlanFile(Usual);
        var dir = FreshDir();
        Directory.CreateDirectory(dir);

        // check --records PATH
        var path = Path.Combine(dir, "r.jsonl");
        File.WriteAllText(path, "{\"x\":1}\n");
        var (code, _, err) = RunCli(tree, Deps(tree), ["check", "--records", path, plan, Root]);
        Assert.Equal(2, code);
        Assert.Contains("--resume", err);
        Assert.Equal("{\"x\":1}\n", File.ReadAllText(path));   // untouched

        // apply --checkpoint CP: the default CP.records.jsonl
        var cp = Path.Combine(dir, "cp");
        File.WriteAllText(cp + ".records.jsonl", "{\"x\":1}\n");
        Assert.Equal(2, RunCli(tree, Deps(tree), ["apply", "--checkpoint", cp, plan, Root]).Code);

        // apply --records PATH --checkpoint CP2
        Assert.Equal(2, RunCli(tree, Deps(tree), ["apply", "--records", path, "--checkpoint", Path.Combine(dir, "cp2"), plan, Root]).Code);

        // An empty one is fine (it is truncated, not clobbered with anyone's data).
        var emptyPath = Path.Combine(dir, "empty.jsonl");
        File.WriteAllText(emptyPath, "");
        Assert.Equal(0, RunCli(tree, Deps(tree), ["check", "--records", emptyPath, plan, Root]).Code);
    }

    // FullPath is the CLI's own path naming, copied so the reference line builds the same way.
    static string FullPath(string root, string rel)
    {
        if (rel.Length == 0) return root;
        char sep = root.Contains('\\') ? '\\' : root.Contains('/') ? '/' : Path.DirectorySeparatorChar;
        var r = sep == '/' ? rel : rel.Replace('/', sep);
        return root.EndsWith('\\') || root.EndsWith('/') ? root + r : root + sep + r;
    }
}

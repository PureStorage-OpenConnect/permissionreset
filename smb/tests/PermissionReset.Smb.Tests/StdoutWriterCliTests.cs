using System.Text;
using System.Text.Json;
using PermissionReset.Smb.Core;
using static PermissionReset.Smb.Tests.CheckerTests;

namespace PermissionReset.Smb.Tests;

// The batched stdout writer behind check and apply (src/PermissionReset.Smb/RecordWriter.cs),
// through the CLI: every object exactly once under many workers, records.jsonl and stdout the
// same lines in the same order, the status-tick flush, a stop mid-walk still draining, the
// record-failure stop, and byte-identity with one WriteLine per line.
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

    static CheckDeps Deps(FakeTree tree, CancellationToken stop = default) =>
        new(_ => { }, _ => tree, _ => null,
            Stop: stop,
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

    [Fact]
    public void ManyWorkersEveryObjectOnceAndRecordsMatchStdoutInOrder()
    {
        const int dirs = 200, filesPer = 20;
        var tree = FlatTree(dirs, filesPer);
        var dir = FreshDir();
        var o = new StringWriter();
        var e = new StringWriter();
        var code = Cli.Run(["check", "--workers", "16", "--state-dir", dir, PlanFile(Usual), Root], o, e, check: Deps(tree));
        Assert.True(code == 0, e.ToString());

        var stdoutLines = Lines(o.ToString());
        var expectedObjects = 1 + dirs * (1 + filesPer);
        Assert.Equal(expectedObjects, stdoutLines.Length);
        // Every line is valid JSON carrying a path, and every object appears exactly once.
        var paths = new List<string>();
        foreach (var line in stdoutLines)
        {
            using var doc = JsonDocument.Parse(line);
            paths.Add(doc.RootElement.GetProperty("path").GetString()!);
        }
        Assert.Equal(expectedObjects, new HashSet<string>(paths, StringComparer.Ordinal).Count);
        Assert.Contains(Root, paths);
        for (int d = 0; d < dirs; d++)
        {
            Assert.Contains(FullPath(Root, $"d{d}"), paths);
            for (int f = 0; f < filesPer; f++) Assert.Contains(FullPath(Root, $"d{d}/f{f}"), paths);
        }
        // records.jsonl is exactly stdout, in the same order (plan 4.3).
        Assert.Equal(stdoutLines, File.ReadAllLines(Path.Combine(dir, "records.jsonl")));
    }

    [Fact]
    public void AStopMidWalkStillDrainsEveryEmittedRecord()
    {
        var tree = FlatTree(10, 5);   // 61 objects
        var cts = StopAfterReads(tree, 30);
        var dir = FreshDir();
        var o = new StringWriter();
        var e = new StringWriter();
        var code = Cli.Run(["check", "--workers", "1", "--state-dir", dir, PlanFile(Usual), Root], o, e, check: Deps(tree, cts.Token));
        Assert.Equal(3, code);
        var stdoutLines = Lines(o.ToString());
        // Nothing stopped before the root: some records came out, and every one of them reached
        // both stdout and records.jsonl (the run's end flushes even on a stop).
        Assert.NotEmpty(stdoutLines);
        Assert.Equal(stdoutLines, File.ReadAllLines(Path.Combine(dir, "records.jsonl")));
    }

    [Fact]
    public async Task TheStatusTickFlushesStdoutDuringTheWalk()
    {
        var tree = FlatTree(50, 10);
        var gate = new ManualResetEventSlim(false);
        int blocked = 0;
        tree.BeforeRead = _ =>
        {
            // The first read holds the walk until a flush from the status timer is observed.
            if (Interlocked.Exchange(ref blocked, 1) == 0) gate.Wait();
        };
        var sink = new RecordWriterTests.CountingWriter();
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
            var e = new StringWriter();
            var code = Cli.Run(["check", "--state-dir", dir, "--status-interval", "0.05", PlanFile(Usual), Root],
                sink, e, check: Deps(tree));
            Assert.True(code == 0, e.ToString());
        }
        finally
        {
            gate.Set();
        }
        await releaser;
        Assert.True(flushObserved, "the status-tick flush must reach stdout while the walk is still running");
    }

    [Fact]
    public void ASinkFailureStopsTheRunWithTheCouldNotRecordPath()
    {
        var tree = FlatTree(50, 10);
        var e = new StringWriter();
        var code = Cli.Run(["check", "--workers", "4", PlanFile(Usual), Root],
            new RecordWriterTests.ThrowingWriter(), e, check: Deps(tree));
        Assert.Equal(1, code);
        Assert.Contains("check: stopped: ", e.ToString());
        Assert.Contains("could not record", e.ToString());
        Assert.Contains("the pipe is broken", e.ToString());
        Assert.Contains("the check is incomplete", e.ToString());
    }

    [Fact]
    public void StdoutBytesEqualOneWriteLinePerLine()
    {
        // The reference: the records the Checker emits on the same tree with --workers 1, each
        // serialized the way the CLI's emit does and followed by the writer's NewLine. No
        // --state-dir here, so the run leaves nothing a sibling scan can see; Root is fine.
        const string root = Root;
        var plan = Usual;
        var referenceTree = FlatTree(12, 4);
        var emitted = new List<CheckRecord>();
        new Checker(plan, referenceTree, RuleSelector.RootName(root), _ => null, new WalkOptions())
            .Run(r => emitted.Add(r), workers: 1);
        var expected = new StringWriter();
        foreach (var r in emitted)
            expected.WriteLine(JsonSerializer.Serialize(r with { Path = FullPath(root, r.Path) }, Cli.Json));

        var tree = FlatTree(12, 4);
        var o = new StringWriter();
        var e = new StringWriter();
        var code = Cli.Run(["check", "--workers", "1", PlanFile(plan), root], o, e, check: Deps(tree));
        Assert.True(code == 0, e.ToString());
        Assert.Equal(expected.ToString(), o.ToString());
    }

    // FullPath is the CLI's own path naming, copied so the reference line builds the same way
    // (root "R": "R", "R/d0", "R/d0/f0").
    static string FullPath(string root, string rel)
    {
        if (rel.Length == 0) return root;
        char sep = root.Contains('\\') ? '\\' : root.Contains('/') ? '/' : Path.DirectorySeparatorChar;
        var r = sep == '/' ? rel : rel.Replace('/', sep);
        return root.EndsWith('\\') || root.EndsWith('/') ? root + r : root + sep + r;
    }
}

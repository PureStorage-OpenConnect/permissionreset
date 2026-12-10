using System.Text;
using System.Text.Json;
using PermissionReset.Smb.Core;
using static PermissionReset.Smb.Tests.CheckerTests;

namespace PermissionReset.Smb.Tests;

// The records-before-checkpoint invariant, the hard-kill scenario it was written for: a process
// frozen mid-write of the record file must never find a checkpoint entry on disk whose records
// are not yet durable in the record file. The freeze is a KillStream that blocks the record
// stream's K-th Write; whatever the checkpoint file holds at that moment is the crash state, and
// the bytes the last durable flush covered are what the crash would keep. For every directory the
// frozen checkpoint says is complete, the record of every object under it must sit inside those
// durable bytes.
//
// The writer runs with a shrunken queue and byte batch (the Writer/OpenRecords seams), so a few
// thousand objects produce hundreds of stream writes and dozens of marker flushes. The same
// assertion with the After-wrapping removed (checkpoint lines written directly) fails: the
// checkpoint races ahead of the record file's durable bytes.
public sealed class RecordDurabilityTests : IDisposable
{
    readonly List<string> _planFiles = [];
    readonly List<string> _dirs = [];

    const string Root = "K-ROOT";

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
        Directory.CreateDirectory(d);
        return d;
    }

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

    // KillStream wraps the record file's FileStream. Everything but the test's own reads happens
    // on the writer's consumer thread, plain fields are safe. It blocks the first Write from the
    // blockAt-th on at which checkpointReady reports a checkpoint the freeze can test (an empty
    // checkpoint would make the assertion vacuous), until released: the freeze moment of a hard
    // kill. At the freeze it pins the durable byte count (what the last durable flush covered).
    sealed class KillStream(Stream inner, int blockAt, ManualResetEventSlim release, Func<bool> checkpointReady) : Stream
    {
        int writes, gateEvals;
        public int Writes => writes;
        public int GateEvals => gateEvals;
        long written, durable;
        bool triggered;
        public readonly ManualResetEventSlim FrozeAt = new(false);
        public long DurableSnapshot { get; private set; }

        public override void Write(byte[] buffer, int offset, int count)
        {
            if (!triggered && ++writes >= blockAt && (++gateEvals, checkpointReady()).Item2)
            {
                triggered = true;
                DurableSnapshot = durable;
                FrozeAt.Set();
                release.Wait();
            }
            inner.Write(buffer, offset, count);
            written += count;
        }

        public override void Flush()
        {
            inner.Flush();   // the writer's durable flush on this non-FileStream
            durable = written;
        }

        public override bool CanRead => false;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
    }

    static CheckDeps Deps(FakeTree tree, Func<Stream> wrap) =>
        new(_ => { }, _ => tree, _ => null,
            OpenRecords: (_, _) => wrap(),
            Writer: s => new RecordWriter(s, capacity: 512, batchBytes: 4096),
            Identity: () => @"TESTDOMAIN\testuser", Elevated: () => false);

    static string ReadShared(string path)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        using var sr = new StreamReader(fs);
        return sr.ReadToEnd();
    }

    static (int Code, string Err) Run(FakeTree tree, CheckDeps deps, params string[] args)
    {
        var e = new StringWriter();
        int code = Cli.Run(args, new StringWriter(), e, check: deps);
        return (code, e.ToString());
    }

    // A frozen checkpoint file read can catch its writer mid-line; a line that does not parse is
    // the torn tail, and a checkpoint never counts it (the resume would drop it too).
    static string? ParseJsonStringOrNull(string line)
    {
        try { return JsonSerializer.Deserialize<string>(line); }
        catch (JsonException) { return null; }
    }

    static string? ParseCheckpointDirOrNull(string line)
    {
        try
        {
            using var doc = JsonDocument.Parse(line);
            return doc.RootElement.TryGetProperty("dir", out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
        }
        catch (JsonException) { return null; }
    }

    static string ParentOf(string rel) => rel.Contains('/') ? rel[..rel.LastIndexOf('/')] : "";

    // The relative path a record line names: "K-ROOT" is "", anything below is "a/b/c".
    static string RelOf(string line)
    {
        using var doc = JsonDocument.Parse(line);
        var path = doc.RootElement.GetProperty("path").GetString()!;
        if (path == Root) return "";
        return path.StartsWith(Root, StringComparison.Ordinal) ? path[(Root.Length + 1)..].Replace('\\', '/') : path;
    }

    // InvariantCheck: every directory the frozen checkpoint said complete has the record of every
    // object under it inside the durable-bytes prefix of the final record file.
    // subtree: check's checkpoint line says a whole subtree is complete. Apply's done line says less: the
    // directory's own record and the records of its direct entries (Checker.Run: Done follows the entry
    // loop, and a subdirectory's contents are its own done lines). The root's line covers the root and its
    // immediate entries, not the tree; reading it as the whole tree made this test fail whenever the freeze
    // caught the root's line alone in the checkpoint.
    static void InvariantCheck(IReadOnlyList<string> doneDirs, string finalRecords, long durableBytes, string what, bool subtree)
    {
        var durablePrefix = Encoding.UTF8.GetString(Encoding.UTF8.GetBytes(finalRecords).AsSpan(0, (int)durableBytes));
        var durableLines = durablePrefix.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .ToHashSet(StringComparer.Ordinal);
        var finalLines = finalRecords.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        var missing = new List<string>();
        foreach (var d in doneDirs)
            foreach (var l in finalLines)
            {
                var rel = RelOf(l);
                var covered = subtree
                    ? rel == d || d.Length == 0 || rel.StartsWith(d + "/", StringComparison.Ordinal)
                    : rel == d || ParentOf(rel) == d;
                if (covered && !durableLines.Contains(l))
                    missing.Add($"{d}: {l}");
            }
        Assert.True(missing.Count == 0,
            $"{what}: checkpoint entries cover objects whose records were not durable at the freeze:\n{string.Join('\n', missing.Take(5))}");
    }

    [Theory]
    [InlineData(1)]
    [InlineData(3)]
    [InlineData(10)]
    public async Task ApplyCheckpointNeverLeadsTheDurableRecords(int blockAt)
    {
        var tree = FlatTree(1000, 2);   // 3,001 objects, ~1,000 checkpoint done lines
        var dir = FreshDir();
        var cp = Path.Combine(dir, "cp");
        var release = new ManualResetEventSlim(false);
        KillStream? kill = null;
        // Freeze at write #blockAt once the checkpoint holds its first done line (the header is
        // line 1), so the snapshot has something to prove.
        bool CheckpointReady()
        {
            try { return File.Exists(cp) && ReadShared(cp).Split('\n', StringSplitOptions.RemoveEmptyEntries).Length > 1; }
            catch (IOException) { return false; }
        }
        var deps = Deps(tree, () => kill = new KillStream(
            new FileStream(Path.Combine(dir, "r.jsonl"), FileMode.CreateNew, FileAccess.Write, FileShare.Read, 4096), blockAt, release, CheckpointReady));
        var plan = PlanFile(Usual);

        var run = Task.Run(() => Run(tree, deps, ["apply", "--workers", "8", "--checkpoint", cp, "--records", Path.Combine(dir, "r.jsonl"), plan, Root]));
        var deadline = DateTime.UtcNow + TimeSpan.FromSeconds(60);
        while (kill is null || !kill.FrozeAt.IsSet)
        {
            Assert.True(DateTime.UtcNow < deadline, "the record writer never reached the blocked write");
            Thread.Sleep(5);
        }

        // The crash state: the checkpoint as the frozen process left it. Done lines are written
        // straight from the markers; give stragglers a tick anyway. A torn last line (the freeze
        // can catch a flush mid-line) parses to nothing, the way resume treats it.
        Thread.Sleep(100);
        var doneDirs = ReadShared(cp).Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Where(l => l.StartsWith('"'))
            .Select(ParseJsonStringOrNull).Where(d => d is not null).Cast<string>().ToList();
        var durableAtFreeze = kill.DurableSnapshot;
        release.Set();
        var (code, err) = await run;
        Assert.True(code == 0, err);

        InvariantCheck(doneDirs, ReadShared(Path.Combine(dir, "r.jsonl")), durableAtFreeze, $"apply, write #{blockAt}", subtree: false);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(3)]
    [InlineData(10)]
    public async Task CheckCheckpointNeverLeadsTheDurableRecords(int blockAt)
    {
        var tree = FlatTree(1000, 2);
        var dir = FreshDir();
        var release = new ManualResetEventSlim(false);
        KillStream? kill = null;
        var cp = Path.Combine(dir, "checkpoint.jsonl");
        // Freeze at write #blockAt once a status tick has flushed a first completed-subtree line,
        // so the snapshot has something to prove. (~1 ms per read gives the 20 ms ticks room to
        // run mid-walk; at full speed the walk ends before the first tick.)
        bool CheckpointReady()
        {
            try { return File.Exists(cp) && ReadShared(cp).Contains("\"dir\":", StringComparison.Ordinal); }
            catch (IOException) { return false; }
        }
        tree.BeforeRead = _ => Thread.Sleep(1);
        var deps = Deps(tree, () => kill = new KillStream(
            new FileStream(Path.Combine(dir, "records.jsonl"), FileMode.CreateNew, FileAccess.Write, FileShare.Read, 4096), blockAt, release, CheckpointReady));
        var plan = PlanFile(Usual);

        var run = Task.Run(() => Run(tree, deps, ["check", "--workers", "8", "--state-dir", dir, "--status-interval", "0.02", plan, Root]));
        var deadline = DateTime.UtcNow + TimeSpan.FromSeconds(60);
        while (kill is null || !kill.FrozeAt.IsSet)
        {
            if (DateTime.UtcNow >= deadline)
            {
                var diag = run.IsCompleted ? (await run).ToString() : "still running";
                Assert.Fail($"the record writer never reached the blocked write; run: {diag}; " +
                    $"kill: {(kill is null ? "null" : $"writes {kill.Writes}, gate evals {kill.GateEvals}")}; " +
                    $"cp: {(File.Exists(cp) ? ReadShared(cp) : "missing")}");
            }
            Thread.Sleep(5);
        }

        // The crash state: the checkpoint as the frozen process left it.
        var checkpointText = ReadShared(cp);
        var doneDirs = checkpointText.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Where(l => l.Contains("\"dir\":", StringComparison.Ordinal))
            .Select(ParseCheckpointDirOrNull).Where(d => d is not null).Cast<string>().ToList();
        var durableAtFreeze = kill.DurableSnapshot;
        release.Set();
        var (code, err) = await run;
        Assert.True(code == 0, err);

        InvariantCheck(doneDirs, ReadShared(Path.Combine(dir, "records.jsonl")), durableAtFreeze, $"check, write #{blockAt}", subtree: true);
    }

    // ---- the torn record line a hard kill leaves behind -------------------------------------------

    static Dictionary<string, string> LastRecords(string text)
    {
        var m = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var line in text.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            using var doc = JsonDocument.Parse(line);
            m[doc.RootElement.GetProperty("path").GetString()!] = line;
        }
        return m;
    }

    [Fact]
    public void ApplyResumeCutsTheTornRecordTail()
    {
        var tree = FlatTree(4, 3);
        var dir = FreshDir();
        var cp = Path.Combine(dir, "cp");
        var cpBase = Path.Combine(dir, "cpbase");
        var plan = PlanFile(Usual);
        var deps = new CheckDeps(_ => { }, _ => tree, _ => null,
            Identity: () => @"TESTDOMAIN\testuser", Elevated: () => false);

        // The uninterrupted reference run, to its own checkpoint.
        var baseRun = Run(tree, deps, ["apply", "--checkpoint", cpBase, plan, Root]);
        Assert.True(baseRun.Code == 0, baseRun.Err);
        var baseline = File.ReadAllText(cpBase + ".records.jsonl");

        var first = Run(tree, deps, ["apply", "--checkpoint", cp, plan, Root]);
        Assert.True(first.Code == 0, first.Err);
        var recordPath = cp + ".records.jsonl";

        // The hard kill: the checkpoint's last done line never made it, and the record file's
        // last line was flushed torn.
        var cpLines = File.ReadAllLines(cp);
        File.WriteAllLines(cp, cpLines.Take(cpLines.Length - 1));
        using (var fs = new FileStream(recordPath, FileMode.Append, FileAccess.Write))
        {
            var half = Encoding.UTF8.GetBytes("{\"path\":\"" + Root + "/d0/f");
            fs.Write(half, 0, half.Length);
        }

        var resume = Run(tree, deps, ["apply", "--checkpoint", cp, "--resume", plan, Root]);
        Assert.True(resume.Code == 0, resume.Err);

        // Every line is whole JSON (the torn half was cut, the resume's first line was not glued
        // onto it) and the last record per path is the uninterrupted run's.
        var lines = File.ReadAllLines(recordPath);
        foreach (var l in lines) { using var _ = JsonDocument.Parse(l); }
        Assert.Equal(LastRecords(baseline), LastRecords(string.Join('\n', lines)));
    }
}

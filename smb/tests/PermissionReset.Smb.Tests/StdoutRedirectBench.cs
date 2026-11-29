using System.Text;
using System.Text.Json;
using PermissionReset.Smb.Core;

namespace PermissionReset.Smb.Tests;

// Wall-clock measure of the record-file path (the RecordWriter change) that replaced the
// per-object stdout: check --workers 16 --state-dir with the record stream injected by the
// OpenRecords seam, a wrapper over the real record file that counts Write calls and durable flush
// calls (Flush, the writer's durable flush on a non-FileStream), sleeping ~1 ms per durable flush
// and ~0.05 ms per Write — the measured Windows per-syscall costs on hardware. Not part of the
// suite: skipped unless PERMISSIONRESET_SMB_BENCH_RECORDS names a report file, to which each run
// appends one line. The point the numbers show: durable flushes scale with checkpoints and
// batches, not with objects. The old per-line stdout variant this is compared against runs from
// the pre-change worktrees (the OldConsoleBench copy).
public sealed class StdoutRedirectBench
{
    // SlowCountStream forwards to the real record file, counts Write calls and durable flush
    // calls, and charges ~0.05 ms per Write and ~1 ms per durable flush.
    public sealed class SlowCountStream(FileStream inner) : Stream
    {
        public long Writes, DurableFlushes;

        static void SleepMs(double ms)
        {
            var clock = System.Diagnostics.Stopwatch.StartNew();
            while (clock.Elapsed.TotalMilliseconds < ms) Thread.SpinWait(100);
        }

        public override void Write(byte[] buffer, int offset, int count)
        {
            inner.Write(buffer, offset, count);
            Writes++;
            SleepMs(0.05);
        }

        public override void Flush()
        {
            DurableFlushes++;
            SleepMs(1);
            inner.Flush(flushToDisk: true);
        }

        public override bool CanRead => false;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => inner.Length;
        public override long Position { get => inner.Position; set => inner.Position = value; }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
    }

    sealed class MeasureTree(byte[] rootDesc, byte[] dirDesc, byte[] fileDesc,
        Dictionary<string, IReadOnlyList<TreeEntry>> children, HashSet<string> dirs) : IWritableTree
    {
        public IReadOnlyList<TreeEntry> List(string rel) => children[rel];

        public TreeObject Read(string rel, bool withSacl) =>
            rel.Length == 0 ? new TreeObject(rootDesc, true, false)
                : dirs.Contains(rel) ? new TreeObject(dirDesc, true, false)
                : new TreeObject(fileDesc, false, false);

        public void Write(string rel, uint securityInformation, byte[] descriptor) => throw new IOException("check writes nothing");
        public void CreateDirectory(string rel) => throw new IOException("check writes nothing");
        public void CreateFile(string rel) => throw new IOException("check writes nothing");
        public void Delete(string rel, bool isDir) => throw new IOException("check writes nothing");
    }

    // Two directory levels of fan x fan, fan files in every directory, all right under the usual
    // plan. fan 38 is ~57k objects.
    static MeasureTree BigTree(int fan, out long objects)
    {
        byte[] u = DescriptorTests.SidBytes(5, 21, 1, 2, 3, 1001), a = DescriptorTests.SidBytes(5, 21, 1, 2, 3, 1002);
        const byte OICI = 0x03, ID = 0x10;
        const ushort SelfRelative = 0x8000, DaclPresent = 0x0004, DaclProtected = 0x1000;
        var rootDesc = DescriptorTests.Sd(SelfRelative | DaclPresent | DaclProtected, a, a, null,
            DescriptorTests.Acl(DescriptorTests.Ace(0, OICI, 0x1200a9, u), DescriptorTests.Ace(0, OICI, 0x1f01ff, a)));
        var dirDesc = DescriptorTests.Sd(SelfRelative | DaclPresent, a, a, null,
            DescriptorTests.Acl(DescriptorTests.Ace(0, (byte)(ID | OICI), 0x1200a9, u), DescriptorTests.Ace(0, (byte)(ID | OICI), 0x1f01ff, a)));
        var fileDesc = DescriptorTests.Sd(SelfRelative | DaclPresent, a, a, null,
            DescriptorTests.Acl(DescriptorTests.Ace(0, ID, 0x1200a9, u), DescriptorTests.Ace(0, ID, 0x1f01ff, a)));

        var children = new Dictionary<string, IReadOnlyList<TreeEntry>>(StringComparer.Ordinal);
        var dirs = new HashSet<string>(StringComparer.Ordinal);
        long files = 0;
        IReadOnlyList<TreeEntry> Listing(string rel, int subdirs)
        {
            var list = new List<TreeEntry>();
            for (int d = 0; d < subdirs; d++)
            {
                var child = rel.Length == 0 ? $"d{d:D2}" : $"{rel}/d{d:D2}";
                dirs.Add(child);
                list.Add(new TreeEntry($"d{d:D2}", true, false));
            }
            for (int f = 0; f < fan; f++)
            {
                list.Add(new TreeEntry($"f{f:D2}", false, false));
                files++;
            }
            return children[rel] = list;
        }
        Listing("", fan);
        for (int i = 0; i < fan; i++)
        {
            var l1 = $"d{i:D2}";
            Listing(l1, fan);
            for (int j = 0; j < fan; j++) Listing($"{l1}/d{j:D2}", 0);
        }
        objects = 1 + dirs.Count + files;
        return new MeasureTree(rootDesc, dirDesc, fileDesc, children, dirs);
    }

    [Fact]
    public void BenchRecordFile()
    {
        if (Environment.GetEnvironmentVariable("PERMISSIONRESET_SMB_BENCH_RECORDS") is not { Length: > 0 } report) return;
        var plan = Path.Combine(Path.GetTempPath(), $"smbplan-recordsbench-{Guid.NewGuid():N}.json");
        var dir = Path.Combine(Path.GetTempPath(), $"smbrecordsbench-{Guid.NewGuid():N}");
        try
        {
            File.WriteAllText(plan, JsonSerializer.Serialize(CheckerTests.Usual));
            var tree = BigTree(38, out long objects);
            SlowCountStream? sink = null;
            var deps = new CheckDeps(_ => { }, _ => tree, _ => null,
                OpenRecords: (_, _) => sink = new SlowCountStream(new FileStream(
                    Path.Combine(Directory.CreateDirectory(dir).FullName, "records.jsonl"),
                    FileMode.CreateNew, FileAccess.Write, FileShare.Read)),
                Identity: () => @"TESTDOMAIN\testuser", Elevated: () => false);

            var clock = System.Diagnostics.Stopwatch.StartNew();
            var code = Cli.Run(["check", "--workers", "16", "--state-dir", dir, plan, "R"], TextWriter.Null, TextWriter.Null, check: deps);
            var s = clock.Elapsed.TotalSeconds;
            Assert.Equal(0, code);
            Assert.NotNull(sink);

            var records = File.ReadLines(Path.Combine(dir, "records.jsonl")).Count();
            var doneLines = File.ReadLines(Path.Combine(dir, "checkpoint.jsonl")).Count();
            Assert.Equal(objects, records);
            File.AppendAllText(report,
                $"objects {objects:N0}, check --workers 16 --state-dir, record file (~0.05 ms/Write, ~1 ms/durable flush)\n" +
                $"wall {s:N2} s = {objects / s:N0} objects/s; records {records:N0}; " +
                $"stream Writes {sink.Writes:N0}; durable flushes {sink.DurableFlushes:N0}; checkpoint done lines {doneLines:N0}\n");
        }
        finally
        {
            File.Delete(plan);
            if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true);
        }
    }
}

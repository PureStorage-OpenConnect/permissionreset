using System.Text;
using System.Text.Json;
using PermissionReset.Smb.Core;

namespace PermissionReset.Smb.Tests;

// Wall-clock measure of the check walk's stdout path (the RecordWriter change) with stdout
// redirected to a file. Not part of the suite: skipped unless PERMISSIONRESET_SMB_BENCH_STDOUT
// names a report file. The sink mimics Console.Out redirected to a file — synchronized,
// AutoFlush — where one WriteLine per record costs one syscall per record. Check runs against a
// fast custom ITree (shared descriptor bytes, precomputed listings; FakeTree's children scan is
// quadratic at this size), --workers 16; the report is the best of 3 runs plus the output file's
// line count, which must equal the object count.
//
// A second gated test (PERMISSIONRESET_SMB_BENCH_STDOUT_SLOW) repeats the measure with a sink
// whose Flush costs ~1 ms — the measured Windows per-syscall cost on hardware — flushes after
// every Write/WriteLine (AutoFlush-equivalent) and is wrapped synchronized. Over the old per-line
// WriteLine code that is one ~1 ms flush per record; the RecordWriter batches, so it pays one
// slow flush per batch. The tree is ~19k objects so the old code still finishes promptly.
public sealed class StdoutRedirectBench
{
    // SlowFlushWriter charges ~1 ms per Flush and flushes after every write call, the way a
    // redirected AutoFlush stream flushes after every Write/WriteLine on Windows hardware.
    sealed class SlowFlushWriter(TextWriter inner) : TextWriter
    {
        public override Encoding Encoding => inner.Encoding;

        static void Millisecond()
        {
            var clock = System.Diagnostics.Stopwatch.StartNew();
            while (clock.Elapsed.TotalMilliseconds < 1) Thread.SpinWait(100);
        }

        public override void Flush()
        {
            Millisecond();
            inner.Flush();
        }

        public override void Write(char value) { inner.Write(value); Flush(); }
        public override void Write(string? value) { if (value is not null) inner.Write(value); Flush(); }
        public override void WriteLine(string? value) { inner.Write(value); inner.Write(NewLine); Flush(); }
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
    // plan. fan 62 is ~246k objects; fan 26 is ~19k (the slow-sink variant's tree).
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
    public void BenchStdoutRedirect()
    {
        // The sink Windows hardware showed Console.Out redirected to a file to be: synchronized,
        // AutoFlush, UTF-8.
        RunBench("PERMISSIONRESET_SMB_BENCH_STDOUT", 62, "synchronized, AutoFlush, UTF-8 no BOM",
            outFile => new FileStream(outFile, FileMode.Create, FileAccess.Write, FileShare.Read),
            fs => TextWriter.Synchronized(new StreamWriter(fs, new UTF8Encoding(false)) { AutoFlush = true }));
    }

    [Fact]
    public void BenchStdoutRedirectSlowFlush()
    {
        RunBench("PERMISSIONRESET_SMB_BENCH_STDOUT_SLOW", 26, "synchronized, flush after every write, ~1 ms per flush, UTF-8 no BOM",
            outFile => new FileStream(outFile, FileMode.Create, FileAccess.Write, FileShare.Read),
            fs => TextWriter.Synchronized(new SlowFlushWriter(new StreamWriter(fs, new UTF8Encoding(false)))));
    }

    // RunBench runs check --workers 16 against the fan-built tree three times over a freshly
    // wrapped sink and writes the report: objects, the three wall seconds, the best and its
    // objects/s, and the output file's line count, which must equal the object count.
    static void RunBench(string envVar, int fan, string sinkDescription,
        Func<string, Stream> openOut, Func<Stream, TextWriter> wrap)
    {
        if (Environment.GetEnvironmentVariable(envVar) is not { Length: > 0 } report) return;
        var plan = Path.Combine(Path.GetTempPath(), $"smbplan-stdoutbench-{Guid.NewGuid():N}.json");
        var outFile = Path.Combine(Path.GetTempPath(), $"smbstdoutbench-{Guid.NewGuid():N}.jsonl");
        try
        {
            File.WriteAllText(plan, JsonSerializer.Serialize(CheckerTests.Usual));
            var tree = BigTree(fan, out long objects);
            var deps = new CheckDeps(_ => { }, _ => tree, _ => null,
                Identity: () => @"TESTDOMAIN\testuser", Elevated: () => false);
            var best = double.MaxValue;
            var seconds = new List<double>();
            for (int i = 0; i < 3; i++)
            {
                var clock = System.Diagnostics.Stopwatch.StartNew();
                int code;
                using (var fs = openOut(outFile))
                {
                    var stdout = wrap(fs);
                    code = Cli.Run(["check", "--workers", "16", plan, "R"], stdout, TextWriter.Null, check: deps);
                    stdout.Flush();
                }
                var s = clock.Elapsed.TotalSeconds;
                Assert.Equal(0, code);
                var lines = File.ReadLines(outFile).Count();
                Assert.Equal(objects, lines);
                seconds.Add(s);
                if (s < best) best = s;
            }
            File.WriteAllText(report,
                $"objects {objects:N0}, check --workers 16, stdout redirected ({sinkDescription})\n" +
                $"runs (s): {string.Join(", ", seconds.Select(s => s.ToString("N2")))}\n" +
                $"best {best:N2} s = {objects / best:N0} objects/s; output lines {objects:N0} (must equal objects)\n");
        }
        finally
        {
            File.Delete(plan);
            File.Delete(outFile);
        }
    }
}

using System.Text;
using PermissionReset.Smb;

namespace PermissionReset.Smb.Tests;

// RecordWriter is the single-consumer batching writer in front of the CLI's stdout: producers
// (the walk's worker threads) enqueue lines, one consumer task writes batched chunks with one
// Flush per batch, byte-identical to one WriteLine per line.
public sealed class RecordWriterTests
{
    // CountingWriter captures everything written and counts its Flush calls, so tests can see
    // both the bytes and that Flush actually reached the underlying writer.
    public sealed class CountingWriter : TextWriter
    {
        readonly StringBuilder text = new();
        public int FlushCalls;
        public override Encoding Encoding => Encoding.UTF8;
        public override void Write(char value) => text.Append(value);
        public override void Write(string? value) { if (value is not null) text.Append(value); }
        public override void WriteLine(string? value) => text.Append(value).Append(NewLine);
        public override void Flush() => Interlocked.Increment(ref FlushCalls);
        public int FlushCount => Volatile.Read(ref FlushCalls);
        public string Text => text.ToString();
    }

    public sealed class ThrowingWriter : TextWriter
    {
        public override Encoding Encoding => Encoding.UTF8;
        public override void Write(char value) => throw new IOException("the pipe is broken");
        public override void Write(string? value) => throw new IOException("the pipe is broken");
        public override void Flush() { }
    }

    [Fact]
    public void SixteenProducersEveryLineOnceWholeAndInProducerOrder()
    {
        const int producers = 16, perProducer = 20_000;
        var sink = new StringWriter();
        using (var w = new RecordWriter(sink))
        {
            Parallel.For(0, producers, p =>
            {
                for (int i = 0; i < perProducer; i++) w.Write($"p{p:D2}-l{i:D5}");
            });
        }
        var lines = sink.ToString().Split(sink.NewLine, StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal(producers * perProducer, lines.Length);
        // Every line exactly once.
        var set = new HashSet<string>(lines, StringComparer.Ordinal);
        Assert.Equal(lines.Length, set.Count);
        for (int p = 0; p < producers; p++)
            for (int i = 0; i < perProducer; i++)
                Assert.Contains($"p{p:D2}-l{i:D5}", set);
        // Per-producer order preserved (the channel is FIFO per producer).
        for (int p = 0; p < producers; p++)
        {
            var mine = lines.Where(l => l.StartsWith($"p{p:D2}-", StringComparison.Ordinal)).ToArray();
            Assert.Equal(perProducer, mine.Length);
            for (int i = 0; i < perProducer; i++)
                Assert.Equal($"p{p:D2}-l{i:D5}", mine[i]);
        }
        // Every line whole: each line is exactly one producer's record.
        Assert.All(lines, l => Assert.Matches(@"^p\d\d-l\d{5}$", l));
    }

    [Fact]
    public void FlushMakesEarlierLinesDurableAndFlushesTheSink()
    {
        var sink = new CountingWriter();
        using var w = new RecordWriter(sink);
        for (int i = 0; i < 100; i++) w.Write($"line {i}");
        var flushesBefore = sink.FlushCalls;
        w.Flush();
        for (int i = 0; i < 100; i++) Assert.Contains($"line {i}{sink.NewLine}", sink.Text);
        Assert.True(sink.FlushCalls > flushesBefore, "Flush must reach the underlying writer");
    }

    [Fact]
    public async Task CompleteDrainsEverythingAndDisposeIsIdempotent()
    {
        var sink = new CountingWriter();
        var w = new RecordWriter(sink);
        var expected = new StringBuilder();
        for (int i = 0; i < 5_000; i++)
        {
            var line = $"record {i}";
            w.Write(line);
            expected.Append(line).Append(sink.NewLine);
        }
        w.Complete();
        Assert.Equal(expected.ToString(), sink.Text);
        Assert.True(sink.FlushCalls > 0);
        w.Complete();   // idempotent: a second Complete and a Dispose after it do nothing more
        w.Dispose();
        Assert.Equal(expected.ToString(), sink.Text);
        // A Flush after Complete (a status tick already in flight when the run ends) returns at
        // once instead of waiting for a consumer that has exited.
        var late = Task.Run(w.Flush);
        Assert.Same(late, await Task.WhenAny(late, Task.Delay(TimeSpan.FromSeconds(10))));
    }

    [Fact]
    public void ASinkFailureTurnsEveryLaterCallIntoAnIOException()
    {
        var w = new RecordWriter(new ThrowingWriter());
        // The consumer fails on its first batched write; write and flush until the failure shows.
        IOException? seen = null;
        var deadline = DateTime.UtcNow + TimeSpan.FromSeconds(60);
        for (int i = 0; seen is null && DateTime.UtcNow < deadline; i++)
        {
            try { w.Write($"line {i}"); w.Flush(); }
            catch (IOException e) { seen = e; }
        }
        Assert.NotNull(seen);
        Assert.Contains("the pipe is broken", seen.Message);
        Assert.Throws<IOException>(() => w.Write("x"));
        Assert.Throws<IOException>(() => w.Flush());
        Assert.Throws<IOException>(() => w.Complete());
        Assert.Throws<IOException>(() => w.Dispose());   // idempotent: reports the same failure again
    }

    [Fact]
    public void BackpressureNeverLosesOrTearsALineWhenTheSinkIsSlow()
    {
        // A sink slower than sixteen producers over a channel smaller than the line count: the
        // full channel makes the producers wait; after Complete everything is there, whole.
        var sink = new SlowWriter();
        const int producers = 16, perProducer = 20_000;   // 320k lines over a 65536-line channel
        using (var w = new RecordWriter(sink))
        {
            Parallel.For(0, producers, p =>
            {
                for (int i = 0; i < perProducer; i++) w.Write($"p{p:D2}/{i} {new string('x', i % 97)}");
            });
        }
        var lines = sink.Text.Split(sink.NewLine, StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal(producers * perProducer, lines.Length);
        Assert.Equal(lines.Length, new HashSet<string>(lines, StringComparer.Ordinal).Count);
    }

    sealed class SlowWriter : TextWriter
    {
        readonly StringBuilder text = new();
        public override Encoding Encoding => Encoding.UTF8;
        public override void Write(char value) => text.Append(value);
        public override void Write(string? value)
        {
            Thread.SpinWait(2_000);   // slow enough that producers fill the channel
            if (value is not null) text.Append(value);
        }
        public override void Flush() { }
        public string Text => text.ToString();
    }
}

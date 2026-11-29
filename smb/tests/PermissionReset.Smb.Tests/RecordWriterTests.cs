using System.Text;
using PermissionReset.Smb;

namespace PermissionReset.Smb.Tests;

// RecordWriter is the single-consumer batching writer of the run's record file: producers (the
// walk's worker threads) enqueue lines and After markers, one consumer thread writes batched
// chunks (one stream Write per batch), durably flushes at markers, on Flush and on Complete, and
// runs each marker only after every record enqueued before it is durable.
public sealed class RecordWriterTests
{
    static readonly string NewLine = Environment.NewLine;

    // CountingStream captures every byte written and counts Flush calls (the writer's durable
    // flush on a non-FileStream), so tests see both the bytes and that the durable flush ran.
    public class CountingStream : Stream
    {
        readonly MemoryStream inner = new();
        public int FlushCalls;
        public override void Write(byte[] buffer, int offset, int count) => inner.Write(buffer, offset, count);
        public override void Write(ReadOnlySpan<byte> buffer) => inner.Write(buffer);
        public override void Flush() => Interlocked.Increment(ref FlushCalls);
        public int FlushCount => Volatile.Read(ref FlushCalls);
        public override long Length => inner.Length;
        public string Text => Encoding.UTF8.GetString(inner.ToArray());

        public override bool CanRead => false;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        protected override void Dispose(bool disposing) { }   // the test owns the bytes
    }

    public sealed class ThrowingStream : Stream
    {
        public override void Write(byte[] buffer, int offset, int count) => throw new IOException("the pipe is broken");
        public override void Flush() { }
        public override bool CanRead => false;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
    }

    [Fact]
    public void SixteenProducersEveryLineOnceWholeAndInProducerOrder()
    {
        const int producers = 16, perProducer = 20_000;
        var sink = new CountingStream();
        using (var w = new RecordWriter(sink))
        {
            Parallel.For(0, producers, p =>
            {
                for (int i = 0; i < perProducer; i++) w.Write($"p{p:D2}-l{i:D5}");
            });
        }
        var lines = sink.Text.Split(NewLine, StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal(producers * perProducer, lines.Length);
        // Every line exactly once.
        var set = new HashSet<string>(lines, StringComparer.Ordinal);
        Assert.Equal(lines.Length, set.Count);
        for (int p = 0; p < producers; p++)
            for (int i = 0; i < perProducer; i++)
                Assert.Contains($"p{p:D2}-l{i:D5}", set);
        // Per-producer order preserved (the queue is FIFO per producer).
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
        var sink = new CountingStream();
        using var w = new RecordWriter(sink);
        for (int i = 0; i < 100; i++) w.Write($"line {i}");
        var flushesBefore = sink.FlushCalls;
        w.Flush();
        for (int i = 0; i < 100; i++) Assert.Contains($"line {i}{NewLine}", sink.Text);
        Assert.True(sink.FlushCalls > flushesBefore, "Flush must reach the underlying stream");
    }

    [Fact]
    public async Task CompleteDrainsEverythingAndDisposeIsIdempotent()
    {
        var sink = new CountingStream();
        var w = new RecordWriter(sink);
        var expected = new StringBuilder();
        for (int i = 0; i < 5_000; i++)
        {
            var line = $"record {i}";
            w.Write(line);
            expected.Append(line).Append(NewLine);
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
        var w = new RecordWriter(new ThrowingStream());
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
        Assert.Throws<IOException>(() => w.After(() => { }));
        Assert.Throws<IOException>(() => w.Flush());
        Assert.Throws<IOException>(() => w.Complete());
        Assert.Throws<IOException>(() => w.Dispose());   // idempotent: reports the same failure again
    }

    // A marker that throws (a checkpoint write that failed) is a writer failure, the same as a
    // sink failure: the run stops with "could not record", never silently skipping the checkpoint.
    [Fact]
    public void AThrowingMarkerIsAWriterFailure()
    {
        var sink = new CountingStream();
        var w = new RecordWriter(sink);
        w.Write("line");
        w.After(() => throw new IOException("checkpoint is full"));
        IOException? seen = null;
        var deadline = DateTime.UtcNow + TimeSpan.FromSeconds(60);
        while (seen is null && DateTime.UtcNow < deadline)
        {
            try { w.Flush(); }
            catch (IOException e) { seen = e; }
        }
        Assert.NotNull(seen);
        Assert.Contains("checkpoint is full", seen.Message);
        Assert.Contains("line", sink.Text);   // the record itself was written before the marker
    }

    // The ordered marker: when an After action runs, every record enqueued before it has been
    // written AND covered by a durable flush. The sink exposes what its last durable flush covered.
    [Fact]
    public void AfterRunsOnlyAfterEarlierRecordsAreDurable()
    {
        var sink = new FlushTrackingStream();
        using var w = new RecordWriter(sink, capacity: 64, batchBytes: 1024);
        for (int i = 0; i < 50; i++)
        {
            var line = $"record {i} {new string('x', 30)}";
            var bytes = Encoding.UTF8.GetByteCount(line + NewLine);
            sink.Expect += bytes;
            w.Write(line);
            if (i % 7 == 3)
            {
                var expect = sink.Expect;
                w.After(() =>
                {
                    sink.MarkerAssertions++;
                    Assert.True(sink.FlushedBytes >= expect,
                        $"the marker ran with only {sink.FlushedBytes} durable bytes, expected {expect}");
                });
            }
        }
        w.Complete();
        Assert.True(sink.MarkerAssertions > 0);
    }

    // FlushTrackingStream tracks bytes written and the byte count the last Flush (the durable
    // flush, on this non-FileStream) covered; Expect is the running total the test's markers must
    // find durable; MarkerAssertions counts the marker assertions that ran.
    public sealed class FlushTrackingStream : Stream
    {
        long written, flushed;
        public long Expect;
        public int MarkerAssertions;
        public long FlushedBytes => Interlocked.Read(ref flushed);
        public override void Write(byte[] buffer, int offset, int count) => Interlocked.Add(ref written, count);
        public override void Write(ReadOnlySpan<byte> buffer) => Interlocked.Add(ref written, buffer.Length);
        public override void Flush() => Interlocked.Exchange(ref flushed, Interlocked.Read(ref written));
        public override bool CanRead => false;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
    }

    [Fact]
    public void BackpressureNeverLosesOrTearsALineWhenTheSinkIsSlow()
    {
        // A sink slower than sixteen producers over a queue smaller than the line count: the full
        // queue makes the producers wait; after Complete everything is there, whole.
        var sink = new SlowStream();
        const int producers = 16, perProducer = 5_000;   // 80k lines over a 512-entry queue
        using (var w = new RecordWriter(sink, capacity: 512))
        {
            Parallel.For(0, producers, p =>
            {
                for (int i = 0; i < perProducer; i++) w.Write($"p{p:D2}/{i} {new string('x', i % 97)}");
            });
        }
        var lines = sink.Text.Split(NewLine, StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal(producers * perProducer, lines.Length);
        Assert.Equal(lines.Length, new HashSet<string>(lines, StringComparer.Ordinal).Count);
    }

    sealed class SlowStream : CountingStream
    {
        public override void Write(byte[] buffer, int offset, int count)
        {
            Thread.SpinWait(2_000);   // slow enough that producers fill the queue
            base.Write(buffer, offset, count);
        }
    }
}

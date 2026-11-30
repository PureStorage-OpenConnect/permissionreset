using System.Text;

namespace PermissionReset.Smb;

// RecordWriter is the single-consumer writer of the run's record file (one JSON line per object).
// The walk's emit runs on worker threads under the Checker's lock; the consumer writes to a
// Stream (a FileStream with a 1 MiB buffer, no AutoFlush) in batches of up to ~1 MiB, one stream
// Write per batch, so the sink pays a syscall per batch, not per line. A full queue blocks the
// producer (backpressure); the consumer thread never takes any lock but its own gate, so a
// blocked producer holding the Checker's or tracker's lock cannot deadlock it.
//
// Durability: a batch is flushed durably (FileStream.Flush(flushToDisk: true), else a plain
// Flush) at the end of any batch that carried a marker, at least every second while records are
// pending, on every explicit Flush(), and on Complete. After(action) is the ordered marker the
// checkpoint ordering stands on: the consumer runs action only after every record enqueued before
// it has been written and durably flushed, so a checkpoint entry handed over through After never
// leads its records. Markers run on the consumer thread with no lock of RecordWriter's held.
//
// Ordering: the Checker calls emit under its lock, so the queue order is the emit order. With
// --workers > 1 that order across workers was never deterministic; each line stays whole.
//
// Failure: a write, flush or marker failure in the consumer is recorded; producers blocked on the
// full queue and flush waiters wake, and every later Write, After, Flush or Complete throws an
// IOException wrapping it. In the walk that surfaces inside Checker's catch around emit, which
// stops the run with the existing "could not record ..." reason.
sealed class RecordWriter : IDisposable
{
    public const int DefaultCapacity = 16384;        // entries (lines + markers); a full queue blocks
    public const int DefaultBatchBytes = 1 << 20;    // encoded bytes per batch; split between lines only

    static readonly UTF8Encoding Utf8 = new(encoderShouldEmitUTF8Identifier: false);
    static readonly byte[] NewLine = Utf8.GetBytes(Environment.NewLine);

    readonly record struct Entry(string? Line, Action? Marker);

    readonly object gate = new();
    readonly Stream output;
    readonly Thread consumer;
    readonly int capacity, batchBytes;
    List<Entry> pending = new(1024);
    List<Entry> spare = new(1024);
    readonly byte[] batch;
    int batchUsed;
    bool consumerWaiting;
    bool completed;
    bool exited;         // the consumer thread has returned, under gate
    long enqueuedSeq;    // entries handed over by producers, under gate
    long flushedSeq;     // entries written and covered by a durable flush, under gate
    long flushRequests;  // Flush() calls made, under gate
    long flushesDone;    // durable flushes the consumer completed, under gate
    long lastDurableMs;  // consumer time of the last durable flush (the 1-second rule)
    Exception? failure;

    public RecordWriter(Stream output, int capacity = DefaultCapacity, int batchBytes = DefaultBatchBytes)
    {
        this.output = output;
        this.capacity = capacity;
        this.batchBytes = batchBytes;
        // The batch buffer holds a whole capped batch; a single line bigger than it bypasses it.
        batch = new byte[Math.Max(64 * 1024, batchBytes)];
        lastDurableMs = Environment.TickCount64;
        consumer = new Thread(Consume) { IsBackground = true, Name = "RecordWriter" };
        consumer.Start();
    }

    static IOException Wrapped(Exception e) => new($"the record writer's output failed: {e.Message}", e);

    void ThrowIfFailed()
    {
        // Callers hold gate.
        if (failure is { } e) throw Wrapped(e);
    }

    // Write queues one line and returns; the I/O happens on the consumer thread. A full queue
    // waits, so the walk cannot outrun the sink beyond Capacity entries.
    public void Write(string line) => Enqueue(new Entry(line, null));

    // After queues an ordered marker: the consumer runs action only after every entry enqueued
    // before it has been written and durably flushed. Checkpoints hand their writes over this way
    // (apply's done line, check's completed-subtree report), so a checkpoint entry is persisted
    // only after the records it covers are durable. The action runs on the consumer thread; it
    // must never block on a lock a producer may hold while calling After (FileCheckpoint's lock
    // and RunControlState's gate are safe: nothing holding those ever waits on the writer).
    public void After(Action action) => Enqueue(new Entry(null, action));

    void Enqueue(Entry entry)
    {
        lock (gate)
        {
            ThrowIfFailed();
            while (failure is null && pending.Count >= capacity)
                Monitor.Wait(gate);
            ThrowIfFailed();
            if (completed) throw new InvalidOperationException("the record writer is completed");
            pending.Add(entry);
            enqueuedSeq++;
            if (consumerWaiting) Monitor.Pulse(gate);
        }
    }

    // Flush blocks until every entry queued before the call has been written and a durable flush
    // has run at a point covering them. With nothing pending it still runs one durable flush.
    public void Flush()
    {
        lock (gate)
        {
            ThrowIfFailed();
            var target = enqueuedSeq;
            var request = ++flushRequests;
            if (consumerWaiting) Monitor.Pulse(gate);
            // After Complete the consumer has drained and flushed everything and exited, so a late
            // Flush (a status tick already in flight) returns instead of waiting for it forever.
            while (failure is null && !exited && !(flushedSeq >= target && flushesDone >= request))
                Monitor.Wait(gate);
            ThrowIfFailed();
        }
    }

    // Complete stops accepting entries, drains everything, durably flushes (it counts as an
    // implicit flush request) and joins the consumer thread. Idempotent: a second call joins
    // again and reports the same failure the first did.
    public void Complete()
    {
        lock (gate)
        {
            if (!completed)
            {
                completed = true;
                flushRequests++;   // the end's durable flush
                if (consumerWaiting) Monitor.Pulse(gate);
            }
        }
        consumer.Join();
        lock (gate) ThrowIfFailed();
    }

    public void Dispose()
    {
        Complete();
        output.Dispose();
    }

    // DurableFlush pushes the batch to the sink and makes it durable: Flush(flushToDisk: true) on
    // a FileStream, a plain Flush on anything else ("--records -" stdout, test seams; their own
    // contract decides what Flush costs). Consumer thread only.
    void DurableFlush()
    {
        if (output is FileStream fs) fs.Flush(flushToDisk: true);
        else output.Flush();
        lastDurableMs = Environment.TickCount64;
    }

    void FlushBatch()
    {
        if (batchUsed == 0) return;
        output.Write(batch, 0, batchUsed);
        batchUsed = 0;
    }

    void AppendLine(string line)
    {
        int needed = Utf8.GetByteCount(line) + NewLine.Length;
        if (batchUsed > 0 && batchUsed + needed > batchBytes) FlushBatch();
        if (needed > batch.Length)
        {
            // A single line bigger than the batch buffer: bytes of earlier lines are out, so the
            // line goes to the sink on its own, never torn with anything else.
            FlushBatch();
            var bytes = Utf8.GetBytes(line);
            output.Write(bytes, 0, bytes.Length);
            output.Write(NewLine, 0, NewLine.Length);
            return;
        }
        batchUsed += Utf8.GetBytes(line, 0, line.Length, batch, batchUsed);
        Buffer.BlockCopy(NewLine, 0, batch, batchUsed, NewLine.Length);
        batchUsed += NewLine.Length;
    }

    // The consumer: sleep until there is work (entries, a flush request or completion), grab the
    // entries by swapping the buffer, then do the I/O outside the gate so producers never stall
    // on a slow sink. Markers run after a durable flush of every earlier entry. The sequence
    // numbers move only after the durable flush ran.
    void Consume()
    {
        while (true)
        {
            List<Entry>? entries = null;
            long seqSnapshot, requestSnapshot;
            bool flushRequested;
            try
            {
                lock (gate)
                {
                    while (failure is null && pending.Count == 0 && flushesDone >= flushRequests)
                    {
                        // Nothing to do unless completing left work: when completed, entries or an
                        // outstanding request must still be handled; when both are absent, stop.
                        if (completed) { exited = true; Monitor.PulseAll(gate); return; }
                        consumerWaiting = true;
                        Monitor.Wait(gate);
                        consumerWaiting = false;
                    }
                    if (pending.Count > 0)
                    {
                        entries = pending;
                        pending = spare;
                    }
                    // The snapshots pin what THIS batch may be credited with: entries or requests
                    // arriving during the I/O belong to the next batch.
                    seqSnapshot = enqueuedSeq;
                    requestSnapshot = flushRequests;
                    flushRequested = flushesDone < flushRequests;
                }
            }
            catch (Exception e)   // Monitor aborts and the like: never silently strand a Flush
            {
                lock (gate) { failure ??= e; exited = true; Monitor.PulseAll(gate); }
                return;
            }

            bool flushed = false;
            try
            {
                if (entries is not null)
                {
                    // Every line of the batch goes out first, then ONE durable flush covers all of
                    // them, then the batch's markers run in order. Each marker's earlier lines are
                    // then durable (lines after it being durable early is harmless), so a
                    // checkpoint still follows its records, at one fsync per batch, not per marker.
                    List<Action>? markers = null;
                    foreach (var e in entries)
                    {
                        if (e.Line is { } line) AppendLine(line);
                        else (markers ??= []).Add(e.Marker!);
                    }
                    FlushBatch();
                    if (markers is not null || flushRequested || Environment.TickCount64 - lastDurableMs >= 1000)
                    {
                        DurableFlush();
                        flushed = true;
                    }
                    if (markers is not null)
                        foreach (var m in markers) m();   // a throwing marker is a writer failure
                }
                else if (flushRequested)
                {
                    DurableFlush();
                    flushed = true;
                }
            }
            catch (Exception e)
            {
                lock (gate) { failure ??= e; exited = true; Monitor.PulseAll(gate); }
                return;
            }

            lock (gate)
            {
                if (entries is not null) { entries.Clear(); spare = entries; }
                if (flushed)
                {
                    flushedSeq = seqSnapshot;
                    flushesDone = requestSnapshot;
                }
                Monitor.PulseAll(gate);   // wake blocked producers (queue drained) and flush waiters
                if (completed && pending.Count == 0 && flushesDone >= flushRequests) { exited = true; Monitor.PulseAll(gate); return; }
            }
        }
    }
}

// TextWriterStream adapts the CLI's TextWriter stdout to the Stream RecordWriter writes, for
// "--records -" when no raw stdout stream is available (tests). Bytes are UTF-8, decoded with a
// stateful decoder so a line ending mid-batch boundary never loses a character. Dispose flushes
// but does not close the inner writer.
sealed class TextWriterStream(TextWriter inner) : Stream
{
    readonly Decoder decoder = new UTF8Encoding(false).GetDecoder();
    readonly char[] chars = new char[4096];

    public override bool CanRead => false;
    public override bool CanSeek => false;
    public override bool CanWrite => true;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

    public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));

    public override void Write(ReadOnlySpan<byte> buffer)
    {
        while (buffer.Length > 0)
        {
            decoder.Convert(buffer, chars, flush: false, out int used, out int written, out _);
            if (written > 0) inner.Write(chars, 0, written);
            buffer = buffer[used..];
        }
    }

    public override void Flush() => inner.Flush();

    public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
}

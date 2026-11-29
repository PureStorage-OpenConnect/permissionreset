using System.Text;

namespace PermissionReset.Smb;

// RecordWriter is the single-consumer writer in front of the CLI's stdout (one JSON line per
// object). The walk's emit runs on worker threads under the Checker's lock; a WriteLine per
// object on a redirected Console.Out (synchronized, AutoFlush) is one syscall per line, and on
// hardware that lock was the run's bottleneck (99.9% of CLR contentions on Windows). Here the
// producer path is lock + List.Add, with a Monitor.Pulse only when the consumer is asleep; one
// dedicated background thread swaps the filled list for an empty spare (double buffer) under the
// same lock, then concatenates whole lines each followed by output.NewLine (byte-identical to one
// WriteLine per line; a line is never split across batches) and does the output.Write calls plus
// one output.Flush per batch, so even an AutoFlush writer costs one slow flush per batch, not per
// line. No channel and no thread-pool consumer: a Channel-based version paid an allocation, the
// channel lock and a reader wakeup per line and let the consumer compete with the workers.
//
// Ordering: the Checker still calls emit under its lock, so the queue order is the emit order.
// With --workers > 1 that order across workers was never deterministic; each line stays whole,
// and stdout and records.jsonl (written synchronously by ctl.Record in the same emit call) carry
// the same lines in the same order, exactly as before.
//
// Flush is sequenced: Write counts the lines (enqueuedSeq), the consumer counts the lines it has
// written and flushed (flushedSeq), and Flush() waits until the consumer has written everything
// up to the caller's target and run output.Flush() at a point that covers it — safe from the
// status timer thread concurrently with producers. Failure: a write or flush failure in the
// consumer (a closed stdout, a full disk) is recorded; producers blocked on the full queue and
// flush waiters wake, and every later Write, Flush or Complete throws an IOException wrapping it.
// In the walk that surfaces inside Checker's catch around emit, which stops the run with the
// existing "could not record ..." reason.
sealed class RecordWriter : IDisposable
{
    const int Capacity = 65536;        // lines; a full queue makes producers wait (backpressure)
    const int BatchLimit = 64 * 1024;  // chars; split between lines only, then one output.Flush

    readonly object gate = new();
    readonly TextWriter output;
    readonly Thread consumer;
    List<string> pending = new(1024);
    List<string> spare = new(1024);
    bool consumerWaiting;
    bool completed;
    bool exited;         // the consumer thread has returned, under gate
    long enqueuedSeq;    // lines handed over by producers, under gate
    long flushedSeq;     // lines written and covered by an output.Flush, under gate
    long flushRequests;  // Flush() calls made, under gate
    long flushesDone;    // output.Flush calls the consumer completed, under gate
    Exception? failure;

    public RecordWriter(TextWriter output)
    {
        this.output = output;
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
    // waits, so the walk cannot outrun the sink beyond Capacity lines.
    public void Write(string line)
    {
        lock (gate)
        {
            ThrowIfFailed();
            while (failure is null && pending.Count >= Capacity)
                Monitor.Wait(gate);
            ThrowIfFailed();
            if (completed) throw new InvalidOperationException("the record writer is completed");
            pending.Add(line);
            enqueuedSeq++;
            if (consumerWaiting) Monitor.Pulse(gate);
        }
    }

    // Flush blocks until every line queued before the call has been written and output.Flush()
    // has run at a point covering them. With nothing pending it still runs one output.Flush.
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

    // Complete stops accepting lines, drains everything, flushes, and joins the consumer thread.
    // Idempotent: a second call joins again and reports the same failure the first did.
    public void Complete()
    {
        lock (gate)
        {
            if (!completed)
            {
                completed = true;
                if (consumerWaiting) Monitor.Pulse(gate);
            }
        }
        consumer.Join();
        lock (gate) ThrowIfFailed();
    }

    public void Dispose() => Complete();

    // The consumer: sleep until there is work (lines, a flush request or completion), grab the
    // lines by swapping the buffer, then do the I/O outside the gate so producers never stall on
    // a slow sink. One output.Flush per batch; the sequence numbers move only after the flush ran.
    void Consume()
    {
        while (true)
        {
            List<string>? lines = null;
            long seqSnapshot, requestSnapshot;
            bool doFlush;
            try
            {
                lock (gate)
                {
                    while (failure is null && pending.Count == 0 && flushesDone >= flushRequests)
                    {
                        // Nothing to do unless completing left work: when completed, lines or an
                        // outstanding request must still be handled; when both are absent, stop.
                        if (completed) { exited = true; Monitor.PulseAll(gate); return; }
                        consumerWaiting = true;
                        Monitor.Wait(gate);
                        consumerWaiting = false;
                    }
                    if (pending.Count > 0)
                    {
                        lines = pending;
                        pending = spare;
                    }
                    // A batch with lines always ends in a flush (the per-batch flush), so it
                    // satisfies every flush request made so far; an empty batch flushes only when
                    // a request asked for it. The snapshots pin what THIS batch may be credited
                    // with: lines or requests arriving during the I/O belong to the next batch.
                    seqSnapshot = enqueuedSeq;
                    requestSnapshot = flushRequests;
                    doFlush = lines is not null || flushesDone < flushRequests;
                }
            }
            catch (Exception e)   // Monitor aborts and the like: never silently strand a Flush
            {
                lock (gate) { failure ??= e; exited = true; Monitor.PulseAll(gate); }
                return;
            }

            try
            {
                if (lines is not null)
                {
                    var batch = new StringBuilder(BatchLimit);
                    foreach (var line in lines)
                    {
                        // The cap splits between lines only; a line is never torn across chunks.
                        if (batch.Length > 0 && batch.Length + line.Length + output.NewLine.Length > BatchLimit)
                        {
                            output.Write(batch.ToString());
                            batch.Clear();
                        }
                        batch.Append(line).Append(output.NewLine);
                    }
                    if (batch.Length > 0) output.Write(batch.ToString());
                }
                if (doFlush) output.Flush();
            }
            catch (Exception e)
            {
                lock (gate) { failure ??= e; exited = true; Monitor.PulseAll(gate); }
                return;
            }

            lock (gate)
            {
                if (lines is not null)
                {
                    lines.Clear();
                    spare = lines;
                }
                if (doFlush)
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

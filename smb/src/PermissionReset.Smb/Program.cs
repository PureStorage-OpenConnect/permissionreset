using System.ComponentModel;
using System.Text.Json;
using System.Text.Json.Serialization;
using PermissionReset.Smb;
using PermissionReset.Smb.Core;

// The console stop sources of the run control plan 5.1 are wired here, in the real process entry
// only: Cli.Run calls from tests never register a console handler. Ctrl+C/Ctrl+Break ask for a
// clean stop (e.Cancel = true so the process lives to flush and exit 3); a console window close
// gets a short deadline from the Windows handler.
// Only check watches the token, so only check takes the console over: Ctrl+C on apply, inspect
// or plan must still end the process at once, as it always has.
using var consoleStop = new CancellationTokenSource();
if (args.Length > 0 && args[0] == "check")
{
    Console.CancelKeyPress += (_, e) => { e.Cancel = true; consoleStop.Cancel(); };
    if (OperatingSystem.IsWindows()) Win32Security.RegisterCloseHandler(consoleStop.Cancel, TimeSpan.FromSeconds(3));
}

return Cli.Run(args, Console.Out, Console.Error, consoleStop: consoleStop.Token);

static class Cli
{
    const string Usage = """
        usage: permissionreset-smb <command> [options]

        commands:
          inspect [--no-sacl] PATH...   print each object's raw security descriptor as JSON, one line
                                        per path: owner, group, control flags, DACL and SACL as
                                        stored, and the raw bytes. Read-only.
          check [--validate] [--workers N] [--root-protected] [--root-sacl-protected]
                [--write-order sacl-first|dacl-first] [--combined-write|--no-combined-write]
                [--probe-dir DIR] [--evidence-dir DIR] [--accept-unproven-read]
                [--state-dir DIR [--resume] [--status-interval SECONDS]] [--records PATH]
                PLAN.json ROOT
                                        walk ROOT and say, per object, whether its DACL (and SACL,
                                        when a rule sets sacl:) is what the plan wants (ok), needs
                                        its own write (write), or will be right once an ancestor is
                                        written (follows). The per-object JSON records go to the
                                        run's record file (never stdout): with --state-dir that is
                                        DIR/records.jsonl, otherwise
                                        permissionreset-smb-check-records-<UTC>.jsonl in the
                                        current directory, or PATH with --records (--records -
                                        sends them to stdout, the old behavior; --records is not
                                        valid with --state-dir). A summary goes to stderr. Writes
                                        nothing to any object in the tree.
                                        --validate exits 1 on any object that isn't ok.
                                        A plan with a sacl: rule also enables SeSecurityPrivilege
                                        and proves the audit bypass on a disposable probe it
                                        creates and removes under --probe-dir, or under ROOT when
                                        --probe-dir is not given, before any tree object is read;
                                        --probe-dir must be ROOT, under ROOT, or provably on
                                        ROOT's volume (else exit 1 before any probe is made);
                                        --accept-unproven-read skips that proof with a NOTE. The
                                        probe's events go to --evidence-dir, else to NOTE lines and
                                        a "probe" JSON line on stdout. --write-order,
                                        --combined-write and --no-combined-write have no effect
                                        on check (a NOTE says so). --root-sacl-protected forces the
                                        root's SACL form to protected.
                                        --state-dir writes run state to DIR (run.json,
                                        records.jsonl, checkpoint.jsonl, status.json, segments/);
                                        a STOP file there asks for a clean stop, as do Ctrl+C and
                                        closing the console. --resume continues the run in DIR
                                        (refused when the plan, root or command differ, while the
                                        run is still alive elsewhere, or once it completed);
                                        records.jsonl is appended after a torn last line is cut.
                                        --status-interval (default 1 second, decimal allowed) sets
                                        how often status.json and the checkpoint flush. A stopped
                                        run exits 3 and can be resumed; without --state-dir a stop
                                        exits 3 with nothing left to resume. Any checkpoint entry
                                        is written only after the records it covers are durable in
                                        the record file.
          apply [--workers N] [--root-protected] [--root-sacl-protected]
                [--write-order sacl-first|dacl-first] [--combined-write|--no-combined-write]
                [--probe-dir DIR] [--checkpoint FILE [--resume]] [--evidence-dir DIR]
                [--records PATH] PLAN.json ROOT
                                        the same walk, writing each object whose DACL (or named
                                        owner/group, or SACL when a rule sets sacl:) differs,
                                        top-down, and reading every write back. A disposable probe
                                        proves the write path first, including the audit bypass on
                                        a sacl: plan. --write-order dacl-first writes access before
                                        auditing on a two-part object; a NOTE says what that risks.
                                        By default each two-part object's DACL and SACL go in one
                                        combined write;
                                        --no-combined-write selects the two-write path, and
                                        --combined-write is kept as a no-op for compatibility.
                                        --write-order orders the two-write path only; with the
                                        combined default it has no effect (a NOTE says so when it
                                        is given explicitly). A NOTE before any write says which
                                        path is in effect.
                                        --root-sacl-protected forces the root's SACL form to
                                        protected, independently of --root-protected. Without
                                        --evidence-dir the probe's events go to NOTE lines and a
                                        "probe" JSON line on stdout. The per-object records go to
                                        the run's record file: FILE.records.jsonl with
                                        --checkpoint FILE, otherwise
                                        permissionreset-smb-apply-records-<UTC>.jsonl in the
                                        current directory, or PATH with --records (--records -
                                        sends them to stdout, the old behavior). A checkpoint line
                                        is written only after the records it covers are durable in
                                        the record file; --resume appends to it after a torn last
                                        line is cut.
                                        Stops on the first guard failure (G1, G2).
          privileges                    enable SeBackupPrivilege and SeSecurityPrivilege on this process's token and print one JSON
                                        line per privilege, {"privilege","held","enabled"}; exit 0 only when
                                        both are enabled, 1 otherwise. Reads and writes nothing else.
          plan PLAN.json                validate a `build-spec --smb-plan` (or --sacl-plan) file and summarize it.
          version                       print the version.

        inspect needs an elevated shell with SeBackupPrivilege, and SeSecurityPrivilege unless
        --no-sacl. On FlashArray the identity also needs the array's audit bypass. check needs
        SeBackupPrivilege. apply needs SeBackupPrivilege and SeSecurityPrivilege (and the audit
        bypass on FlashArray), and SeRestorePrivilege only when the plan sets an owner or group.
        """;

    internal static readonly JsonSerializerOptions Json = new()
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        Converters = { new JsonStringEnumConverter(JsonNamingPolicy.SnakeCaseLower) },
    };

    // reader is the descriptor source for inspect; null means the Win32 reader (Windows only).
    // consoleStop is the console's stop request (Ctrl+C, console close), wired only by the real
    // process entry. Tests pass a fake so the CLI's output and exit codes are checked on any OS.
    public static int Run(string[] args, TextWriter stdout, TextWriter stderr, IDescriptorReader? reader = null, CheckDeps? check = null,
        CancellationToken consoleStop = default)
    {
        if (args.Length == 0) { stderr.WriteLine(Usage); return 2; }
        try
        {
            return args[0] switch
            {
                "inspect" => Inspect(args[1..], stdout, stderr, reader),
                "privileges" => Privileges(args[1..], stdout, stderr, reader),
                "plan" => PlanCmd(args[1..], stdout, stderr),
                "check" => Check(args[1..], stdout, stderr, check, consoleStop),
                "apply" => Apply(args[1..], stdout, stderr, check),
                "version" => Version(stdout),
                "-h" or "--help" or "help" => Help(stdout),
                _ => Fail(stderr, $"unknown command \"{args[0]}\""),
            };
        }
        catch (PlanException e) { return Fail(stderr, e.Message, 1); }
    }

    static int Help(TextWriter o) { o.WriteLine(Usage); return 0; }

    static int Fail(TextWriter e, string msg, int code = 2)
    {
        e.WriteLine($"permissionreset-smb: {msg}");
        if (code == 2) e.WriteLine("run 'permissionreset-smb --help' for usage");
        return code;
    }

    // Version names the .NET runtime too ("permissionreset-smb 0.1.0 (.NET 10.0.15)"). The release
    // exe is self-contained and carries its runtime, which Windows Update never patches, so an
    // operator, an auditor or a scanner report can tie a binary to the runtime inside it
    // (docs/plan-smb-dotnet10.md, 3.3 and 5).
    static int Version(TextWriter o)
    {
        var v = typeof(Cli).Assembly.GetName().Version;
        o.WriteLine($"permissionreset-smb {v?.ToString(3) ?? "unknown"} ({System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription})");
        return 0;
    }

    // Privileges answers the console's privilege chip (plan-smb-gui 7.8, 2): it tries to enable each privilege
    // on this process's own token and says what happened, one JSON line each. held is true only when the enable
    // worked or the OS said the privilege is held; a token without it (ERROR_NOT_ALL_ASSIGNED) or any other
    // failure is held false and enabled false, with the reason in error. Nothing is read or written.
    static int Privileges(string[] args, TextWriter stdout, TextWriter stderr, IDescriptorReader? reader)
    {
        if (args.Length > 0) return Fail(stderr, $"privileges: takes no arguments, got {args[0]}");
        if (reader is null)
        {
            if (!OperatingSystem.IsWindows()) return Fail(stderr, "privileges reads the process token and runs only on Windows", 1);
            reader = new Win32DescriptorReader();
        }
        bool all = true;
        foreach (var name in new[] { "SeBackupPrivilege", "SeSecurityPrivilege" })
        {
            PrivilegeLine line;
            try { reader.EnablePrivilege(name); line = new PrivilegeLine(name, true, true, null); }
            catch (Win32Exception e) { all = false; line = new PrivilegeLine(name, false, false, $"{e.Message} (Win32 error {e.NativeErrorCode})"); }
            stdout.WriteLine(JsonSerializer.Serialize(line, Json));
        }
        return all ? 0 : 1;
    }

    // Inspect exits 0 when every path was read, 1 when the privileges could not be enabled (nothing
    // is read) or when any path failed (each failure still gets its own record), 2 on usage.
    static int Inspect(string[] args, TextWriter stdout, TextWriter stderr, IDescriptorReader? reader)
    {
        bool withSacl = true;
        var paths = new List<string>();
        foreach (var a in args)
        {
            if (a == "--no-sacl") withSacl = false;
            else if (a.StartsWith('-')) return Fail(stderr, $"inspect: unknown option {a}");
            else paths.Add(a);
        }
        if (paths.Count == 0) return Fail(stderr, "inspect: needs at least one PATH");
        if (reader is null)
        {
            if (!OperatingSystem.IsWindows()) return Fail(stderr, "inspect reads descriptors over SMB and runs only on Windows", 1);
            reader = new Win32DescriptorReader();
        }

        // A missing privilege is a fact about the shell, not about any path: say so once, read
        // nothing, and exit 1 rather than let the exception escape.
        try
        {
            reader.EnablePrivilege("SeBackupPrivilege");
            if (withSacl) reader.EnablePrivilege("SeSecurityPrivilege");
        }
        catch (Win32Exception e)
        {
            return Fail(stderr, $"inspect: {e.Message} (Win32 error {e.NativeErrorCode})", 1);
        }

        int failed = 0;
        foreach (var p in paths)
        {
            InspectLine line;
            try { line = new InspectLine(p, Descriptor.Decode(reader.Read(p, withSacl)), withSacl, null, null); }
            // A path the reader can't name (Path.GetFullPath or the long-path prefix rejects it:
            // illegal characters, unsupported form, too long) is that path's failure, not the run's.
            // Anything else is a bug and still escapes.
            catch (Exception e) when (e is Win32Exception or DescriptorFormatException or ArgumentException
                                          or NotSupportedException or IOException)
            {
                failed++;
                // No descriptor came back, so nothing was read: sacl_read is left out.
                line = new InspectLine(p, null, null, e.Message, (e as Win32Exception)?.NativeErrorCode);
            }
            stdout.WriteLine(JsonSerializer.Serialize(line, Json));
        }
        return failed == 0 ? 0 : 1;
    }

    // Check exits 0 when every object was checked (and, with --validate, every one is ok), 1 when
    // any object or directory failed, a privilege is missing, or --validate found a difference,
    // 2 on a usage error, and 3 on a clean stop (run control plan 5.3: exit 3 wins over 1).
    static int Check(string[] args, TextWriter stdout, TextWriter stderr, CheckDeps? deps, CancellationToken consoleStop)
    {
        bool validate = false, rootProtected = false, rootSaclProtected = false, acceptUnprovenRead = false;
        WriteOrder order = WriteOrder.SaclFirst;
        bool orderGiven = false, resume = false, intervalGiven = false;
        string? combinedFlagGiven = null;   // --combined-write or --no-combined-write, for its NOTE
        int workers = 16;
        double statusInterval = 1;
        string? probeDir = null, evidenceDir = null, stateDir = null, records = null;
        var pos = new List<string>();
        for (int i = 0; i < args.Length; i++)
        {
            var a = args[i];
            string? Value() => i + 1 < args.Length ? args[++i] : null;
            if (a == "--validate") validate = true;
            else if (a == "--root-protected") rootProtected = true;
            else if (a == "--root-sacl-protected") rootSaclProtected = true;   // independent of --root-protected (decision 4)
            else if (a == "--accept-unproven-read") acceptUnprovenRead = true;
            else if (a == "--resume") resume = true;
            else if (a is "--combined-write" or "--no-combined-write") combinedFlagGiven = a;
            else if (a == "--write-order")
            {
                if (Value() is not ("sacl-first" or "dacl-first")) return Fail(stderr, "check: --write-order needs sacl-first or dacl-first");
                order = args[i] == "dacl-first" ? WriteOrder.DaclFirst : WriteOrder.SaclFirst;
                orderGiven = true;
            }
            else if (a == "--workers")
            {
                if (i + 1 >= args.Length || !int.TryParse(args[++i], out workers) || workers < 1)
                    return Fail(stderr, "check: --workers needs a positive number");
            }
            else if (a == "--probe-dir") { if ((probeDir = Value()) is null) return Fail(stderr, "check: --probe-dir needs a directory"); }
            else if (a == "--evidence-dir") { if ((evidenceDir = Value()) is null) return Fail(stderr, "check: --evidence-dir needs a directory"); }
            else if (a == "--state-dir") { if ((stateDir = Value()) is null) return Fail(stderr, "check: --state-dir needs a directory"); }
            else if (a == "--records") { if ((records = Value()) is null) return Fail(stderr, "check: --records needs a path, or - for stdout"); }
            else if (a == "--status-interval")
            {
                // A positive decimal number of seconds (run control plan 3): 0.05 lets tests and
                // small runs get more than one flush; 0, a negative or garbage is a usage error.
                if (Value() is not string iv || !double.TryParse(iv, System.Globalization.NumberStyles.Float,
                        System.Globalization.CultureInfo.InvariantCulture, out statusInterval) || statusInterval <= 0)
                    return Fail(stderr, "check: --status-interval needs a positive number of seconds");
                intervalGiven = true;
            }
            else if (a.StartsWith('-')) return Fail(stderr, $"check: unknown option {a}");
            else pos.Add(a);
        }
        if (pos.Count != 2) return Fail(stderr, "check: needs PLAN.json and ROOT");
        if (resume && stateDir is null) return Fail(stderr, "check: --resume needs --state-dir");
        if (intervalGiven && stateDir is null) return Fail(stderr, "check: --status-interval needs --state-dir");
        // One record file per run: with --state-dir it is DIR/records.jsonl, so --records (-
        // included) is refused. A new run refuses an existing non-empty record file: its lines
        // belong to another run, and a resume would have to append, which only --state-dir has.
        if (records is not null && stateDir is not null)
            return Fail(stderr, "check: --records cannot be used with --state-dir: the state dir's records.jsonl is the run's one record file");
        if (records is not null && records != "-" && File.Exists(records) && new FileInfo(records).Length > 0)
            return Fail(stderr, $"check: the record file {records} already exists and is not empty; pass --resume (with --state-dir) or choose another path");
        if (deps is null)
        {
            if (!OperatingSystem.IsWindows()) return Fail(stderr, "check reads descriptors over SMB and runs only on Windows", 1);
            deps = CheckDeps.Windows();
        }

        string planPath = pos[0], root = pos[1];
        var planBytes = Plan.ReadBytes(planPath);
        var planSha = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(planBytes)).ToLowerInvariant();
        var plan = Plan.Parse(planBytes);
        // The order picks which of a two-part object's writes goes first, and check writes none,
        // so a check run says nothing about an order (#93 review, 6). --combined-write is an
        // apply-only switch for the same reason.
        if (orderGiven)
            stderr.WriteLine("check: NOTE: --write-order has no effect on check; it orders apply's two writes, and check validates no order");
        if (combinedFlagGiven is not null)
            stderr.WriteLine($"check: NOTE: {combinedFlagGiven} has no effect on check; it changes how apply writes a two-part object, and check writes nothing");
        // Privileges before the state dir: run.json records the ones the check enabled (plan 4.1),
        // and a missing one leaves no run state behind.
        var privileges = new List<string> { "SeBackupPrivilege" };
        try { deps.EnablePrivilege("SeBackupPrivilege"); }
        catch (Win32Exception e) { return Fail(stderr, $"check: {e.Message} (Win32 error {e.NativeErrorCode})", 1); }
        if (plan.Rules.Prepend(plan.Default).Any(r => r.SaclSet))
        {
            try { deps.EnablePrivilege("SeSecurityPrivilege"); }
            catch (Win32Exception e) { return Fail(stderr, $"check: {e.Message} (Win32 error {e.NativeErrorCode}); nothing was read", 1); }
            privileges.Add("SeSecurityPrivilege");
        }
        // Every plan and principal check comes before any probe or read (design 2.2): principal
        // resolution and the creator-SID refusal happen inside the Checker's constructor, before
        // any tree read. A lookup failure that the Checker could not classify as an unresolved
        // principal (a thrown domain/trust error is folded in; this is the belt for anything else)
        // is still refused, never a crash.
        Checker checker;
        try { checker = new Checker(plan, deps.Tree(root), RuleSelector.RootName(root), deps.Resolve, new WalkOptions(RootProtected: rootProtected, Order: order, RootSaclProtected: rootSaclProtected)); }
        catch (PlanException) { throw; }   // the outer handler prints it and exits 1
        catch (Exception e) { return Fail(stderr, $"check: the plan's principals could not be prepared: {e.Message}", 1); }

        // Run control (docs/plan-smb-run-control.md): the state dir, before any probe or walk, so
        // everything after is tee'd into segments/NNN.log and a later refusal closes the segment
        // as failed. Resumes that the manifest refuses are usage errors here.
        RunControlState? ctl = null;
        if (stateDir is not null)
        {
            try { ctl = RunControlState.Open(stateDir, resume, plan, planPath, planSha, root, workers, privileges, checker.SaclMode, deps); }
            catch (RunControlException e) { return Fail(stderr, $"check: {e.Message}"); }
        }
        using var ctlScope = ctl;
        TextWriter err = ctl?.Tee(stderr) ?? stderr;

        // The segment's stop token: the console (the real entry only), the test seam on CheckDeps,
        // and the STOP file the interval poll finds.
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(consoleStop, deps.Stop);
        RunHooks? hooks = ctl?.Hooks();

        // The per-object records go to the run's record file through the single-consumer
        // RecordWriter (one stream Write per batch of up to 1 MiB, instead of one syscall per
        // line on a redirected Console.Out — that per-line cost was the walk's bottleneck on
        // hardware). With --state-dir the file is DIR/records.jsonl, a resume appends after its
        // torn last line is cut. The checkpoint ordering stands on the writer's After markers: a
        // completed subtree reaches ctl (and so a checkpoint.jsonl line) only after every record
        // it covers is durably flushed. --records - keeps the old stdout behavior.
        Stream recordStream;
        string recordName;
        try
        {
            if (stateDir is not null)
            {
                recordName = Path.Combine(stateDir, "records.jsonl");
                if (resume) RunControlState.TruncateTornTail(recordName);
                recordStream = deps.OpenRecordsStream(recordName, resume);
            }
            else if (records == "-")
            {
                recordName = "-";
                recordStream = deps.RecordsStdout(stdout);
            }
            else
            {
                recordName = records ?? DefaultRecordsPath("check");
                DeleteEmptyRecordFile(recordName);
                recordStream = deps.OpenRecordsStream(recordName, append: false);
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            if (ctl is not null) FinishSegment(ctl, hooks!, 2, canceled: false);
            return Fail(stderr, $"check: cannot open the record file: {e.Message}");
        }
        var recordWriter = deps.MakeRecordWriter(recordStream);
        err.WriteLine($"check: records: {recordName}");
        if (hooks?.SubtreeComplete is { } subtreeComplete)
            hooks.SubtreeComplete = (rel, counts) => recordWriter.After(() => subtreeComplete(rel, counts));
        try
        {
            using var timer = ctl is null ? null : new System.Threading.Timer(_ =>
            {
                // The tick makes the record file durable first, alongside the checkpoint flush, so a
                // reader sees the run's records roughly in step with its status; a flush failure must
                // never fault the walk any more than a status failure may.
                try
                {
                    recordWriter.Flush();
                    ctl.Tick(hooks!.Summary, hooks, cts.IsCancellationRequested || (File.Exists(ctl.StopPath) && RequestStop(cts)));
                }
                catch { /* a status or flush failure must never fault the walk */ }
            }, null, TimeSpan.FromSeconds(statusInterval), TimeSpan.FromSeconds(statusInterval));

            // Phase 3 plumbing (design 5 and 6), after the plan checks and before the walk: a plan
            // with a sacl: rule needs SeSecurityPrivilege and the probe's bypass proof before any
            // tree object's SACL is read.
            if (CheckSaclPreflight(plan, deps, root, probeDir, evidenceDir, acceptUnprovenRead, stdout, err, ctl) is { } refusedCheck)
            {
                if (ctl is not null) FinishSegment(ctl, hooks!, refusedCheck, canceled: false);
                return refusedCheck;
            }

            foreach (var (name, sid) in checker.Principals) err.WriteLine($"check: principal {name} = {sid}");
            var summary = checker.Run(r =>
            {
                var line = JsonSerializer.Serialize(r with { Path = FullPath(root, r.Path) }, Json);
                recordWriter.Write(line);
            }, workers, hooks: hooks, stop: cts.Token);

            // Every record must precede the stderr summary and the run's end in time, so the walk's
            // end flushes before the segment closes. A consumer write failure the walk never surfaced
            // (it surfaced in no later Write) becomes the same "could not record" stop a throwing
            // WriteLine used to cause inside Checker's emit.
            try { recordWriter.Flush(); }
            catch (IOException e)
            {
                summary.Stop ??= $"could not record the records' final flush: {e.Message}. No further writes were started.";
            }

            // A stop request that lands after the walk already reached everything (nothing went
            // unprocessed) is a completed run, not a stopped one: exit 3 means "resumable", and here
            // there is nothing left to resume.
            bool canceled = summary.StopSkipped > 0;
            bool failed = summary.Count(Outcome.Error) > 0 || summary.NotProcessed > 0 || summary.Stop is not null;
            bool differs = summary.Count(Outcome.Write) + summary.Count(Outcome.Follows) > 0;
            var exit = canceled ? 3 : failed || (validate && differs) ? 1 : 0;
            if (ctl is not null) FinishSegment(ctl, hooks!, exit, canceled);

            PrintSummary(err, "check", summary, checker.SaclMode);
            if (canceled)
                err.WriteLine(ctl is not null
                    ? $"check: stopped; resume with --resume --state-dir {stateDir}"
                    : "check: stopped; nothing to resume (no --state-dir)");
            if (summary.Stop is not null) err.WriteLine($"check: stopped: {summary.Stop}; the check is incomplete");
            if (summary.NotProcessed > 0) err.WriteLine($"check: {summary.NotProcessed} director(ies) could not be read, listed or classified, so what is below them was not checked; the check is incomplete");
            var nothing = checker.SaclMode && !acceptUnprovenRead
                ? "nothing in the tree was written (the preflight probe was created and removed)"
                : "nothing was written";
            err.WriteLine(validate ? $"check: validate; {nothing}" : $"check: dry run; {nothing}");
            return exit;
        }
        finally
        {
            // Cancel (Ctrl+C, STOP, deps.Stop: Run returns normally) and any exception escaping the
            // walk both get here: drain and flush what was recorded. A flush failure is already
            // reported as the run's stop above, or the escaping exception wins; it must not mask.
            try { recordWriter.Dispose(); } catch (IOException) { }
        }

        // RequestStop flips a found STOP file (and any other stop source) into the segment's
        // token; the run's end deletes the file itself on a clean stop.
        static bool RequestStop(CancellationTokenSource c)
        {
            if (!c.IsCancellationRequested) c.Cancel();
            return true;
        }

        // FinishSegment closes the state dir for the run's end (plan 5.1, steps 4 to 7): the final
        // flush and status.json, run.json with end and exit, and STOP deleted on a clean stop.
        static void FinishSegment(RunControlState ctl, RunHooks hooks, int exit, bool canceled)
        {
            var end = canceled ? "stopped" : exit == 0 ? "completed" : "failed";
            ctl.Finish(end, exit, hooks.Summary ?? new CheckSummary(), hooks);
        }
    }

    // CheckSaclPreflight is the phase 3 check preflight for a plan whose rules set sacl: (design 5
    // and 6). Layer 1 enables SeSecurityPrivilege, exit 1 naming it, before any evidence directory
    // or probe exists. Layers 2 and 3 are the check-mode probe (design 6, steps 1, 2 and 7's
    // cleanup): the bypass proof on a disposable probe, before any tree read. Without a writable
    // probe location the refusal exits 1 with nothing left behind; --accept-unproven-read skips
    // the proof with a NOTE. The probe's events go to --evidence-dir as a preflight shard, else to
    // NOTE lines plus a probe JSON line on stdout (decision 18). A plan with no sacl: rule does
    // none of this. Null to proceed with the walk; an exit code otherwise.
    static int? CheckSaclPreflight(Plan plan, CheckDeps deps, string root, string? probeDir, string? evidenceDir, bool acceptUnprovenRead, TextWriter stdout, TextWriter stderr, RunControlState? ctl = null)
    {
        if (!plan.Rules.Prepend(plan.Default).Any(r => r.SaclSet)) return null;
        ReadTarget(deps, root, "check", stderr, ctl);
        string probeAt = probeDir ?? root;
        try { deps.EnablePrivilege("SeSecurityPrivilege"); }
        catch (Win32Exception e) { return Fail(stderr, $"check: {e.Message} (Win32 error {e.NativeErrorCode}); nothing was read", 1); }
        if (acceptUnprovenRead)
        {
            ctl?.SetProbe(false, "the audit bypass was not proven: --accept-unproven-read skipped the probe", probeAt);
            stderr.WriteLine("check: NOTE: --accept-unproven-read: the tree's SACLs are read without a proven audit bypass; a read the array mishandles is not caught (design 6, PS-02)");
            return null;
        }
        List<ProbeEvent>? collected = evidenceDir is null ? [] : null;
        using var shard = evidenceDir is null ? null : new ProbeShard(evidenceDir);
        ProbeResult probe;
        // Check mode never calls RootSacl (steps 3 to 6 are apply's): the delegate makes any such
        // call an explicit failure, so no tree SACL can be read before the proof. rootAces is
        // unused the same way (the DACL steps are apply's too).
        try
        {
            if (probeDir is not null) deps.RequireProbeOnRootVolume(root, probeDir);
            var probeTree = probeDir is null ? deps.Tree(root) : deps.Tree(probeDir);
            probe = Preflight.Run(probeTree, "", [],
                new SaclProbe(() => throw new InvalidOperationException("check runs the bypass proof only; the root's SACL is never read here (design 6)"),
                    ProbeMode.Check, shard is not null ? shard.Record : collected!.Add));
        }
        catch (Exception e) when (e is not OutOfMemoryException)
        {
            probe = new ProbeResult(false, $"the probe location {probeDir ?? root}: {e.Message}", "");
        }
        if (collected is not null) ReportProbe("check", collected, probe, stdout, stderr);
        ctl?.SetProbe(probe.Passed, probe.Detail, probeAt);
        if (!probe.Passed)
        {
            stderr.WriteLine($"permissionreset-smb: check: preflight refused: probe {probe.Probe}: {probe.Detail}; nothing in the tree was read");
            return 1;
        }
        stderr.WriteLine($"check: {probe.Detail}");
        return null;
    }

    // ReadTarget reads what array ROOT is on (plan-smb-gui 7.8, 5) and tells the operator and, in a check
    // run with a state dir, status.json. It only reads; a failed read is "unknown", never an error.
    static void ReadTarget(CheckDeps deps, string root, string cmd, TextWriter stderr, RunControlState? ctl)
    {
        VolumeFacts? facts = null;
        try { facts = deps.Volume?.Invoke(root); }
        catch (Exception e) when (e is not OutOfMemoryException) { }
        var reading = ProbeVolume.Reading(facts);
        stderr.WriteLine($"{cmd}: target: {reading.Array} ({reading.Basis})");
        ctl?.SetTarget(reading);
    }

    // ReportProbe is decision 18 without --evidence-dir: the probe's write, read-back and removal
    // go to NOTE lines for the operator and to one machine-readable probe record, a JSON line on
    // stdout ahead of the walk's records, keyed "probe" where every walk record has "path".
    static void ReportProbe(string cmd, List<ProbeEvent> events, ProbeResult probe, TextWriter stdout, TextWriter stderr)
    {
        stderr.WriteLine($"{cmd}: NOTE: the preflight probe events (no --evidence-dir; decision 18):");
        foreach (var ev in events) stderr.WriteLine($"{cmd}: NOTE:   {ProbeShard.Line(ev)}");
        stdout.WriteLine(JsonSerializer.Serialize(new ProbeRecord(new ProbeSummary(probe.Passed, probe.Detail, events)), Json));
    }

    sealed record ProbeSummary(bool Passed, string Detail, IReadOnlyList<ProbeEvent> Events);
    sealed record ProbeRecord(ProbeSummary Probe);

    // FullPath names an object in the root's own separator style, so \\array\share\dept gives
    // \\array\share\dept\a\f.txt, not \\array\share\dept\a/f.txt.
    static string FullPath(string root, string rel)
    {
        if (rel.Length == 0) return root;
        char sep = root.Contains('\\') ? '\\' : root.Contains('/') ? '/' : Path.DirectorySeparatorChar;
        var r = sep == '/' ? rel : rel.Replace('/', sep);
        return root.EndsWith('\\') || root.EndsWith('/') ? root + r : root + sep + r;
    }

    static IReadOnlyDictionary<string, long> OutcomeCounts(CheckSummary s) =>
        Enum.GetValues<Outcome>().ToDictionary(o => o.ToString().ToLowerInvariant(), s.Count);

    static IReadOnlyDictionary<string, long> FormCounts(CheckSummary s) => new Dictionary<string, long>
    {
        ["inherits"] = s.Count(Form.Inherits),
        ["explicit+inherits"] = s.Count(Form.ExplicitPlusInherits),
        ["protected"] = s.Count(Form.Protected),
    };

    static IReadOnlyDictionary<string, long> SaclFormCounts(CheckSummary s) => new Dictionary<string, long>
    {
        ["inherits"] = s.CountSacl(Form.Inherits),
        ["explicit+inherits"] = s.CountSacl(Form.ExplicitPlusInherits),
        ["protected"] = s.CountSacl(Form.Protected),
    };

    // PrintSummary's forms: line counts the desired DACL forms, as in phase 2. On a plan with a
    // sacl: rule a sacl forms: line follows with the desired SACL forms, so a keep_dacl run, whose
    // DACL forms are all zero, still shows what it wrote (win01-lab's #93 probe, finding a).
    static void PrintSummary(TextWriter stderr, string cmd, CheckSummary s, bool saclMode)
    {
        stderr.WriteLine($"{cmd}: {string.Join(", ", OutcomeCounts(s).Select(kv => $"{kv.Key} {kv.Value}"))}");
        stderr.WriteLine($"{cmd}: forms: {string.Join(", ", FormCounts(s).Select(kv => $"{kv.Key} {kv.Value}"))}");
        if (saclMode)
            stderr.WriteLine($"{cmd}: sacl forms: {string.Join(", ", SaclFormCounts(s).Select(kv => $"{kv.Key} {kv.Value}"))}");
    }

    // Apply exits 0 when the preflight passed and every object was reached and is right (written
    // and read back, or found right); 1 on a refused preflight, a missing privilege, any error, a
    // guard stop or an incomplete walk; 2 on a usage error.
    static int Apply(string[] args, TextWriter stdout, TextWriter stderr, CheckDeps? deps)
    {
        // combinedWrite is the CLI default: a two-part object goes out as one write
        // (Q-SACL-COMBINED, resolved for default-on). --no-combined-write selects the two-write
        // path; --combined-write is accepted as a no-op, and the last of the two flags wins.
        bool rootProtected = false, rootSaclProtected = false, resume = false, combinedWrite = true, orderGiven = false;
        WriteOrder order = WriteOrder.SaclFirst;
        int workers = 16;
        string? probeDir = null, checkpointPath = null, evidenceDir = null, records = null;
        var pos = new List<string>();
        for (int i = 0; i < args.Length; i++)
        {
            var a = args[i];
            string? Value() => i + 1 < args.Length ? args[++i] : null;
            if (a == "--root-protected") rootProtected = true;
            else if (a == "--root-sacl-protected") rootSaclProtected = true;   // independent of --root-protected (decision 4)
            else if (a == "--combined-write") combinedWrite = true;        // kept as a no-op (the default)
            else if (a == "--no-combined-write") combinedWrite = false;    // the two-write (split) path
            else if (a == "--write-order")
            {
                if (Value() is not ("sacl-first" or "dacl-first")) return Fail(stderr, "apply: --write-order needs sacl-first or dacl-first");
                order = args[i] == "dacl-first" ? WriteOrder.DaclFirst : WriteOrder.SaclFirst;
                orderGiven = true;
            }
            else if (a == "--resume") resume = true;
            else if (a == "--workers")
            {
                if (!int.TryParse(Value(), out workers) || workers < 1) return Fail(stderr, "apply: --workers needs a positive number");
            }
            else if (a == "--probe-dir") { if ((probeDir = Value()) is null) return Fail(stderr, "apply: --probe-dir needs a directory"); }
            else if (a == "--checkpoint") { if ((checkpointPath = Value()) is null) return Fail(stderr, "apply: --checkpoint needs a file"); }
            else if (a == "--records") { if ((records = Value()) is null) return Fail(stderr, "apply: --records needs a path, or - for stdout"); }
            else if (a == "--evidence-dir") { if ((evidenceDir = Value()) is null) return Fail(stderr, "apply: --evidence-dir needs a directory"); }
            else if (a.StartsWith('-')) return Fail(stderr, $"apply: unknown option {a}");
            else pos.Add(a);
        }
        if (pos.Count != 2) return Fail(stderr, "apply: needs PLAN.json and ROOT");
        if (resume && checkpointPath is null) return Fail(stderr, "apply: --resume needs --checkpoint");
        // The record file: FILE.records.jsonl with --checkpoint FILE, --records PATH's PATH, or a
        // timestamped default in the current directory (- is stdout, never a file). A new run
        // refuses an existing non-empty one: its lines belong to another run.
        string? recordsFile = records == "-" ? null
            : records ?? (checkpointPath is not null ? checkpointPath + ".records.jsonl" : null);
        if (recordsFile is not null && !resume && File.Exists(recordsFile) && new FileInfo(recordsFile).Length > 0)
            return Fail(stderr, $"apply: the record file {recordsFile} already exists and is not empty; pass --resume or choose another path");
        if (deps is null)
        {
            if (!OperatingSystem.IsWindows()) return Fail(stderr, "apply writes descriptors over SMB and runs only on Windows", 1);
            deps = CheckDeps.Windows();
        }
        string planPath = pos[0], root = pos[1];
        var planBytes = Plan.ReadBytes(planPath);
        var planSha = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(planBytes)).ToLowerInvariant();
        var plan = Plan.Parse(planBytes);

        var tree = deps.Tree(root);
        var checker = new Checker(plan, tree, RuleSelector.RootName(root), deps.Resolve,
            new WalkOptions(Apply: true, RootProtected: rootProtected, Order: order, RootSaclProtected: rootSaclProtected,
                CombinedWrite: combinedWrite));
        var privileges = new List<string> { "SeBackupPrivilege", "SeSecurityPrivilege" };
        try
        {
            foreach (var p in privileges) deps.EnablePrivilege(p);
            if (checker.SetsOwnerOrGroup)
            {
                deps.EnablePrivilege("SeRestorePrivilege");
                privileges.Add("SeRestorePrivilege");
            }
            else deps.DisablePrivilege("SeRestorePrivilege");
        }
        catch (Win32Exception e) { return Fail(stderr, $"apply: {e.Message} (Win32 error {e.NativeErrorCode}); nothing was written", 1); }

        // Only once the plan has resolved and the privileges are held, so a refusal leaves no
        // evidence or checkpoint behind. The evidence dir is checked first and created last, so a
        // refused checkpoint leaves no evidence, and a refused evidence dir no checkpoint. The
        // checkpoint is only checked (and, with --resume, loaded) here; its file is written once the
        // preflight passes, so a refused preflight leaves none and the same command can be rerun.
        if (evidenceDir is not null) Evidence.CheckDir(evidenceDir);
        // Checkpoint v2 binds the run's identity (7.1): the plan digest, the root, both root
        // protection flags, the resolved principal table (a name resolving differently on resume
        // refuses the resume, decision 20) and the S:AI rule the preflight confirms (4.3). The
        // checker exists at this point, so the table is resolved; Principals is a sorted
        // dictionary, and its ordinal key order is what is hashed. --write-order is deliberately
        // not bound (decision 11): a resume re-reads everything it does not skip.
        var principalsHash = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(
            System.Text.Encoding.UTF8.GetBytes(string.Join("", checker.Principals.Select(kv => $"{kv.Key}={kv.Value}\n"))))).ToLowerInvariant();
        using var checkpoint = checkpointPath is null ? null : new FileCheckpoint(checkpointPath,
            $"plan={planSha} root={root} root-protected={rootProtected} root-sacl-protected={rootSaclProtected} principals={principalsHash} sai-rule={(checker.SaclMode ? "protected-clear,unprotected-set" : "none")}", resume);
        using var evidence = evidenceDir is null ? null : new Evidence(evidenceDir);

        foreach (var (name, sid) in checker.Principals) stderr.WriteLine($"apply: principal {name} = {sid}");
        if (checkpoint is not null && resume) stderr.WriteLine($"apply: resuming; {checkpoint.Loaded} director(ies) already complete");

        ManifestShard? preflightShard = null;
        Manifest Manifest(string preflight, CheckSummary s, IReadOnlyList<string> reasons) => new(
            Guid.NewGuid().ToString("N"), "permissionreset-smb", typeof(Cli).Assembly.GetName().Version?.ToString(3) ?? "unknown",
            root, planPath, planSha, rootProtected, checker.Principals, privileges, preflight,
            OutcomeCounts(s), FormCounts(s), s.NotProcessed, s.Resumed, s.Stop, reasons,
            Shards: preflightShard is null ? null : [preflightShard],
            WriteOrder: order == WriteOrder.DaclFirst ? "dacl-first" : "sacl-first",
            WriteMode: combinedWrite ? "combined" : "split",
            SaclForms: checker.SaclMode ? SaclFormCounts(s) : null);

        // The combined write's NOTE, once, before any write, whenever it is in effect (the CLI
        // default): each two-part object is one write, it is unverified on hardware
        // (Q-SACL-COMBINED), and --no-combined-write selects the two-write path. With it an
        // explicitly given --write-order does nothing and gets its own NOTE rather than
        // dacl-first's. A plan without a sacl: rule has no two-part objects, so neither NOTE is
        // printed for it and it keeps the split path's messages.
        if (combinedWrite && checker.SaclMode)
        {
            stderr.WriteLine("apply: NOTE: each two-part object's DACL and SACL go in one combined write (the default); --no-combined-write selects the two-write path");
            if (orderGiven)
                stderr.WriteLine("apply: NOTE: --write-order has no effect without --no-combined-write: a two-part object is one write, not two ordered ones; it orders only the split path");
        }
        // dacl-first's NOTE, once, before any write (design 4.2, decision 11): the probe below
        // writes only the disposable object, but the flag orders the walk's tree writes.
        else if (order == WriteOrder.DaclFirst)
            stderr.WriteLine("apply: NOTE: --write-order dacl-first: each two-part object's access policy is written before its auditing, so if its SACL write fails after its DACL write, new access can go unaudited");

        // Preflight (design 4): the probe, before anything in the tree is written or has its SACL read.
        // On a sacl: plan it runs section 6's full SACL preflight: the bypass proof, the root's
        // desired SACL only after step 2 (checker.RootSacl runs inside the probe), and the
        // decision-18 preflight shard in the evidence directory. A plan without a sacl: rule runs
        // phase 2's preflight unchanged.
        if (checker.SaclMode) ReadTarget(deps, root, "apply", stderr, null);
        ProbeResult probe;
        try
        {
            if (probeDir is not null) deps.RequireProbeOnRootVolume(root, probeDir);
            var probeTree = probeDir is null ? tree : deps.Tree(probeDir);
            if (checker.SaclMode)
            {
                // Without an evidence directory the events still reach the operator, as NOTE lines
                // (decision 18), the way check prints them.
                using var probeShard = evidenceDir is null ? null : new ProbeShard(evidenceDir, checkDir: false);
                List<ProbeEvent>? collected = probeShard is null ? [] : null;
                // The shard's entry is taken even when the probe throws, so a refused preflight's
                // manifest still binds what the probe recorded (7.2).
                try
                {
                    probe = Preflight.Run(probeTree, "", checker.RootAcl(),
                        new SaclProbe(checker.RootSacl, ProbeMode.Apply, probeShard is not null ? probeShard.Record : collected!.Add));
                }
                finally { preflightShard = probeShard?.Entry(); }
                if (collected is not null) ReportProbe("apply", collected, probe, stdout, stderr);
            }
            else
                probe = Preflight.Run(probeTree, "", checker.RootAcl());
        }
        catch (Exception e) when (e is not OutOfMemoryException) { probe = new ProbeResult(false, $"preflight: {e.Message}", ""); }
        if (!probe.Passed)
        {
            var why = $"preflight refused: {probe.Detail}";
            stderr.WriteLine($"apply: {why}; nothing in the tree was written");
            evidence?.Close(Manifest(why, new CheckSummary(), [why]));
            return 1;
        }
        stderr.WriteLine($"apply: {probe.Detail}");
        try { checkpoint?.Start(); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            var why = $"checkpoint {checkpointPath}: {e.Message}";
            stderr.WriteLine($"apply: {why}; nothing in the tree was written");
            evidence?.Close(Manifest(probe.Detail, new CheckSummary(), [why]));
            return 1;
        }

        // As in check, the per-object records go to the run's record file through the batching
        // RecordWriter (one stream Write per batch of up to 1 MiB instead of one syscall per
        // line; same lines, same order, each line whole), while the evidence shard stays
        // synchronous in the emit call. The checkpoint goes over the writer's After markers: a
        // done line is persisted only after every record of the directory it covers is durably
        // flushed, so the checkpoint never leads the records (the hard-kill data loss this
        // closes). --records - keeps the old stdout behavior.
        Stream recordStream;
        string recordName;
        if (records == "-")
        {
            recordName = "-";
            recordStream = deps.RecordsStdout(stdout);
        }
        else
        {
            recordName = recordsFile ?? DefaultRecordsPath("apply");
            try
            {
                if (resume) RunControlState.TruncateTornTail(recordName);
                else DeleteEmptyRecordFile(recordName);
                recordStream = deps.OpenRecordsStream(recordName, resume);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                return Fail(stderr, $"apply: cannot open the record file: {e.Message}");
            }
        }
        var recordWriter = deps.MakeRecordWriter(recordStream);
        stderr.WriteLine($"apply: records: {recordName}");
        ICheckpoint? walkCheckpoint = checkpoint is null ? null : new DurableRecordCheckpoint(checkpoint, recordWriter);
        CheckSummary summary;
        try
        {
            summary = checker.Run(r =>
            {
                var path = FullPath(root, r.Path);
                recordWriter.Write(JsonSerializer.Serialize(r with { Path = path, Before = null, After = null }, Json));
                evidence?.Record(r, path);
            }, workers, walkCheckpoint);
            // The records must precede the summary (and the evidence manifest) in time, so flush
            // first. A late consumer write failure becomes the same "could not record" stop a
            // throwing WriteLine used to cause inside Checker's emit.
            try { recordWriter.Flush(); }
            catch (IOException e)
            {
                summary.Stop ??= $"could not record the records' final flush: {e.Message}. No further writes were started.";
            }
        }
        finally
        {
            try { recordWriter.Dispose(); } catch (IOException) { /* already reported as the run's stop */ }
        }

        PrintSummary(stderr, "apply", summary, checker.SaclMode);
        var reasons = new List<string>();
        if (summary.Stop is not null) reasons.Add(summary.Stop);
        if (summary.Count(Outcome.Error) > 0) reasons.Add($"{summary.Count(Outcome.Error)} object(s) failed");
        if (summary.Count(Outcome.Stopped) > 0) reasons.Add($"{summary.Count(Outcome.Stopped)} object(s) needed a write the stopped run did not make");
        if (summary.NotProcessed > 0) reasons.Add($"{summary.NotProcessed} director(ies) were not processed");
        foreach (var r in reasons) stderr.WriteLine($"apply: {r}");
        if (summary.Resumed > 0) stderr.WriteLine($"apply: {summary.Resumed} file(s) skipped, their directories complete in the checkpoint");
        stderr.WriteLine(reasons.Count == 0 ? "apply: complete" : "apply: incomplete");
        evidence?.Close(Manifest(probe.Detail, summary, reasons));
        return reasons.Count == 0 ? 0 : 1;
    }

    // A leftover empty record file is not another run's data (the parse already refused a
    // non-empty one): remove it so the CreateNew open of a new run succeeds.
    static void DeleteEmptyRecordFile(string path)
    {
        if (File.Exists(path) && new FileInfo(path).Length == 0) File.Delete(path);
    }

    // DefaultRecordsPath is the record file of a run with neither a state dir / checkpoint nor
    // --records: a UTC-timestamped name in the current directory.
    internal static string DefaultRecordsPath(string cmd) =>
        $"permissionreset-smb-{cmd}-records-{DateTime.UtcNow.ToString("yyyyMMdd'T'HHmmss'Z'", System.Globalization.CultureInfo.InvariantCulture)}.jsonl";

    static int PlanCmd(string[] args, TextWriter stdout, TextWriter stderr)
    {
        if (args.Length != 1) return Fail(stderr, "plan: needs exactly one PLAN.json");
        var plan = Plan.Load(args[0]);
        stdout.WriteLine($"plan schema {plan.Schema}, source {plan.Source}, {plan.Rules.Count} rule(s) plus default");
        foreach (var r in plan.Rules.Prepend(plan.Default))
        {
            var match = r.Match.Type.Length == 0 && r.Match.Pattern.Length == 0 ? "everything else" : $"{(r.Match.Type.Length == 0 ? "any" : r.Match.Type)} {r.Match.Pattern}".Trim();
            var dacl = r.Dacl is not null ? $"; dacl {r.Dacl.Count} ACE(s)" : "";
            stdout.WriteLine($"  {r.Label}: {match}{dacl}; sacl {(r.SaclSet ? (r.Sacl?.Count ?? 0) + " ACE(s)" : "untouched")}{(r.KeepDacl ? ", keeps DACL" : "")}");
        }
        if (plan.Exclude.Patterns.Count > 0) stdout.WriteLine($"  exclude: {string.Join(", ", plan.Exclude.Patterns)}");
        return 0;
    }
}

// DurableRecordCheckpoint is the ICheckpoint the walk sees on apply: a done line goes over the
// record writer's After marker, so it is persisted only after every record of the directory it
// covers is written and durably flushed (the checkpoint follows the records, never leads them).
// The other members pass straight through synchronously on the caller's thread: IsDone and
// TryGetCompareSacl are reads, and RecordCompareSacl must land before the directory's first write
// (smb/DESIGN-sacl-write.md 7.2), which an ordered marker could not promise. The writer thread is
// then the only writer of the inner checkpoint's done lines; it holds no other lock while it
// takes the checkpoint's.
sealed class DurableRecordCheckpoint(ICheckpoint inner, RecordWriter writer) : ICheckpoint
{
    public bool IsDone(string rel) => inner.IsDone(rel);
    public void Done(string rel) => writer.After(() => inner.Done(rel));
    public bool TryGetCompareSacl(string rel, out IReadOnlyList<Ace> sacl) => inner.TryGetCompareSacl(rel, out sacl);
    public void RecordCompareSacl(string rel, IReadOnlyList<Ace> sacl) => inner.RecordCompareSacl(rel, sacl);
}

// On a read, sacl_read records whether the SACL was requested: with --no-sacl an absent SACL means
// "not read", not "empty". On a failure there is no descriptor and no sacl_read; error says which
// step failed and why, and win32_error carries the Win32 code when there is one.
sealed record PrivilegeLine(string Privilege, bool Held, bool Enabled, string? Error);

sealed record InspectLine(string Path, Descriptor? Descriptor, bool? SaclRead, string? Error, int? Win32Error);

// CheckDeps is what check and apply need from the OS. Tests pass fakes so the CLI's records and
// exit codes are checked on any OS; Windows() is the real thing. Stop is the test seam of the run
// control plan (5.1): the CLI links it into the segment's token, so a test can stop a run from a
// fake-tree read hook. Alive, Identity and Elevated feed run.json and the resume's liveness check
// (plan 4.1, 5.2); their defaults are the real values, so tests on any OS are stable.
sealed record CheckDeps(Action<string> EnablePrivilege, Func<string, IWritableTree> Tree, Func<string, string?> Resolve,
    Action<string>? Disable = null, CancellationToken Stop = default,
    Func<int, DateTime, bool>? Alive = null, Func<string>? Identity = null, Func<bool>? Elevated = null,
    Func<string, bool, Stream>? OpenRecords = null, Func<Stream>? Stdout = null,
    Func<Stream, RecordWriter>? Writer = null,
    Func<string, VolumeFacts?>? Volume = null)
{
    // RequireProbeOnRootVolume throws when a --probe-dir is not provably on ROOT's volume (ProbeVolume,
    // plan 7.8). Without a Volume reader (a test that gives none) only ROOT or under ROOT passes.
    public void RequireProbeOnRootVolume(string root, string probe)
    {
        var d = ProbeVolume.Decide(root, probe, Volume ?? (_ => null));
        if (!d.Accepted) throw new InvalidOperationException(d.Reason);
    }

    public void DisablePrivilege(string name) => Disable?.Invoke(name);

    // MakeRecordWriter builds the run's record writer; tests pass Writer to shrink the queue and
    // the byte batch, so a small tree still exercises many stream writes.
    public RecordWriter MakeRecordWriter(Stream stream) => Writer?.Invoke(stream) ?? new RecordWriter(stream);

    // OpenRecordsStream opens the record file: the real file is a FileStream with a 1 MiB buffer
    // (append on a resume, else CreateNew — the CLI refused an existing non-empty file at parse).
    // Tests pass OpenRecords to inject slow, observing or failing streams.
    public Stream OpenRecordsStream(string path, bool append) =>
        OpenRecords?.Invoke(path, append)
        ?? new FileStream(path, append ? FileMode.Append : FileMode.CreateNew, FileAccess.Write, FileShare.Read, 1 << 20);

    // RecordsStdout is the stream behind "--records -": the real raw stdout with a 1 MiB buffer
    // (its flush is a plain Flush, no fsync); tests get an adapter to the TextWriter they passed.
    public Stream RecordsStdout(TextWriter stdout) =>
        Stdout?.Invoke() ?? new TextWriterStream(stdout);

    public string UserIdentity() => Identity?.Invoke() ?? $"{Environment.UserDomainName}\\{Environment.UserName}";

    public bool IsElevated() => Elevated?.Invoke() ?? IsElevatedReal();

    // ProcessAlive is the resume's second-process check (plan 5.2, step 1): the segment's process
    // counts as the same one only when its start time matches too, so a reused pid is not it. The
    // default runs on any OS; tests inject a stub.
    public bool ProcessAlive(int pid, DateTime startUtc)
    {
        if (Alive is not null) return Alive(pid, startUtc);
        try
        {
            using var p = System.Diagnostics.Process.GetProcessById(pid);
            return Math.Abs((p.StartTime.ToUniversalTime() - startUtc).TotalSeconds) < 60;
        }
        catch { return false; }
    }

    static bool IsElevatedReal() => OperatingSystem.IsWindows() && Win32Security.IsElevated();

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    public static CheckDeps Windows() => new(Win32Security.EnablePrivilege, root => new Win32Tree(root), Win32Tree.Resolve, Win32Security.DisablePrivilege,
        Elevated: Win32Security.IsElevated, Volume: Win32Volume.Read, Stdout: () => new BufferedStream(Console.OpenStandardOutput(), 1 << 20));
}

using System.Diagnostics;
using PermissionReset.Smb.Gui.Services;
using PermissionReset.Smb.Gui.ViewModels;

namespace PermissionReset.Smb.Gui.Tests;

public sealed class LiveRunViewModelTests : TempDirTests
{
    static string Rec(string outcome, string path = "C:\\d\\f") =>
        $"{{\"path\":\"{path.Replace("\\", "\\\\")}\",\"is_dir\":false,\"rule\":\"default\",\"form\":\"inherits\",\"outcome\":\"{outcome}\",\"detail\":\"d\"}}";

    string Records => Path.Combine(Temp, "records.jsonl");

    [Fact]
    public async Task StatusJson_DrivesTheCountsAndTheProgress()
    {
        File.WriteAllText(Path.Combine(Temp, "status.json"),
            "{\"state\":\"running\",\"objects\":500,\"rate_per_sec\":40,\"outcomes\":{\"ok\":400,\"write\":90,\"error\":10},\"current\":[\"d\\\\x\"],\"previous_total\":1000}");
        var live = new LiveRunViewModel();
        live.Begin(Temp, null, null);
        await live.PollAsync();
        Assert.Equal(500, live.Objects);
        Assert.Equal(40, live.RatePerSec);
        Assert.Equal(90, live.Tiles.Single(t => t.Name == "write").Count);
        Assert.Equal(0.5, live.Progress);
        Assert.Equal("50% · from the previous check of this plan on this target (1,000 objects)", live.ProgressText);
        Assert.Equal("d\\x", live.NowIn);
    }

    [Fact]
    public async Task WithoutPreviousTotal_ThereIsNoPercentageAndNoInventedTotal()
    {
        File.WriteAllText(Path.Combine(Temp, "status.json"), "{\"state\":\"running\",\"objects\":500,\"outcomes\":{\"ok\":500}}");
        var live = new LiveRunViewModel();
        live.Begin(Temp, null, null);
        await live.PollAsync();
        Assert.Null(live.Progress);
        Assert.Equal("", live.ProgressText);
    }

    [Fact]
    public async Task RecordsOnly_AreCountedAsALiveTally()
    {
        File.WriteAllLines(Records, [Rec("written"), Rec("written"), Rec("error"), Rec("ok")]);
        var live = new LiveRunViewModel();
        live.Begin(null, Records, null);
        await live.PollAsync();
        Assert.Equal(4, live.Objects);
        Assert.Equal(2, live.Tiles.Single(t => t.Name == "written").Count);
        Assert.Equal(1, live.Tiles.Single(t => t.Name == "error").Count);
        Assert.Contains("live tally", live.TallySource);
    }

    // Robert's G-1.2 bug: an apply has no status.json, so Objects per second stayed 0 for the whole apply.
    [Fact]
    public async Task AnApply_ShowsALiveRate_FromTheRecordsOverTheTimeSoFar()
    {
        File.WriteAllLines(Records, Enumerable.Range(0, 100).Select(_ => Rec("written")));
        var live = new LiveRunViewModel { Now = () => TimeSpan.FromSeconds(4) };
        live.Begin(null, Records, null);
        Assert.Equal(0, live.RatePerSec);
        await live.PollAsync();
        Assert.Equal(100, live.Objects);
        Assert.Equal(25, live.RatePerSec);
        File.AppendAllLines(Records, Enumerable.Range(0, 100).Select(_ => Rec("written")));
        live.Now = () => TimeSpan.FromSeconds(5);
        await live.PollAsync();
        Assert.Equal(40, live.RatePerSec);
    }

    [Fact]
    public async Task OnlyWriteAndError_FiltersAndIsReversible()
    {
        File.WriteAllLines(Records, [Rec("ok", "C:\\a"), Rec("write", "C:\\b"), Rec("follows", "C:\\c"), Rec("error", "C:\\d"), Rec("keep", "C:\\e")]);
        var live = new LiveRunViewModel();
        live.Begin(null, Records, null);
        await live.PollAsync();
        Assert.Equal(["C:\\b", "C:\\d"], live.Rows.Select(r => r.Path));
        live.OnlyWriteAndError = false;
        Assert.Equal(5, live.Rows.Count);
        live.OnlyWriteAndError = true;
        Assert.Equal(2, live.Rows.Count);
    }

    [Fact]
    public async Task TheTailKeepsOnlyTheLast500_AndNewerRowsFollow()
    {
        File.WriteAllLines(Records, Enumerable.Range(0, 700).Select(i => Rec("write", $"C:\\p{i}")));
        var live = new LiveRunViewModel();
        live.Begin(null, Records, null);
        await live.PollAsync();
        Assert.Equal(LiveRunViewModel.MaxRows, live.Rows.Count);
        Assert.Equal("C:\\p200", live.Rows[0].Path);
        Assert.Equal("C:\\p699", live.Rows[^1].Path);
        File.AppendAllLines(Records, [Rec("error", "C:\\late")]);
        await live.PollAsync();
        Assert.Equal(LiveRunViewModel.MaxRows, live.Rows.Count);
        Assert.Equal("C:\\p201", live.Rows[0].Path);
        Assert.Equal("C:\\late", live.Rows[^1].Path);
        Assert.Equal(701, live.Objects);
    }

    [Fact]
    public async Task APartialRecordLine_WaitsForItsNewline()
    {
        File.WriteAllText(Records, Rec("write", "C:\\whole") + "\n" + Rec("write", "C:\\half"));
        var live = new LiveRunViewModel();
        live.Begin(null, Records, null);
        await live.PollAsync();
        Assert.Single(live.Rows);
        File.AppendAllText(Records, "\n");
        await live.PollAsync();
        Assert.Equal(2, live.Rows.Count);
    }

    [Fact]
    public async Task TheLogPane_ShowsTheTailOfTheChildsOutput()
    {
        var log = Path.Combine(Temp, "c.log");
        File.WriteAllLines(log, Enumerable.Range(0, 400).Select(i => $"line {i}"));
        var live = new LiveRunViewModel();
        live.Begin(null, null, log);
        await live.PollAsync();
        var lines = live.LogText.Split(Environment.NewLine);
        Assert.Equal(300, lines.Length);
        Assert.Equal("line 399", lines[^1]);
        Assert.Equal("line 100", lines[0]);
    }

    [Fact]
    public async Task Begin_ClearsThePreviousRun()
    {
        File.WriteAllLines(Records, [Rec("write")]);
        var live = new LiveRunViewModel();
        live.Begin(null, Records, null);
        await live.PollAsync();
        Assert.Single(live.Rows);
        live.Begin(null, null, null);
        Assert.Empty(live.Rows);
        Assert.Equal(0, live.Objects);
        Assert.All(live.Tiles, t => Assert.Equal(0, t.Count));
    }

    [Fact]
    public void WrittenAndStopped_AppearOnlyOnceTheyHappen()
    {
        var live = new LiveRunViewModel();
        Assert.False(live.Tiles.Single(t => t.Name == "written").Visible);
        Assert.False(live.Tiles.Single(t => t.Name == "stopped").Visible);
        Assert.True(live.Tiles.Single(t => t.Name == "error").Visible);      // a zero error count is shown as a zero
        live.Tiles.Single(t => t.Name == "written").Count = 1;
        Assert.True(live.Tiles.Single(t => t.Name == "written").Visible);
    }

    [Theory]
    [InlineData(0, "0:00")]
    [InlineData(65, "1:05")]
    [InlineData(3725, "1:02:05")]
    public void Elapsed_IsFormatted(int seconds, string expected) =>
        Assert.Equal(expected, LiveRunViewModel.FormatElapsed(TimeSpan.FromSeconds(seconds)));
}

// CmdProcessHost against real processes: the quoting, the redirect files the child owns, the exit
// code, and the force stop. These run on Windows, where the console runs.
public sealed class CmdProcessHostTests : TempDirTests
{
    static string Cmd => Path.Combine(Environment.SystemDirectory, "cmd.exe");

    [Fact]
    public async Task ChildOwnsItsLogs_StdoutAndStderrSeparately()
    {
        var host = new CmdProcessHost();
        var run = host.Start(new CommandLine(Cmd, ["/c", "echo out line & echo err line 1>&2"]),
            Path.Combine(Temp, "o.txt"), Path.Combine(Temp, "e.txt"));
        Assert.Equal(0, await run.Exited.WaitAsync(TimeSpan.FromSeconds(20)));
        Assert.Equal("out line", File.ReadAllText(Path.Combine(Temp, "o.txt")).Trim());
        Assert.Equal("err line", File.ReadAllText(Path.Combine(Temp, "e.txt")).Trim());
    }

    [Fact]
    public async Task SamePath_MergesBothStreams()
    {
        var log = Path.Combine(Temp, "both.log");
        var run = new CmdProcessHost().Start(new CommandLine(Cmd, ["/c", "echo a & echo b 1>&2"]), log, log);
        Assert.Equal(0, await run.Exited.WaitAsync(TimeSpan.FromSeconds(20)));
        var text = File.ReadAllText(log);
        Assert.Contains("a", text);
        Assert.Contains("b", text);
    }

    [Fact]
    public async Task ExitCode_PassesThrough()
    {
        var run = new CmdProcessHost().Start(new CommandLine(Cmd, ["/c", "exit 7"]), Path.Combine(Temp, "o"), Path.Combine(Temp, "o"));
        Assert.Equal(7, await run.Exited.WaitAsync(TimeSpan.FromSeconds(20)));
    }

    [Fact]
    public async Task PathsWithSpacesAmpersandsAndParentheses_WorkForLogsAndArguments()
    {
        // attrib.exe takes the path as data: it exits 0 only if it received exactly this file name.
        var dir = Directory.CreateDirectory(Path.Combine(Temp, "R&D (copy) share")).FullName;
        var file = Path.Combine(dir, "a b.txt");
        File.WriteAllText(file, "x");
        var log = Path.Combine(dir, "my run.log");
        var attrib = Path.Combine(Environment.SystemDirectory, "attrib.exe");
        var run = new CmdProcessHost().Start(new CommandLine(attrib, [file]), log, log);
        Assert.Equal(0, await run.Exited.WaitAsync(TimeSpan.FromSeconds(20)));
        Assert.Contains("a b.txt", File.ReadAllText(log));
    }

    [Fact]
    public async Task ForceStop_EndsTheWholeTree()
    {
        var ping = Path.Combine(Environment.SystemDirectory, "ping.exe");
        var pingLog = Path.Combine(Temp, "p");
        var run = new CmdProcessHost().Start(new CommandLine(ping, ["-n", "120", "127.0.0.1"]), pingLog, pingLog);
        await Task.Delay(500);
        Assert.False(run.Exited.IsCompleted);
        var clock = Stopwatch.StartNew();
        run.Kill();
        await run.Exited.WaitAsync(TimeSpan.FromSeconds(20));
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(15));

        // ping writes a line a second. If only cmd.exe had been killed, ping would keep appending.
        await Task.Delay(300);
        var size = new FileInfo(pingLog).Length;
        await Task.Delay(2500);
        Assert.Equal(size, new FileInfo(pingLog).Length);
    }

    [Fact]
    public void PercentInAPath_IsRefusedBeforeAnythingStarts()
    {
        var ex = Assert.Throws<InvalidOperationException>(() =>
            new CmdProcessHost().Start(new CommandLine(Cmd, ["/c", "echo 100%done"]), Path.Combine(Temp, "o"), Path.Combine(Temp, "o")));
        Assert.Contains("percent", ex.Message);
    }

    [Fact]
    public void ALogPathWithAPercent_IsRefused() =>
        Assert.Throws<InvalidOperationException>(() =>
            new CmdProcessHost().Start(new CommandLine(Cmd, ["/c", "echo x"]), Path.Combine(Temp, "100%.log"), Path.Combine(Temp, "100%.log")));
}


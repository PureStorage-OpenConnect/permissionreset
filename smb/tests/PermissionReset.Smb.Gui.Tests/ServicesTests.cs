using System.Text.Json;
using PermissionReset.Smb.Gui.Services;
using PermissionReset.Smb.Gui.ViewModels;

namespace PermissionReset.Smb.Gui.Tests;

public sealed class CommandLineTests
{
    [Theory]
    [InlineData("plain", "plain")]
    [InlineData("has space", "\"has space\"")]
    [InlineData("", "\"\"")]
    [InlineData("C:\\dir with space\\", "\"C:\\dir with space\\\\\"")]       // trailing backslash is doubled before the closing quote
    [InlineData("C:\\dir\\", "C:\\dir\\")]                                   // no space: nothing to wrap, backslash stays literal
    [InlineData("say \"hi\"", "\"say \\\"hi\\\"\"")]
    [InlineData("\\\\srv\\share name\\x", "\"\\\\srv\\share name\\x\"")]
    public void Quote_IsTheCommandLineToArgvRule(string arg, string expected) =>
        Assert.Equal(expected, CommandLine.Quote(arg));

    [Fact]
    public void Display_IsTheLineTheProcessIsStartedFrom() =>
        Assert.Equal("\"C:\\Program Files\\x\\permissionreset-smb.exe\" check --state-dir \"C:\\run dir\\check-1\" \\\\srv\\share",
            new CommandLine("C:\\Program Files\\x\\permissionreset-smb.exe", ["check", "--state-dir", "C:\\run dir\\check-1", "\\\\srv\\share"]).Display);

    [Theory]
    [InlineData("C:\\data\\100%done")]
    [InlineData("C:\\%TEMP%\\x")]
    public void ShellProblem_RefusesPercent_BecauseCmdWouldExpandIt(string path)
    {
        var problem = new CommandLine("C:\\x.exe", ["check", path]).ShellProblem();
        Assert.NotNull(problem);
        Assert.Contains("percent", problem);
    }

    [Fact]
    public void ShellProblem_RefusesQuotesAndControlCharacters()
    {
        Assert.NotNull(new CommandLine("C:\\x.exe", ["a\"b"]).ShellProblem());
        Assert.NotNull(new CommandLine("C:\\x.exe", ["a\nb"]).ShellProblem());
    }

    [Fact]
    public void ShellProblem_AllowsOrdinaryPaths_IncludingAmpersandsAndSpaces() =>
        Assert.Null(new CommandLine("C:\\Program Files\\x.exe", ["check", "\\\\srv\\R&D share\\a b"]).ShellProblem());
}

public sealed class CommandBuilderTests
{
    static readonly ToolPaths Tools = new("C:\\t\\permissionreset-smb.exe", "C:\\t\\build-spec.exe");

    [Fact]
    public void EveryCommandUsesOnlyDocumentedFlags_InTheOrderTheCliParses()
    {
        var b = new CommandBuilder(Tools, 8);
        Assert.Equal(["--smb-plan", "s.yaml"], b.BuildPlan("s.yaml").Args);
        Assert.Equal(["plan", "p.json"], b.PlanSummary("p.json").Args);
        Assert.Equal(["check", "--state-dir", "d", "--workers", "8", "p.json", "R"], b.Check("p.json", "R", "d").Args);
        Assert.Equal(["check", "--state-dir", "d", "--resume", "--workers", "8", "p.json", "R"], b.Check("p.json", "R", "d", resume: true).Args);
        Assert.Equal(["check", "--validate", "--state-dir", "d", "--workers", "8", "p.json", "R"], b.Validate("p.json", "R", "d").Args);
        Assert.Equal(["apply", "--checkpoint", "c", "--records", "r", "--workers", "8", "p.json", "R"], b.Apply("p.json", "R", "c", "r").Args);
        Assert.Equal(["apply", "--checkpoint", "c", "--records", "r", "--resume", "--workers", "8", "p.json", "R"], b.Apply("p.json", "R", "c", "r", resume: true).Args);
    }

    [Fact]
    public void NoCommandCarriesASaclOrOverrideFlag()
    {
        var b = new CommandBuilder(Tools, 16);
        var all = new[] { b.BuildPlan("s"), b.PlanSummary("p"), b.Check("p", "R", "d"), b.Validate("p", "R", "d"), b.Apply("p", "R", "c", "r"), b.Apply("p", "R", "c", "r", true) }
            .SelectMany(c => c.Args).Where(a => a.StartsWith("--")).ToHashSet();
        Assert.Subset(new HashSet<string> { "--smb-plan", "--state-dir", "--resume", "--workers", "--validate", "--checkpoint", "--records" }, all);
    }

    [Theory]
    [InlineData("\\\\array01.example.com\\eng", "eng")]
    [InlineData("\\\\array01.example.com\\eng\\dept\\", "dept")]
    [InlineData("C:\\data\\tree", "tree")]
    [InlineData("C:\\data\\tree\\\\", "tree")]
    [InlineData("D:\\", "D:")]
    [InlineData("  E:\\x  ", "x")]
    public void ConfirmationPhrase_IsTheLastPartOfTheRoot(string root, string phrase) =>
        Assert.Equal(phrase, CommandBuilder.ConfirmationPhrase(root));

    [Fact]
    public void ToolPaths_ReportsWhatIsMissing()
    {
        var dir = Path.Combine(Path.GetTempPath(), "prsmb-tools-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var tools = ToolPaths.In(dir);
            Assert.Equal(2, tools.Missing().Count);
            File.WriteAllText(tools.Cli, "");
            Assert.Single(tools.Missing());
            Assert.Contains("build-spec.exe", tools.Missing()[0]);
            File.WriteAllText(tools.BuildSpec, "");
            Assert.Empty(tools.Missing());
        }
        finally { Directory.Delete(dir, true); }
    }
}

public sealed class FileTailTests : TempDirTests
{
    string File_ => Path.Combine(Temp, "t.log");

    [Fact]
    public void MissingFile_IsEmpty_NotAnError() =>
        Assert.Empty(new FileTail(File_).ReadLines(1024, out _));

    [Fact]
    public void ReturnsOnlyCompleteLines_AndTheRestWhenItsNewlineArrives()
    {
        var tail = new FileTail(File_);
        File.WriteAllText(File_, "one\ntwo\nthr");
        Assert.Equal(["one", "two"], tail.ReadLines(1024, out _));
        File.AppendAllText(File_, "ee\r\nfour\n");
        Assert.Equal(["three", "four"], tail.ReadLines(1024, out _));
        Assert.Empty(tail.ReadLines(1024, out var n));
        Assert.Equal(0, n);
    }

    [Fact]
    public void ReadsWhileTheWriterStillHoldsTheFileOpen()
    {
        using var writer = new FileStream(File_, FileMode.Create, FileAccess.Write, FileShare.Read);
        writer.Write("a\nb\n"u8);
        writer.Flush();
        Assert.Equal(["a", "b"], new FileTail(File_).ReadLines(1024, out _));
    }

    [Fact]
    public void ALongLineSplitAcrossReads_IsReassembled()
    {
        var tail = new FileTail(File_);
        File.WriteAllText(File_, new string('x', 100) + "\nnext\n");
        var first = tail.ReadLines(40, out _);          // 40 bytes of the first line
        Assert.Empty(first);
        var rest = tail.ReadLines(1024, out _);
        Assert.Equal([new string('x', 100), "next"], rest);
    }

    [Fact]
    public void ATruncatedFile_StartsOver()
    {
        var tail = new FileTail(File_);
        File.WriteAllText(File_, "long first content\nmore\n");
        tail.ReadLines(1024, out _);
        File.WriteAllText(File_, "new\n");
        Assert.Equal(["new"], tail.ReadLines(1024, out _));
    }

    [Fact]
    public void Utf8_IsDecodedAcrossTheBufferEdge()
    {
        var tail = new FileTail(File_);
        File.WriteAllText(File_, "é\n");               // two bytes
        Assert.Empty(tail.ReadLines(1, out _));         // one byte in: half the character, no line yet
        Assert.Equal(["é"], tail.ReadLines(1024, out _));
    }
}

public sealed class RunFilesTests : TempDirTests
{
    [Fact]
    public void RecordRow_ParsesTheCliRecord()
    {
        var r = RecordRow.Parse("{\"path\":\"C:\\\\d\\\\f.txt\",\"is_dir\":false,\"rule\":\"default\",\"form\":\"protected\",\"outcome\":\"write\",\"detail\":\"stored ACL is unprotected, want protected\"}")!;
        Assert.Equal("write", r.Outcome);
        Assert.Equal("C:\\d\\f.txt", r.Path);
        Assert.Equal("file", r.Kind);
        Assert.Equal("protected", r.Form);
        Assert.Equal("default", r.Rule);
    }

    [Theory]
    [InlineData("")]
    [InlineData("not json")]
    [InlineData("{\"probe\":{\"ok\":true}}")]       // the preflight's line is not a record
    [InlineData("[1,2]")]
    [InlineData("{\"path\":\"x\"")]                // a torn line
    public void RecordRow_SkipsWhatIsNotARecord(string line) => Assert.Null(RecordRow.Parse(line));

    [Fact]
    public void RunStatus_ReadsTheCliStatusFile()
    {
        File.WriteAllText(Path.Combine(Temp, "status.json"),
            "{\"run_id\":\"r\",\"segment\":2,\"state\":\"running\",\"objects\":1284550,\"outcomes\":{\"ok\":1201377,\"write\":412,\"error\":9},\"not_processed\":0,\"dirs_queued\":3120,\"dirs_done\":88421,\"rate_per_sec\":4920,\"current\":[\"a\",\"b\"],\"previous_total\":2071388}");
        var s = RunStatus.Read(Temp)!;
        Assert.Equal("running", s.State);
        Assert.Equal(1284550, s.Objects);
        Assert.Equal(4920, s.RatePerSec);
        Assert.Equal(412, s.Count("write"));
        Assert.Equal(0, s.Count("follows"));
        Assert.Equal(["a", "b"], s.Current);
        Assert.Equal(2071388, s.PreviousTotal);
    }

    [Fact]
    public void RunStatus_WithoutPreviousTotal_HasNone()
    {
        File.WriteAllText(Path.Combine(Temp, "status.json"), "{\"state\":\"running\",\"objects\":5,\"outcomes\":{}}");
        Assert.Null(RunStatus.Read(Temp)!.PreviousTotal);
    }

    [Fact]
    public void RunStatus_MissingOrTornFile_IsNull_NotAnError()
    {
        Assert.Null(RunStatus.Read(Temp));
        File.WriteAllText(Path.Combine(Temp, "status.json"), "{\"state\":\"run");
        Assert.Null(RunStatus.Read(Temp, attempts: 1));
    }

    [Fact]
    public void RunStatus_ReadsWhileTheCliHoldsTheFile()
    {
        var f = Path.Combine(Temp, "status.json");
        using var w = new FileStream(f, FileMode.Create, FileAccess.Write, FileShare.Read);
        w.Write("{\"state\":\"running\",\"objects\":3,\"outcomes\":{}}"u8);
        w.Flush();
        Assert.Equal(3, RunStatus.Read(Temp)!.Objects);
    }

    [Theory]
    [InlineData("{\"schema\":2}", null)]
    [InlineData("{\"schema\":3}", null)]
    [InlineData("{\"schema\":1}", "schema 1")]
    [InlineData("{\"schema\":4}", "schema 4")]
    [InlineData("{}", "no schema")]
    [InlineData("nonsense", "no schema")]
    [InlineData("", "no schema")]
    public void PlanInfo_AcceptsSchemaTwoAndThree(string json, string? refusalContains)
    {
        var f = Path.Combine(Temp, "plan.json");
        File.WriteAllText(f, json);
        var refusal = PlanInfo.Read(f).Refusal;
        if (refusalContains is null) Assert.Null(refusal);
        else Assert.Contains(refusalContains, refusal);
    }

    [Fact]
    public void PlanInfo_MissingFile_IsRefused() => Assert.NotNull(PlanInfo.Read(Path.Combine(Temp, "none.json")).Refusal);

    [Fact]
    public void CheckResult_TextNamesEveryCount()
    {
        var t = new CheckResult(10, 4, 3, 2, 1, 0, 0, 0).Text;
        Assert.Contains("10 objects checked", t);
        Assert.Contains("3 need their own write", t);
        Assert.Contains("2 follow", t);
    }

    [Fact]
    public void RunFolder_NamesAreUniquePerStart_AndCheckDirsAreNeverReused()
    {
        var now = new DateTime(2026, 12, 1, 3, 4, 5, DateTimeKind.Utc);
        var a = RunFolder.Create(Temp, now);
        var b = RunFolder.Create(Temp, now);
        Assert.NotEqual(a.Path, b.Path);
        Assert.EndsWith("20261201T030405Z", a.Path);
        Assert.Equal(a.PeekStep("check"), a.PeekStep("check"));
        var first = a.NextStep("check");
        var second = a.NextStep("check");
        Assert.NotEqual(first.Dir, second.Dir);
        Assert.Equal(Path.Combine(a.Path, "check-1.log"), first.Log);
        Assert.Equal(Path.Combine(a.Path, "validate-1"), a.NextStep("validate").Dir);
        Assert.NotEqual(a.ResumeLog(first.Dir), a.ResumeLog(first.Dir));
    }
}

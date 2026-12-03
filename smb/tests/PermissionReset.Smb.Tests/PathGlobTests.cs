using System.Text.Json;
using System.Text.Json.Serialization;
using PermissionReset.Smb.Core;

namespace PermissionReset.Smb.Tests;

// The vectors are internal/spec/testdata/pathglob_vectors.json, shared with the Go matcher
// (internal/spec/pathglob_test.go), so the two implementations cannot drift.
public class PathGlobTests
{
    record Vector(
        [property: JsonPropertyName("pattern")] string Pattern,
        [property: JsonPropertyName("path")] string Path,
        [property: JsonPropertyName("case_insensitive")] bool CI,
        [property: JsonPropertyName("match")] bool Match);

    record Vectors(
        [property: JsonPropertyName("vectors")] List<Vector> Match,
        [property: JsonPropertyName("invalid")] List<string> Invalid);

    static Vectors Load()
    {
        var path = Path.Combine(AppContext.BaseDirectory, "testdata", "pathglob_vectors.json");
        var v = JsonSerializer.Deserialize<Vectors>(File.ReadAllText(path))!;
        Assert.NotEmpty(v.Match);
        Assert.True(v.Match.Count >= 40, $"pathglob_vectors.json carries {v.Match.Count} vectors, want at least 40");
        Assert.NotEmpty(v.Invalid);
        return v;
    }

    public static IEnumerable<object[]> MatchVectors() =>
        Load().Match.Select(v => new object[] { v.Pattern, v.Path, v.CI, v.Match });

    public static IEnumerable<object[]> InvalidPatterns() =>
        Load().Invalid.Select(p => new object[] { p });

    [Theory]
    [MemberData(nameof(MatchVectors))]
    public void MatchesGo(string pattern, string path, bool ci, bool want) =>
        Assert.Equal(want, PathGlob.Match(pattern, path, ci));

    [Theory]
    [MemberData(nameof(InvalidPatterns))]
    public void RefusesWhatGoRefuses(string pattern) => Assert.NotNull(PathGlob.Validate(pattern));

    [Theory]
    [InlineData("**")]
    [InlineData("Finance")]
    [InlineData("Finance/**")]
    [InlineData("**/Payroll")]
    [InlineData("Finance/*/Payroll")]
    [InlineData("a/**/b")]
    public void AcceptsWhatGoAccepts(string pattern) => Assert.Null(PathGlob.Validate(pattern));
}

namespace PermissionReset.Smb.Core;

// PathGlob is the matcher for a rule's match.path: a glob over the path of an object relative to
// the run root, with '/' separators and "" naming the root itself. internal/spec/pathglob.go is
// the same matcher in Go, and both are tested against the same vectors
// (internal/spec/testdata/pathglob_vectors.json) so the two cannot drift.
//
// Syntax: each segment is one GoGlob (Go's filepath.Match syntax; '*' never crosses '/'), and "**"
// as a whole segment matches zero or more segments, so "Finance/**" matches "Finance" itself and
// everything under it. Validate refuses at plan load what the Go loader refuses at spec load: a
// backslash, a leading '/', an empty segment, '.' or '..' segments, '**' inside a segment, and a
// segment glob GoGlob cannot compile.
//
// Case: plans are SMB, so matching is case-insensitive: each character folds with
// char.ToLowerInvariant on both sides (Go's port uses unicode.ToLower per rune).
public static class PathGlob
{
    // Validate returns null for a usable pattern, else the refusal text Plan.Parse wraps in a
    // PlanException. The messages name the same rule the Go validator names.
    public static string? Validate(string pattern)
    {
        if (pattern.Length == 0) return "empty path pattern";
        if (pattern.Contains('\\')) return $"path pattern \"{pattern}\" contains a backslash: paths are relative to the run root with '/' separators";
        if (pattern.StartsWith('/')) return $"path pattern \"{pattern}\" starts with '/': paths are relative to the run root";
        foreach (var seg in pattern.Split('/'))
        {
            if (seg.Length == 0) return $"path pattern \"{pattern}\" has an empty segment (a '//' or a trailing '/')";
            if (seg is "." or "..") return $"path pattern \"{pattern}\" has a \"{seg}\" segment: paths are relative to the run root and never leave it";
            if (seg.Contains("**") && seg != "**") return $"path pattern \"{pattern}\": '**' is only allowed as a whole segment, not inside \"{seg}\"";
            if (seg != "**" && !GoGlob.IsValid(seg)) return $"path pattern \"{pattern}\": invalid glob in segment \"{seg}\"";
        }
        return null;
    }

    // Match reports whether pattern matches path (the object's root-relative path with '/'
    // separators, "" for the root). ci lower-cases both sides invariantly first.
    public static bool Match(string pattern, string path, bool ci)
    {
        var pat = pattern.Split('/');
        string[] segs = path.Length == 0 ? [] : path.Split('/');
        if (ci)
        {
            pat = pat.Select(Fold).ToArray();
            segs = segs.Select(Fold).ToArray();
        }
        return MatchSegs(pat, segs);
    }

    static string Fold(string s) => string.Create(s.Length, s, static (span, src) =>
    {
        for (int i = 0; i < src.Length; i++) span[i] = char.ToLowerInvariant(src[i]);
    });

    static bool MatchSegs(string[] pat, string[] path)
    {
        if (pat.Length == 0) return path.Length == 0;
        if (pat[0] == "**")
        {
            // '**' consumes zero or more segments; the first consumption count that lets the
            // rest match wins.
            for (int i = 0; i <= path.Length; i++)
            {
                if (MatchSegs(pat[1..], path[i..])) return true;
            }
            return false;
        }
        if (path.Length == 0) return false;
        return GoGlob.Match(pat[0], path[0]) && MatchSegs(pat[1..], path[1..]);
    }
}

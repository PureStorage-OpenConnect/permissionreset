using PermissionReset.Smb.Core;

namespace PermissionReset.Smb.Gui.Services;

public enum BadgeState { NotRead, Reading, Read, Failed }

// A tree row's badge: the stored form of its DACL and whether it carries audit entries, exactly as
// Core's AceDescriber.Form reads them from the descriptor `inspect` returned. A row that has not been
// read shows "not read"; the console never guesses a form (open question 13).
public sealed record Badge(BadgeState State, DaclForm? Form = null, bool Audited = false, string? Error = null)
{
    public static readonly Badge NotRead = new(BadgeState.NotRead);

    public string Text => State switch
    {
        BadgeState.Read => AceDescriber.FormLabel(Form!.Value),
        BadgeState.Failed => "unreadable",
        BadgeState.Reading => "reading…",
        _ => "not read",
    };

    // Which colored pair the chip uses: inherits, mixed, protected, or the neutral unread one.
    public string Kind => State switch
    {
        BadgeState.Read => Form switch { DaclForm.Inherits => "inherits", DaclForm.Protected => "protected", _ => "mixed" },
        BadgeState.Failed => "failed",
        _ => "unread",
    };
}

// BadgeLoader is the lazy tree badge of open question 13. The view says which rows are on screen (and
// one screen ahead); the loader reads only those, in one `inspect` call of at most BatchSize paths,
// caches the answer by path for the session, and cancels the call when the operator scrolls on. A
// row it has not read stays "not read".
public sealed class BadgeLoader(Inspector inspector)
{
    public const int MaxPaths = Inspector.BatchSize;

    readonly Dictionary<string, Badge> cache = new(StringComparer.OrdinalIgnoreCase);
    readonly HashSet<string> reading = new(StringComparer.OrdinalIgnoreCase);
    CancellationTokenSource? current;

    // Raised for each path whose badge changed (reading, read, failed, or back to not read).
    public event Action<string, Badge>? Changed;

    public int CachedCount => cache.Count;

    public Badge Get(string path) =>
        cache.TryGetValue(path, out var b) ? b : reading.Contains(path) ? new Badge(BadgeState.Reading) : Badge.NotRead;

    public void Clear()
    {
        current?.Cancel();
        cache.Clear();
        reading.Clear();
    }

    // RequestAsync reads the paths not yet known, nearest first, at most MaxPaths. A newer request
    // cancels an older call that has not finished; its rows go back to "not read".
    public async Task RequestAsync(IReadOnlyList<string> paths)
    {
        var need = paths.Where(p => !cache.ContainsKey(p)).Distinct(StringComparer.OrdinalIgnoreCase).Take(MaxPaths).ToList();

        var previous = current;
        previous?.Cancel();
        foreach (var p in reading.ToList())
        {
            // Rows of the cancelled call that this request does not ask for again drop back.
            if (need.Contains(p, StringComparer.OrdinalIgnoreCase)) continue;
            reading.Remove(p);
            Changed?.Invoke(p, Badge.NotRead);
        }
        if (need.Count == 0) return;

        var cts = current = new CancellationTokenSource();
        foreach (var p in need)
            if (reading.Add(p)) Changed?.Invoke(p, new Badge(BadgeState.Reading));

        IReadOnlyList<InspectResult> results;
        try { results = await inspector.InspectAsync(need, sacl: true, cts.Token); }
        catch (OperationCanceledException) { return; }
        if (cts.IsCancellationRequested) return;       // a newer request owns these rows now

        for (var i = 0; i < need.Count && i < results.Count; i++)
        {
            var path = need[i];
            reading.Remove(path);
            var r = results[i];
            var badge = r.Descriptor is { } d
                ? new Badge(BadgeState.Read, AceDescriber.Form(d), r.SaclRead && d.Sacl is { Aces.Count: > 0 })
                : new Badge(BadgeState.Failed, Error: r.Error);
            cache[path] = badge;
            Changed?.Invoke(path, badge);
        }
    }
}

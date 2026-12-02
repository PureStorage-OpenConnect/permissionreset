using System.Net.NetworkInformation;
using System.Security.Principal;

namespace PermissionReset.Smb.Gui.Services;

// IAccountLookup is the only place the console asks Windows who a SID is. It reads names; it
// never writes a security descriptor.
public interface IAccountLookup
{
    string? AccountFromSid(string sid);        // "DOMAIN\name", or null when it does not translate
    string? SidFromAccount(string account);    // an NTAccount name (DOMAIN\name or name@domain) to a SID string, or null
    string? MachineDnsDomain { get; }          // this machine's DNS domain, or null
}

public sealed class WindowsAccountLookup : IAccountLookup
{
    public string? AccountFromSid(string sid)
    {
        try { return new SecurityIdentifier(sid).Translate(typeof(NTAccount)).Value; }
        catch (Exception e) when (e is IdentityNotMappedException or ArgumentException or SystemException) { return null; }
    }

    public string? SidFromAccount(string account)
    {
        try { return new NTAccount(account).Translate(typeof(SecurityIdentifier)).Value; }
        catch (Exception e) when (e is IdentityNotMappedException or ArgumentException or SystemException) { return null; }
    }

    public string? MachineDnsDomain
    {
        get
        {
            try { var d = IPGlobalProperties.GetIPGlobalProperties().DomainName; return string.IsNullOrWhiteSpace(d) ? null : d; }
            catch (NetworkInformationException) { return null; }
        }
    }
}

// SidResolution is what the console knows about one SID: the account Windows names for it (for
// display), and the spec principal (name@domain) that was verified to translate back to the same SID.
public sealed record SidResolution(string Sid, string? Account, string? Principal, bool Manual);

// SidNames turns the SIDs of the folder and file you copy from into the --sid-map build-spec needs. A spec principal is
// only accepted when its round trip holds: name@domain translates back to the very SID it was made
// for. Nothing is guessed; a SID with no verified principal stays unresolved until the operator
// assigns one by hand, and that assignment is verified the same way.
public sealed class SidNames(IAccountLookup lookup)
{
    public const string Everyone = "S-1-1-0";   // EVERYONE@ is built into build-spec

    readonly Dictionary<string, SidResolution> known = new(StringComparer.OrdinalIgnoreCase);

    public IReadOnlyCollection<SidResolution> Known => known.Values;

    public SidResolution Resolve(string sid)
    {
        if (known.TryGetValue(sid, out var r)) return r;
        var account = lookup.AccountFromSid(sid);
        string? principal = null;
        if (account is not null)
            foreach (var c in Candidates(account))
                if (Verified(c, sid)) { principal = c; break; }
        return known[sid] = new SidResolution(sid, account, principal, false);
    }

    // Candidates, in order: name@DOMAIN, name@machineDnsDomain, then the account as Windows names it
    // (DOMAIN-backslash-name). The last one is what works for the BUILTIN groups, NT AUTHORITY\SYSTEM and
    // the like, which do not translate in name@domain form; the plan and the CLI accept it. Each
    // candidate is verified by round trip before it is used.
    public IEnumerable<string> Candidates(string account)
    {
        var i = account.IndexOf('\\');
        if (i <= 0 || i == account.Length - 1) yield break;
        var dom = account[..i];
        var name = account[(i + 1)..];
        yield return $"{name}@{dom}";
        if (lookup.MachineDnsDomain is { } dns && !string.Equals(dns, dom, StringComparison.OrdinalIgnoreCase))
            yield return $"{name}@{dns}";
        yield return account;
    }

    bool Verified(string principal, string sid) =>
        string.Equals(lookup.SidFromAccount(principal), sid, StringComparison.OrdinalIgnoreCase);

    // Assign records an operator-chosen principal for a SID. It must translate back to that SID;
    // when it does not, nothing changes and the reason is returned.
    public string? Assign(string sid, string principal)
    {
        principal = principal.Trim();
        if (principal.Length == 0) return "Type an account as name@domain.";
        var back = lookup.SidFromAccount(principal);
        if (back is null) return $"{principal} does not resolve on this machine.";
        if (!string.Equals(back, sid, StringComparison.OrdinalIgnoreCase)) return $"{principal} resolves to a different account ({back}), not {sid}.";
        var cur = Resolve(sid);
        known[sid] = cur with { Principal = principal, Manual = true };
        return null;
    }

    // The name shown for a SID in the inspector (an account when one resolves), or null.
    public string? Display(string sid) => Resolve(sid).Account;

    // Map is the --sid-map JSON content for the SIDs that have a verified principal. EVERYONE@ is
    // left out: build-spec knows it.
    public Dictionary<string, string> Map(IEnumerable<string> sids)
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var s in sids)
        {
            if (string.Equals(s, Everyone, StringComparison.OrdinalIgnoreCase)) continue;
            if (Resolve(s).Principal is { } p) map[s] = p;
        }
        return map;
    }
}

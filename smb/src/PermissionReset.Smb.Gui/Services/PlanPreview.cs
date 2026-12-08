using PermissionReset.Smb.Core;

namespace PermissionReset.Smb.Gui.Services;

// PlanPreview says what a built plan will do, in plain words, before any run (plan-smb-gui.md 7.7 "Next 2" and
// 7.8 "Preview"). It is built from Core's Plan, never from the YAML, and decides nothing: which object a rule
// reaches is still RuleSelector's, and what is written is still the CLI's. One card per rule, in the plan's order
// (the first rule that matches an object wins), then the default, then what the plan skips.
public sealed record PlanRuleCard(
    string Label,
    string Scope,
    string DaclHeading,
    IReadOnlyList<AceDescription> DaclEntries,
    string AuditHeading,
    IReadOnlyList<AceDescription> AuditEntries)
{
    public bool HasDaclEntries => DaclEntries.Count > 0;
    public bool HasAudit => AuditHeading.Length > 0;
    public bool HasAuditEntries => AuditEntries.Count > 0;
}

public sealed record PlanPreview(
    IReadOnlyList<PlanRuleCard> Rules,
    PlanRuleCard Default,
    string Excludes,
    string NotInPlan,
    string Order,
    int ExcludeCount = 0,
    bool HasAuditRules = false)
{
    public bool HasExcludes => Excludes.Length > 0;

    public static PlanPreview From(Plan plan)
    {
        var saclPlan = plan.Schema == Plan.SmbSaclSchema;
        // A SID's name is the plan's own `principal` for it, so no lookup is made here.
        var names = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var r in plan.Rules.Prepend(plan.Default))
            foreach (var a in (r.Dacl ?? []).Concat(r.Sacl ?? []))
                if (a.Sid.Length > 0 && a.Principal.Length > 0) names[a.Sid] = a.Principal;
        string? Name(string sid) => names.TryGetValue(sid, out var n) ? n : null;

        var rules = plan.Rules.Select(r => Card(r, saclPlan, Name, isDefault: false)).ToList();
        return new PlanPreview(rules, Card(plan.Default, saclPlan, Name, isDefault: true), ExcludeText(plan.Exclude),
            saclPlan
                ? "Owner and group, and whether an object blocks inheritance. Objects keep what they have for these."
                : "Audit entries, owner and group, and whether an object blocks inheritance. Objects keep what they have for these.",
            plan.Rules.Count == 0
                ? "No rule: every object gets the default."
                : "A rule applies to the objects it matches. The first rule that matches an object wins; the default is for objects no rule matches.",
            plan.Exclude.Base.Count + plan.Exclude.Path.Count, saclPlan);
    }

    static PlanRuleCard Card(PlanRule r, bool saclPlan, Func<string, string?> name, bool isDefault)
    {
        var isDir = !string.Equals(r.Match.Type, "file", StringComparison.OrdinalIgnoreCase);
        var scope = isDefault ? "Every object that no rule matches." : Scope(r.Match);

        string daclHeading;
        IReadOnlyList<AceDescription> dacl = [];
        if (r.HasAcl)
        {
            daclHeading = "Sets these own access entries and keeps what the object inherits from its parent. Other own entries are removed:";
            dacl = Describe(r.Dacl, isDir, name);
            if (dacl.Count == 0) daclHeading = "Sets no own access entries and keeps what the object inherits from its parent. Every own entry is removed.";
        }
        else if (r.KeepDacl) daclHeading = "Keeps each object's own access entries.";
        else daclHeading = "Makes no change to access entries.";

        string auditHeading = "";
        IReadOnlyList<AceDescription> audit = [];
        if (saclPlan)
        {
            if (r.SaclSet)
            {
                audit = Describe(r.Sacl, isDir, name);
                auditHeading = audit.Count == 0
                    ? "Clears the object's own audit entries."
                    : "Sets these own audit entries and keeps what the object inherits. Other own audit entries are removed:";
            }
            else auditHeading = "Keeps each object's own audit entries.";
        }
        return new PlanRuleCard(r.Label, scope, daclHeading, dacl, auditHeading, audit);
    }

    static IReadOnlyList<AceDescription> Describe(IReadOnlyList<PlanAce>? aces, bool isDir, Func<string, string?> name) =>
        (aces ?? []).Select(a =>
        {
            var view = new AceView(a.WindowsType switch { 0 => "Allow", 1 => "Deny", 2 => "Audit", 3 => "Alarm", _ => "Other" },
                (byte)a.WindowsType, a.WindowsFlags, AceView.DescribeFlags(a.WindowsFlags), a.WindowsMask, a.Sid, null);
            return AceDescriber.DescribeAce(view, isDir, name);
        }).ToList();

    // Scope names the type, the name pattern and the path glob a rule has, in the plan's own fields. match.path
    // is root-relative and the SMB CLI matches it case-insensitively (7.8, #117); the card says both.
    static string Scope(PlanMatch m)
    {
        var what = m.Type switch
        {
            var t when string.Equals(t, "directory", StringComparison.OrdinalIgnoreCase) => "Folders",
            var t when string.Equals(t, "file", StringComparison.OrdinalIgnoreCase) => "Files",
            _ => "Folders and files",
        };
        var s = what;
        if (m.Pattern.Length > 0) s += $" whose name matches \"{m.Pattern}\"";
        if (m.Path.Length > 0) s += $"{(m.Pattern.Length > 0 ? ", and" : "")} whose path under the root matches \"{m.Path}\" (not case sensitive)";
        if (m.Pattern.Length == 0 && m.Path.Length == 0) s += " (all of them)";
        return s + ".";
    }

    // Exclude.Base is matched against an object's own name and Exclude.Path against its path under the root
    // (RuleSelector.IsExcluded); Exclude.Patterns is the spec's raw list and adds nothing to those two.
    static string ExcludeText(PlanExclude e)
    {
        var parts = new List<string>();
        if (e.Base.Count > 0) parts.Add($"an object whose name matches {string.Join(", ", e.Base.Select(p => $"\"{p}\""))}");
        if (e.Path.Count > 0) parts.Add($"an object whose path under the root matches {string.Join(", ", e.Path.Select(p => $"\"{p}\""))}");
        return parts.Count == 0 ? "" : "The plan skips " + string.Join("; ", parts) + ". A skipped object is not changed.";
    }
}

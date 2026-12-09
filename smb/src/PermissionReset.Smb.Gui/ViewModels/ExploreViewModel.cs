using System.Collections.ObjectModel;
using System.IO;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using PermissionReset.Smb.Core;
using PermissionReset.Smb.Gui.Services;

namespace PermissionReset.Smb.Gui.ViewModels;

// One row of the explorer tree. A folder holds a placeholder until it is first expanded, so a share
// with a million folders costs nothing until the operator opens one.
public sealed partial class TreeNode : ObservableObject
{
    readonly ExploreViewModel owner;
    bool loaded;

    public TreeNode(ExploreViewModel owner, string name, string fullPath, bool isDirectory, bool isReparse, TreeNode? parent)
    {
        this.owner = owner;
        Name = name;
        FullPath = fullPath;
        IsDirectory = isDirectory;
        IsReparse = isReparse;
        Parent = parent;
        Badge = owner.Badges.Get(fullPath);
        owner.Track(this);
        // A reparse point is shown but not followed, as everywhere else in this tool.
        if (isDirectory && !isReparse) Children.Add(Placeholder());
    }

    public string Name { get; }
    public string FullPath { get; }
    public bool IsDirectory { get; }
    public bool IsReparse { get; }
    public TreeNode? Parent { get; }
    public bool IsPlaceholder { get; private init; }
    public ObservableCollection<TreeNode> Children { get; } = [];
    public string Display => IsReparse ? $"{Name} (reparse point, not followed)" : Name;
    // "folder", "file" or "link": the row's icon. A reparse point is shown as a link and never followed.
    public string IconKind => IsReparse ? "link" : IsDirectory ? "folder" : "file";

    [ObservableProperty] bool isExpanded;
    [ObservableProperty] bool isSelected;
    [ObservableProperty] string listError = "";

    // The lazy badge (open question 13): "not read" until the row has been on screen.
    [ObservableProperty, NotifyPropertyChangedFor(nameof(BadgeText)), NotifyPropertyChangedFor(nameof(BadgeKind)), NotifyPropertyChangedFor(nameof(IsAudited)), NotifyPropertyChangedFor(nameof(IsHidden)), NotifyPropertyChangedFor(nameof(BadgeTip))] Badge badge = Badge.NotRead;
    [ObservableProperty] int hiddenCount;
    public string BadgeText => Badge.Text;
    public string BadgeKind => Badge.Kind;
    public bool IsAudited => Badge.Audited;
    public string BadgeTip => Badge.Error ?? "";
    // "Hide objects that only inherit" hides a file whose own badge says it inherits. A folder is never
    // hidden (something below it may differ), and a row not read yet stays on screen.
    public bool IsHidden => owner.HideInheriting && !IsDirectory && !IsPlaceholder && Badge is { State: BadgeState.Read, Form: DaclForm.Inherits };
    public void RefreshHidden() { OnPropertyChanged(nameof(IsHidden)); }
    public string HiddenText => HiddenCount == 0 ? "" : HiddenCount == 1 ? "1 hidden" : $"{HiddenCount} hidden";
    partial void OnHiddenCountChanged(int value) => OnPropertyChanged(nameof(HiddenText));

    TreeNode Placeholder() => new(owner, "…", "", false, false, this) { IsPlaceholder = true };

    partial void OnIsExpandedChanged(bool value)
    {
        if (value && IsDirectory && !loaded) _ = LoadAsync();
    }

    public async Task LoadAsync()
    {
        if (loaded) return;
        loaded = true;
        var entries = await owner.ListAsync(FullPath);
        Children.Clear();
        if (entries.Error is not null) { ListError = entries.Error; return; }
        foreach (var e in entries.Entries) Children.Add(new TreeNode(owner, e.Name, e.FullPath, e.IsDirectory, e.IsReparse, this));
    }
}

// An SID the console could not turn into a verified name@domain, for the operator to name by hand.
public sealed partial class UnresolvedSidViewModel(string sid, string? account) : ObservableObject
{
    public string Sid { get; } = sid;
    public string Account { get; } = account ?? "(Windows has no name for it)";
    [ObservableProperty] string principal = "";
    [ObservableProperty] string error = "";
}

// ExploreViewModel is the "Copy permissions from…" tab: look at a share's objects in plain language,
// pick one folder and one file whose permissions are right, make a spec from them with build-spec,
// pick the target, and hand the spec and target to the run console. It reads descriptors only
// through `permissionreset-smb inspect` and lists names with System.IO; it never writes an ACL.
public sealed partial class ExploreViewModel : ObservableObject
{
    readonly IDirectoryLister lister;
    readonly Inspector inspector;
    readonly SidNames sids;
    readonly Func<SpecMaker> specMaker;
    // Set by the main view model: accepts (spec path, target root) and opens the run console on them.
    Func<string, string, bool, Task>? handoff;

    public ExploreViewModel(IDirectoryLister lister, Inspector inspector, SidNames sids, Func<SpecMaker> specMaker)
    {
        this.lister = lister;
        this.inspector = inspector;
        this.sids = sids;
        this.specMaker = specMaker;
        Badges = new BadgeLoader(inspector);
        Badges.Changed += OnBadgeChanged;
        LoadRootCommand = new AsyncRelayCommand(LoadRootAsync, () => !IsBusy && ShareRoot.Trim().Length > 0);
        UseAsFolderCommand = new RelayCommand(UseAsFolder, () => Selected is { IsDirectory: true, IsPlaceholder: false });
        UseAsFileCommand = new RelayCommand(UseAsFile, () => Selected is { IsDirectory: false, IsPlaceholder: false });
        MakeSpecCommand = new AsyncRelayCommand(MakeSpecAsync, () => CanMakeSpec);
        UseInRunCommand = new AsyncRelayCommand(UseInRunAsync, () => CanUseInRun);
        CheckTargetCommand = new AsyncRelayCommand(CheckTargetAsync, () => CanUseInRun);
        AssignCommand = new RelayCommand<UnresolvedSidViewModel>(Assign);
        UseAsSourceCommand = new RelayCommand(UseAsSource, () => Selected is { IsPlaceholder: false });
        ClearFolderSourceCommand = new RelayCommand(ClearFolderSource);
        ClearFileSourceCommand = new RelayCommand(ClearFileSource);
    }

    public void SetHandoff(Func<string, string, bool, Task> h) => handoff = h;

    // "Also copy audit entries" (plan 7.8, 1): off by default. When it is on the spec carries the sources'
    // explicit audit entries, the sources are read with their SACLs, and the privilege chip shows here too.
    // No probe chip: `inspect` runs no probe. The probe is proven by the check of the plan the spec makes.
    [ObservableProperty] bool copyAuditEntries;

    public PrivilegeStatus Privilege { get; private set; } = new();

    public void UsePrivilege(PrivilegeStatus p) => Privilege = p;

    partial void OnCopyAuditEntriesChanged(bool value) => ClearSpec();

    // ----- lazy badges (open question 13) -----

    public BadgeLoader Badges { get; }
    readonly Dictionary<string, TreeNode> nodes = new(StringComparer.OrdinalIgnoreCase);

    [ObservableProperty] bool hideInheriting;

    partial void OnHideInheritingChanged(bool value)
    {
        foreach (var n in nodes.Values) n.RefreshHidden();
        foreach (var n in nodes.Values.Where(n => n.IsDirectory)) RecountHidden(n);
    }

    internal void Track(TreeNode node) => nodes[node.FullPath] = node;

    void OnBadgeChanged(string path, Badge badge)
    {
        if (!nodes.TryGetValue(path, out var node)) return;
        node.Badge = badge;
        if (node.Parent is { } p) RecountHidden(p);
    }

    void RecountHidden(TreeNode folder) =>
        folder.HiddenCount = HideInheriting ? folder.Children.Count(c => c.IsHidden) : 0;

    // The rows in order as the tree shows them: every row under an expanded folder, depth first.
    public IReadOnlyList<TreeNode> VisibleRows()
    {
        var list = new List<TreeNode>();
        void Walk(TreeNode n)
        {
            if (n.IsPlaceholder || n.IsHidden) return;
            list.Add(n);
            if (n.IsExpanded) foreach (var c in n.Children) Walk(c);
        }
        foreach (var r in Roots) Walk(r);
        return list;
    }

    // The view calls this when scrolling stops: `first` is the top row on screen and `count` how many
    // rows fit. The rows on screen and one screen ahead are read, in one inspect call at most.
    public Task RequestBadgesAsync(TreeNode? first, int count)
    {
        var rows = VisibleRows();
        var start = first is null ? 0 : Math.Max(0, rows.ToList().IndexOf(first));
        var window = rows.Skip(start).Take(Math.Max(1, count) * 2).Select(r => r.FullPath).ToList();
        return Badges.RequestAsync(window);
    }

    public ObservableCollection<TreeNode> Roots { get; } = [];
    public ObservableCollection<string> Problems { get; } = [];
    public ObservableCollection<string> Warnings { get; } = [];
    // The same notes, each classified as information or a warning for the colors and the icon.
    public ObservableCollection<NoteItem> Notes { get; } = [];
    public ObservableCollection<UnresolvedSidViewModel> Unresolved { get; } = [];

    public IAsyncRelayCommand LoadRootCommand { get; }
    public IRelayCommand UseAsFolderCommand { get; }
    public IRelayCommand UseAsFileCommand { get; }
    public IAsyncRelayCommand MakeSpecCommand { get; }
    public IAsyncRelayCommand UseInRunCommand { get; }
    public IAsyncRelayCommand CheckTargetCommand { get; }
    public IRelayCommand<UnresolvedSidViewModel> AssignCommand { get; }
    public IRelayCommand UseAsSourceCommand { get; }
    public IRelayCommand ClearFolderSourceCommand { get; }
    public IRelayCommand ClearFileSourceCommand { get; }

    [ObservableProperty, NotifyPropertyChangedFor(nameof(CanLoad))] string shareRoot = "";
    [ObservableProperty] string listProblem = "";
    [ObservableProperty, NotifyPropertyChangedFor(nameof(CanLoad)), NotifyPropertyChangedFor(nameof(CanMakeSpec))] bool isBusy;

    // The inspector pane.
    [ObservableProperty] string detailPath = "";
    [ObservableProperty] string detailKind = "";
    [ObservableProperty] string detailError = "";
    [ObservableProperty] DescriptorDescription? detail;
    // The entries split as Next 1 shows them: the object's own, then the ones it only inherits.
    public ObservableCollection<AceDescription> OwnAces { get; } = [];
    public ObservableCollection<AceDescription> InheritedAces { get; } = [];
    public ObservableCollection<AceDescription> AuditAces { get; } = [];
    [ObservableProperty] string ownHeader = "";
    [ObservableProperty] string inheritedHeader = "";
    [ObservableProperty] string rawText = "";
    [ObservableProperty] string inspectCommandText = "";
    [ObservableProperty] string denyNote = "";

    // CopySource slots, target and the made spec.
    [ObservableProperty, NotifyPropertyChangedFor(nameof(CanMakeSpec))] string folderSource = "";
    [ObservableProperty, NotifyPropertyChangedFor(nameof(CanMakeSpec))] string fileSource = "";
    [ObservableProperty, NotifyPropertyChangedFor(nameof(CanUseInRun)), NotifyPropertyChangedFor(nameof(UseInRunBlockedReason))] string targetRoot = "";
    [ObservableProperty, NotifyPropertyChangedFor(nameof(CanUseInRun)), NotifyPropertyChangedFor(nameof(UseInRunBlockedReason)), NotifyPropertyChangedFor(nameof(HasSpec))] string specPath = "";
    [ObservableProperty] string commandsText = "";
    [ObservableProperty, NotifyPropertyChangedFor(nameof(PreviewObjectNote)), NotifyPropertyChangedFor(nameof(PreviewNotIn))] SpecPreview? preview;
    // Names an object only when the copied folder or file itself blocks inheritance: the rest is the check's to find.
    public string PreviewObjectNote => Preview is null ? "" : string.Join(" ", Preview.Rules.Select(r => r.ObjectNote).Where(n => n.Length > 0));

    // What the spec cannot carry. With "Also copy audit entries" on, audit entries are in it.
    public string PreviewNotIn => Preview?.IncludesAudit == true
        ? "Whether an object blocks inheritance, owner and group. Objects keep what they have for these."
        : "Whether an object blocks inheritance, audit entries, owner and group. Objects keep what they have for these.";
    [ObservableProperty] string status = "";

    // 7.9.4: the wide pane has two tabs, the selected object (0) and the spec preview (1). A made spec opens the
    // preview; picking an object in the tree goes back to the object.
    [ObservableProperty] int middleTab;

    // The three sections of the right column, each a number, a tick when it is done and a one-line summary.
    public bool SourcesDone => FolderSource.Length > 0 && FileSource.Length > 0;
    public string SourcesSummary => SourcesDone ? "Folder and file chosen"
        : FolderSource.Length > 0 ? "Choose the file" : FileSource.Length > 0 ? "Choose the folder" : "Not chosen yet";
    public bool PreviewDone => Preview is not null;
    public string PreviewSummary
    {
        get
        {
            string N(int n, string one, string many) => string.Create(System.Globalization.CultureInfo.InvariantCulture, $"{n} {(n == 1 ? one : many)}");
            if (Preview is { } p) return $"{N(p.Rules.Count, "rule", "rules")} · {N(p.Accounts.Count, "account", "accounts")} · {N(Problems.Count, "problem", "problems")}";
            return Problems.Count > 0 ? N(Problems.Count, "problem", "problems") : "Not made yet";
        }
    }
    public bool TargetDone => TargetRoot.Trim().Length > 0;
    public string TargetSummary => TargetDone ? TargetRoot.Trim() : "Not chosen yet";

    void NotifySections()
    {
        foreach (var n in new[] { nameof(SourcesDone), nameof(SourcesSummary), nameof(PreviewDone), nameof(PreviewSummary), nameof(TargetDone), nameof(TargetSummary) })
            OnPropertyChanged(n);
    }

    partial void OnPreviewChanged(SpecPreview? value) { NotifySections(); MiddleTab = value is not null ? 1 : 0; }

    TreeNode? selected;
    public TreeNode? Selected => selected;

    public bool HasSpec => SpecPath.Length > 0;
    public bool CanLoad => !IsBusy && ShareRoot.Trim().Length > 0;
    public bool CanMakeSpec => !IsBusy && FolderSource.Length > 0 && FileSource.Length > 0;
    public bool CanUseInRun => UseInRunBlockedReason.Length == 0;

    public string UseInRunBlockedReason =>
        SpecPath.Length == 0 ? "Make a spec first."
        : TargetRoot.Trim().Length == 0 ? "Choose the share or folder to reset."
        : IsBusy ? "Wait for the current step to finish."
        : "";

    partial void OnIsBusyChanged(bool value) => NotifyAll();
    partial void OnShareRootChanged(string value) => NotifyAll();

    void NotifyAll()
    {
        LoadRootCommand.NotifyCanExecuteChanged();
        MakeSpecCommand.NotifyCanExecuteChanged();
        UseInRunCommand.NotifyCanExecuteChanged();
        CheckTargetCommand.NotifyCanExecuteChanged();
        UseAsFolderCommand.NotifyCanExecuteChanged();
        UseAsFileCommand.NotifyCanExecuteChanged();
    }

    partial void OnTargetRootChanged(string value) { NotifySections(); UseInRunCommand.NotifyCanExecuteChanged(); CheckTargetCommand.NotifyCanExecuteChanged(); }
    partial void OnSpecPathChanged(string value) { UseInRunCommand.NotifyCanExecuteChanged(); CheckTargetCommand.NotifyCanExecuteChanged(); }

    // A new copy-from choice makes the earlier spec stale: it is cleared so "Use in Run" never carries a
    // spec made from other objects than the slots show.
    void ClearSpec()
    {
        SpecPath = "";
        Problems.Clear();
        Warnings.Clear(); Notes.Clear();
        Unresolved.Clear();
        CommandsText = "";
        Status = "";
        Preview = null;
        NotifyAll();
    }

    // ----- the tree -----

    internal async Task<(IReadOnlyList<DirEntry> Entries, string? Error)> ListAsync(string path)
    {
        try { return (await Task.Run(() => lister.List(path)), null); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        { return ([], $"Cannot list {path}: {e.Message}"); }
    }

    async Task LoadRootAsync()
    {
        ListProblem = "";
        var path = ShareRoot.Trim();
        Roots.Clear();
        nodes.Clear();
        Badges.Clear();
        Detail = null; DetailPath = ""; DetailError = ""; selected = null;
        IsBusy = true;
        try
        {
            var root = new TreeNode(this, path.TrimEnd('\\', '/') is { Length: > 0 } t ? t : path, path, true, false, null);
            await root.LoadAsync();
            if (root.ListError.Length > 0) { ListProblem = root.ListError; return; }
            root.IsExpanded = true;
            Roots.Add(root);
            await SelectAsync(root);
        }
        finally { IsBusy = false; }
    }

    // ----- the inspector -----

    public async Task SelectAsync(TreeNode? node)
    {
        selected = node;
        if (node is { IsPlaceholder: false }) MiddleTab = 0;
        UseAsFolderCommand.NotifyCanExecuteChanged();
        UseAsFileCommand.NotifyCanExecuteChanged();
        UseAsSourceCommand.NotifyCanExecuteChanged();
        if (node is null || node.IsPlaceholder) return;
        Detail = null;
        ClearGroups();
        DetailError = "";
        DetailPath = node.FullPath;
        DetailKind = node.IsDirectory ? "Folder" : "File";

        // The node and its parents in one inspect call (batched), so an inherited entry can say
        // which folder it came from. The chain stops at the root the operator loaded.
        var chain = new List<TreeNode> { node };
        for (var p = node.Parent; p is not null && chain.Count < 40; p = p.Parent) chain.Add(p);
        InspectCommandText = inspector.Command(chain.Select(c => c.FullPath).ToList(), sacl: true).Display;
        var results = await inspector.InspectAsync(chain.Select(c => c.FullPath).ToList(), sacl: true);
        if (!ReferenceEquals(selected, node)) return;    // the operator moved on
        var me = results[0];
        if (me.Descriptor is null) { DetailError = me.Error ?? "Nothing was read."; return; }
        var ancestors = new List<Ancestor>();
        var complete = true;
        for (var i = 1; i < results.Count; i++)
        {
            if (results[i].Descriptor is { } d) ancestors.Add(new Ancestor(chain[i].FullPath, d));
            else complete = false;
        }
        var desc = await Task.Run(() => AceDescriber.Describe(me.Descriptor, node.IsDirectory, me.SaclRead, sids.Display, ancestors, complete));
        if (!ReferenceEquals(selected, node)) return;
        Detail = desc;
        ShowGroups(node, desc);
    }

    // ----- the inspector's groups (Next 1) -----

    readonly Dictionary<string, (int Own, int Inherited)> counts = new(StringComparer.OrdinalIgnoreCase);

    void ClearGroups()
    {
        OwnAces.Clear(); InheritedAces.Clear(); AuditAces.Clear();
        OwnHeader = ""; InheritedHeader = ""; RawText = ""; DenyNote = "";
    }

    void ShowGroups(TreeNode node, DescriptorDescription d)
    {
        ClearGroups();
        foreach (var a in d.Dacl.Aces) (a.Inherited ? InheritedAces : OwnAces).Add(a);
        foreach (var a in d.Sacl.Aces) AuditAces.Add(a);
        OwnHeader = $"Own entries ({OwnAces.Count})";
        InheritedHeader = $"Inherited entries ({InheritedAces.Count}) · copied here for reading, not stored on {node.Name}";
        DenyNote = d.Dacl.Aces.Any(a => a.Tag.StartsWith("DENY", StringComparison.OrdinalIgnoreCase)) ? "A deny wins over an allow." : "";
        RawText = string.Join(Environment.NewLine, d.Dacl.Aces.Select(a => "D  " + a.Sddl).Concat(d.Sacl.Aces.Select(a => "S  " + a.Sddl)));
        counts[node.FullPath] = (OwnAces.Count, InheritedAces.Count);
        RefreshSlotSummaries();
    }

    // What the 2 slots say about the object in them: how many entries it has of its own and how many it
    // only inherits. Known only for an object that was opened in the inspector this session.
    [ObservableProperty] string folderSourceSummary = "";
    [ObservableProperty] string fileSourceSummary = "";

    static string Summarize(IReadOnlyDictionary<string, (int Own, int Inherited)> counts, string path, string what)
    {
        if (!counts.TryGetValue(path, out var c)) return "";
        var s = $"{c.Own} own, {c.Inherited} inherited";
        return c.Own == 0 ? $"{s}. {what} will keep only what they inherit." : s;
    }

    void RefreshSlotSummaries()
    {
        FolderSourceSummary = Summarize(counts, FolderSource, "Folders");
        FileSourceSummary = Summarize(counts, FileSource, "Files");
    }

    partial void OnFolderSourceChanged(string value) { ClearSpec(); RefreshSlotSummaries(); NotifySections(); }
    partial void OnFileSourceChanged(string value) { ClearSpec(); RefreshSlotSummaries(); NotifySections(); }

    void UseAsSource()
    {
        if (Selected is not { IsPlaceholder: false } n) return;
        if (n.IsDirectory) FolderSource = n.FullPath; else FileSource = n.FullPath;
    }

    void ClearFolderSource() => FolderSource = "";
    void ClearFileSource() => FileSource = "";

    // ----- copy-from and the spec -----

    void UseAsFolder() { if (Selected is { IsDirectory: true } n) FolderSource = n.FullPath; }
    void UseAsFile() { if (Selected is { IsDirectory: false } n) FileSource = n.FullPath; }

    async Task MakeSpecAsync()
    {
        if (!CanMakeSpec) return;
        IsBusy = true;
        try
        {
            SpecPath = "";
            Problems.Clear(); Warnings.Clear(); Notes.Clear(); Unresolved.Clear(); Preview = null;
            Status = "Making the spec…";
            var r = await specMaker().MakeAsync(new CopySource(FolderSource, true), new CopySource(FileSource, false), CopyAuditEntries);
            CommandsText = string.Join(Environment.NewLine, r.Commands);
            foreach (var p in r.Problems) Problems.Add(p);
            foreach (var w in r.Warnings) { Warnings.Add(w); Notes.Add(NoteItem.Classify(w)); }
            foreach (var u in r.Unresolved) Unresolved.Add(new UnresolvedSidViewModel(u.Sid, u.Account));
            if (r.Ok)
            {
                SpecPath = r.SpecPath!;
                Preview = r.Preview;
                Status = $"Spec written to {r.SpecPath}";
            }
            else Status = "No spec was made. Nothing was written to the share.";
        }
        finally { IsBusy = false; NotifySections(); }
    }

    void Assign(UnresolvedSidViewModel? item)
    {
        if (item is null) return;
        var err = sids.Assign(item.Sid, item.Principal);
        item.Error = err ?? "";
        if (err is null)
        {
            Unresolved.Remove(item);
            Status = Unresolved.Count == 0 ? "All names are set. Make the spec again." : "Name the rest, then make the spec again.";
        }
    }

    // "Check target": the same hand-off, and the run console builds the plan and runs the check by itself.
    // The check writes nothing; apply stays a separate step behind its own confirmation.
    async Task CheckTargetAsync()
    {
        if (!CanUseInRun || handoff is null) return;
        await handoff(SpecPath, TargetRoot.Trim(), true);
    }

    async Task UseInRunAsync()
    {
        if (!CanUseInRun || handoff is null) return;
        await handoff(SpecPath, TargetRoot.Trim(), false);
    }
}

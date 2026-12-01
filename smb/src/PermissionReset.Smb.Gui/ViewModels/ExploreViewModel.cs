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

    [ObservableProperty] bool isExpanded;
    [ObservableProperty] bool isSelected;
    [ObservableProperty] string listError = "";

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

// ExploreViewModel is the "Spec from exemplars" tab: look at a share's objects in plain language,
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
    Func<string, string, Task>? handoff;

    public ExploreViewModel(IDirectoryLister lister, Inspector inspector, SidNames sids, Func<SpecMaker> specMaker)
    {
        this.lister = lister;
        this.inspector = inspector;
        this.sids = sids;
        this.specMaker = specMaker;
        LoadRootCommand = new AsyncRelayCommand(LoadRootAsync, () => !IsBusy && ShareRoot.Trim().Length > 0);
        UseAsFolderCommand = new RelayCommand(UseAsFolder, () => Selected is { IsDirectory: true, IsPlaceholder: false });
        UseAsFileCommand = new RelayCommand(UseAsFile, () => Selected is { IsDirectory: false, IsPlaceholder: false });
        MakeSpecCommand = new AsyncRelayCommand(MakeSpecAsync, () => CanMakeSpec);
        UseInRunCommand = new AsyncRelayCommand(UseInRunAsync, () => CanUseInRun);
        AssignCommand = new RelayCommand<UnresolvedSidViewModel>(Assign);
    }

    public void SetHandoff(Func<string, string, Task> h) => handoff = h;

    public ObservableCollection<TreeNode> Roots { get; } = [];
    public ObservableCollection<string> Problems { get; } = [];
    public ObservableCollection<string> Warnings { get; } = [];
    public ObservableCollection<UnresolvedSidViewModel> Unresolved { get; } = [];

    public IAsyncRelayCommand LoadRootCommand { get; }
    public IRelayCommand UseAsFolderCommand { get; }
    public IRelayCommand UseAsFileCommand { get; }
    public IAsyncRelayCommand MakeSpecCommand { get; }
    public IAsyncRelayCommand UseInRunCommand { get; }
    public IRelayCommand<UnresolvedSidViewModel> AssignCommand { get; }

    [ObservableProperty, NotifyPropertyChangedFor(nameof(CanLoad))] string shareRoot = "";
    [ObservableProperty] string listProblem = "";
    [ObservableProperty, NotifyPropertyChangedFor(nameof(CanLoad)), NotifyPropertyChangedFor(nameof(CanMakeSpec))] bool isBusy;

    // The inspector pane.
    [ObservableProperty] string detailPath = "";
    [ObservableProperty] string detailKind = "";
    [ObservableProperty] string detailError = "";
    [ObservableProperty] DescriptorDescription? detail;

    // Exemplar slots, target and the made spec.
    [ObservableProperty, NotifyPropertyChangedFor(nameof(CanMakeSpec))] string folderExemplar = "";
    [ObservableProperty, NotifyPropertyChangedFor(nameof(CanMakeSpec))] string fileExemplar = "";
    [ObservableProperty, NotifyPropertyChangedFor(nameof(CanUseInRun)), NotifyPropertyChangedFor(nameof(UseInRunBlockedReason))] string targetRoot = "";
    [ObservableProperty, NotifyPropertyChangedFor(nameof(CanUseInRun)), NotifyPropertyChangedFor(nameof(UseInRunBlockedReason)), NotifyPropertyChangedFor(nameof(HasSpec))] string specPath = "";
    [ObservableProperty] string commandsText = "";
    [ObservableProperty] string status = "";

    TreeNode? selected;
    public TreeNode? Selected => selected;

    public bool HasSpec => SpecPath.Length > 0;
    public bool CanLoad => !IsBusy && ShareRoot.Trim().Length > 0;
    public bool CanMakeSpec => !IsBusy && FolderExemplar.Length > 0 && FileExemplar.Length > 0;
    public bool CanUseInRun => UseInRunBlockedReason.Length == 0;

    public string UseInRunBlockedReason =>
        SpecPath.Length == 0 ? "Make a spec first."
        : TargetRoot.Trim().Length == 0 ? "Choose the share or folder to reset."
        : IsBusy ? "Wait for the current step to finish."
        : "";

    partial void OnIsBusyChanged(bool value) => NotifyAll();
    partial void OnShareRootChanged(string value) => NotifyAll();
    partial void OnFolderExemplarChanged(string value) => ClearSpec();
    partial void OnFileExemplarChanged(string value) => ClearSpec();

    void NotifyAll()
    {
        LoadRootCommand.NotifyCanExecuteChanged();
        MakeSpecCommand.NotifyCanExecuteChanged();
        UseInRunCommand.NotifyCanExecuteChanged();
        UseAsFolderCommand.NotifyCanExecuteChanged();
        UseAsFileCommand.NotifyCanExecuteChanged();
    }

    partial void OnTargetRootChanged(string value) => UseInRunCommand.NotifyCanExecuteChanged();
    partial void OnSpecPathChanged(string value) => UseInRunCommand.NotifyCanExecuteChanged();

    // A new exemplar makes the earlier spec stale: it is cleared so "Use in Run" never carries a
    // spec made from other objects than the slots show.
    void ClearSpec()
    {
        SpecPath = "";
        Problems.Clear();
        Warnings.Clear();
        Unresolved.Clear();
        CommandsText = "";
        Status = "";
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
        UseAsFolderCommand.NotifyCanExecuteChanged();
        UseAsFileCommand.NotifyCanExecuteChanged();
        if (node is null || node.IsPlaceholder) return;
        Detail = null;
        DetailError = "";
        DetailPath = node.FullPath;
        DetailKind = node.IsDirectory ? "Folder" : "File";

        // The node and its parents in one inspect call (batched), so an inherited entry can say
        // which folder it came from. The chain stops at the root the operator loaded.
        var chain = new List<TreeNode> { node };
        for (var p = node.Parent; p is not null && chain.Count < 40; p = p.Parent) chain.Add(p);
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
        if (ReferenceEquals(selected, node)) Detail = desc;
    }

    // ----- exemplars and the spec -----

    void UseAsFolder() { if (Selected is { IsDirectory: true } n) FolderExemplar = n.FullPath; }
    void UseAsFile() { if (Selected is { IsDirectory: false } n) FileExemplar = n.FullPath; }

    async Task MakeSpecAsync()
    {
        if (!CanMakeSpec) return;
        IsBusy = true;
        try
        {
            SpecPath = "";
            Problems.Clear(); Warnings.Clear(); Unresolved.Clear();
            Status = "Making the spec…";
            var r = await specMaker().MakeAsync(new Exemplar(FolderExemplar, true), new Exemplar(FileExemplar, false));
            CommandsText = string.Join(Environment.NewLine, r.Commands);
            foreach (var p in r.Problems) Problems.Add(p);
            foreach (var w in r.Warnings) Warnings.Add(w);
            foreach (var u in r.Unresolved) Unresolved.Add(new UnresolvedSidViewModel(u.Sid, u.Account));
            if (r.Ok)
            {
                SpecPath = r.SpecPath!;
                Status = $"Spec written to {r.SpecPath}";
            }
            else Status = "No spec was made. Nothing was written to the share.";
        }
        finally { IsBusy = false; }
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

    async Task UseInRunAsync()
    {
        if (!CanUseInRun || handoff is null) return;
        await handoff(SpecPath, TargetRoot.Trim());
    }
}

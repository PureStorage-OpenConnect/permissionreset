using System.IO;
using System.Security.Principal;
using System.Windows;
using PermissionReset.Smb.Gui.Services;
using PermissionReset.Smb.Gui.ViewModels;

namespace PermissionReset.Smb.Gui;

public partial class App : Application
{
    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        WheelChaining.Register();

        // The tools are found next to the console (they ship in one zip). --tools DIR points at
        // another directory, for development and for the tests of a build tree.
        var dir = ToolsDirectory(e.Args) ?? Path.GetDirectoryName(Environment.ProcessPath)!;
        var tools = ToolPaths.In(dir);

        using var id = WindowsIdentity.GetCurrent();
        var elevated = new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
        var guiVersion = typeof(App).Assembly.GetName().Version!.ToString(3);

        // The Explore tab reads descriptors only through the CLI's inspect and lists names with
        // System.IO; it writes nothing. Its spec comes from build-spec.
        var runner = new PipeToolRunner();
        var sids = new SidNames(new WindowsAccountLookup());
        var explore = new ExploreViewModel(new FileSystemLister(), new Inspector(runner, tools), sids,
            () => new SpecMaker(runner, tools, sids, () => DateTime.UtcNow, SpecMaker.DefaultRoot()));

        // The privilege chip asks the CLI (`permissionreset-smb privileges`); the console reads no token itself.
        var privilege = new PrivilegeStatus(() => PrivilegeReader.ReadAsync(runner, tools));

        var vm = new MainViewModel(new CmdProcessHost(), tools,
            () => RunFolder.Create(RunFolder.DefaultRoot(), DateTime.UtcNow),
            elevated, id.Name, guiVersion, ToolVersion.ReadAsync, explore, privilege);
        vm.Results.NameOf = sids.Display;
        var window = new MainWindow(vm);
        MainWindow = window;
        window.Show();
        _ = vm.InitializeAsync();
    }

    static string? ToolsDirectory(string[] args)
    {
        for (var i = 0; i + 1 < args.Length; i++)
            if (args[i] == "--tools") return Path.GetFullPath(args[i + 1]);
        return null;
    }
}

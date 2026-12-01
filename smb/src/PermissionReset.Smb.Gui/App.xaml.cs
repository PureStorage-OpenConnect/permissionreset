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

        // The tools are found next to the console (they ship in one zip). --tools DIR points at
        // another directory, for development and for the tests of a build tree.
        var dir = ToolsDirectory(e.Args) ?? Path.GetDirectoryName(Environment.ProcessPath)!;
        var tools = ToolPaths.In(dir);

        using var id = WindowsIdentity.GetCurrent();
        var elevated = new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
        var guiVersion = typeof(App).Assembly.GetName().Version!.ToString(3);

        var vm = new MainViewModel(new CmdProcessHost(), tools,
            () => RunFolder.Create(RunFolder.DefaultRoot(), DateTime.UtcNow),
            elevated, id.Name, guiVersion, ToolVersion.ReadAsync);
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

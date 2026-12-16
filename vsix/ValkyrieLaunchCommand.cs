using System;
using System.ComponentModel.Design;
using System.IO;
using System.Windows;
using System.Windows.Interop;
using EnvDTE;
using EnvDTE80;
using Microsoft.VisualStudio.Shell;
using Microsoft.VisualStudio.Shell.Interop;
using Task = System.Threading.Tasks.Task;

namespace ValkyrieDbg
{
    internal sealed class ValkyrieLaunchCommand
    {
        public const int CmdIdLaunchDialog = 0x0100;
        public const int CmdIdQuickRelaunch = 0x0101;
        public static readonly Guid CommandSet = new Guid("b333af6f-8c1e-4d9a-9f41-7e2a9d10c552");

        private readonly AsyncPackage _package;

        private ValkyrieLaunchCommand(AsyncPackage package, OleMenuCommandService commandService)
        {
            _package = package ?? throw new ArgumentNullException(nameof(package));
            commandService = commandService ?? throw new ArgumentNullException(nameof(commandService));

            var launchId = new CommandID(CommandSet, CmdIdLaunchDialog);
            commandService.AddCommand(new MenuCommand(ExecuteLaunchDialog, launchId));

            var quickId = new CommandID(CommandSet, CmdIdQuickRelaunch);
            commandService.AddCommand(new MenuCommand(ExecuteQuickRelaunch, quickId));
        }

        public static ValkyrieLaunchCommand Instance { get; private set; }

        public static async Task InitializeAsync(AsyncPackage package)
        {
            await ThreadHelper.JoinableTaskFactory.SwitchToMainThreadAsync(package.DisposalToken);
            var commandService = await package.GetServiceAsync(typeof(IMenuCommandService)) as OleMenuCommandService;
            Instance = new ValkyrieLaunchCommand(package, commandService);
        }

        private void ExecuteLaunchDialog(object sender, EventArgs e)
        {
            ThreadHelper.ThrowIfNotOnUIThread();

            var config = LaunchConfig.Load();
            var dialog = new LaunchDialog(config);

            if (Package.GetGlobalService(typeof(DTE)) is DTE2 dte && dte.MainWindow != null)
            {
                new WindowInteropHelper(dialog).Owner = dte.MainWindow.HWnd;
            }

            if (dialog.ShowDialog() == true && dialog.ResultConfig != null)
            {
                StartDebugging(dialog.ResultConfig);
            }
        }

        private void ExecuteQuickRelaunch(object sender, EventArgs e)
        {
            ThreadHelper.ThrowIfNotOnUIThread();
            var config = LaunchConfig.Load();
            if (string.IsNullOrWhiteSpace(config.ExecutablePath))
            {
                ExecuteLaunchDialog(sender, e);
                return;
            }
            StartDebugging(config);
        }

        private void StartDebugging(LaunchConfig config)
        {
            ThreadHelper.ThrowIfNotOnUIThread();

            try
            {
                string extDir = Path.GetDirectoryName(typeof(ValkyriePackage).Assembly.Location) ?? string.Empty;
                string adapterPath = Path.Combine(extDir, "Native", "dbg_adapter.exe");
                string agentPath = Path.Combine(extDir, "Native", "dbg_agent.exe");

                if (!File.Exists(adapterPath))
                {
                    string fallback = LaunchConfig.DevBuildPath("Release", "dbg_adapter.exe");
                    if (!string.IsNullOrEmpty(fallback) && File.Exists(fallback)) adapterPath = fallback;
                }
                if (!File.Exists(agentPath))
                {
                    string fallback = LaunchConfig.DevBuildPath("Release", "dbg_agent.exe");
                    if (!string.IsNullOrEmpty(fallback) && File.Exists(fallback)) agentPath = fallback;
                }

                if (!File.Exists(adapterPath))
                {
                    VsShellUtilities.ShowMessageBox(
                        _package,
                        $"Could not locate dbg_adapter.exe at:\n{adapterPath}",
                        "ValkyrieDbg",
                        OLEMSGICON.OLEMSGICON_CRITICAL,
                        OLEMSGBUTTON.OLEMSGBUTTON_OK,
                        OLEMSGDEFBUTTON.OLEMSGDEFBUTTON_FIRST);
                    return;
                }

                string launchJsonPath = config.WriteDebugAdapterLaunchJson(adapterPath, agentPath);

                if (Package.GetGlobalService(typeof(DTE)) is DTE2 dte)
                {
                    dte.ExecuteCommand("DebugAdapterHost.Launch", $"/LaunchJson:\"{launchJsonPath}\"");
                }
            }
            catch (Exception ex)
            {
                VsShellUtilities.ShowMessageBox(
                    _package,
                    $"ValkyrieDbg failed to start debugging:\n{ex.Message}",
                    "ValkyrieDbg",
                    OLEMSGICON.OLEMSGICON_CRITICAL,
                    OLEMSGBUTTON.OLEMSGBUTTON_OK,
                    OLEMSGDEFBUTTON.OLEMSGDEFBUTTON_FIRST);
            }
        }
    }
}

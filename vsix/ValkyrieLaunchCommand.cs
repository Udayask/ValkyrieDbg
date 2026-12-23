using System;
using System.ComponentModel.Design;
using System.IO;
using System.Windows;
using System.Windows.Interop;
using EnvDTE;
using EnvDTE80;
using Microsoft.VisualStudio;
using Microsoft.VisualStudio.Shell;
using Microsoft.VisualStudio.Shell.Interop;
using Task = System.Threading.Tasks.Task;

namespace ValkyrieDbg
{
    internal sealed class ValkyrieLaunchCommand
    {
        public const int CmdIdLaunchDialog = 0x0100;
        public const int CmdIdQuickRelaunch = 0x0101;
        public const int CmdIdProfilerWindow = 0x0102;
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

            var profId = new CommandID(CommandSet, CmdIdProfilerWindow);
            commandService.AddCommand(new MenuCommand(ExecuteProfilerWindow, profId));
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
            bool validConfig = config.AttachMode ? (config.AttachProcessId > 0) : !string.IsNullOrWhiteSpace(config.ExecutablePath);
            if (!validConfig)
            {
                ExecuteLaunchDialog(sender, e);
                return;
            }
            StartDebugging(config);
        }

        private void ExecuteProfilerWindow(object sender, EventArgs e)
        {
            _ = _package.JoinableTaskFactory.RunAsync(async () =>
            {
                await _package.ShowToolWindowAsync(typeof(ProfilerToolWindow), 0, true, _package.DisposalToken);
            });
        }

        private void StartDebugging(LaunchConfig config)
        {
            ThreadHelper.ThrowIfNotOnUIThread();

            try
            {
                string extDir = Path.GetDirectoryName(typeof(ValkyriePackage).Assembly.Location) ?? string.Empty;
                LaunchConfig.ResolveNativePaths(extDir, config.DevBinariesDir,
                    out string adapterPath, out string agentPath,
                    out string adapterSource, out string agentSource);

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

                WriteDebugOutput(
                    $"[ValkyrieDbg] Adapter ({adapterSource}): {adapterPath}\r\n" +
                    $"[ValkyrieDbg] Agent   ({agentSource}): {agentPath}\r\n");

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

        private static void WriteDebugOutput(string message)
        {
            ThreadHelper.ThrowIfNotOnUIThread();
            try
            {
                if (Package.GetGlobalService(typeof(SVsOutputWindow)) is IVsOutputWindow outWin)
                {
                    Guid debugPaneGuid = VSConstants.GUID_OutWindowDebugPane;
                    if (outWin.GetPane(ref debugPaneGuid, out IVsOutputWindowPane pane) == VSConstants.S_OK && pane != null)
                    {
                        pane.OutputStringThreadSafe(message);
                    }
                }
            }
            catch
            {
            }
        }
    }
}

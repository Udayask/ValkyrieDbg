using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using Microsoft.VisualStudio.Shell;
using Microsoft.Win32;

namespace ValkyrieDbg
{
    public partial class LaunchDialog : Window
    {
        public LaunchConfig ResultConfig { get; private set; }
        private readonly LaunchConfig _initialConfig;
        private bool _attachMode;
        private List<RemoteProcessItem> _allProcesses = new List<RemoteProcessItem>();

        public LaunchDialog(LaunchConfig initial)
        {
            InitializeComponent();
            _initialConfig = initial ?? new LaunchConfig();
            ApplyConfigToUi(_initialConfig);
            UpdateBinarySourceHint();
            Loaded += (_, __) =>
            {
                TriggerAgentPing();
                if (_attachMode) TriggerProcessRefresh();
            };
        }

        private void UpdateBinarySourceHint()
        {
            string extDir = Path.GetDirectoryName(typeof(ValkyriePackage).Assembly.Location) ?? string.Empty;
            LaunchConfig.ResolveNativePaths(extDir, _initialConfig.DevBinariesDir,
                out string adapterPath, out _, out string adapterSource, out _);
            if (adapterSource != "bundled VSIX")
            {
                FooterHint.Text = $"Using {adapterSource}: {Path.GetDirectoryName(adapterPath)}  •  Ctrl+Shift+Alt+V";
            }
        }

        private void ApplyConfigToUi(LaunchConfig cfg)
        {
            ExePathBox.Text = cfg.ExecutablePath ?? string.Empty;
            CwdBox.Text = cfg.WorkingDirectory ?? string.Empty;
            ArgsBox.Text = cfg.Arguments ?? string.Empty;
            TargetDllsBox.Text = cfg.TargetDlls ?? string.Empty;
            SymbolPathsBox.Text = SymbolPathsToLines(cfg.SymbolPaths);
            HostBox.Text = string.IsNullOrWhiteSpace(cfg.Host) ? "127.0.0.1" : cfg.Host;
            PortBox.Text = (cfg.Port > 0 ? cfg.Port : 47110).ToString();
            AutoStartCheck.IsChecked = cfg.AutoStartAgent;
            FollowChildrenCheck.IsChecked = cfg.FollowChildren;
            StopOnEntryCheck.IsChecked = cfg.StopOnEntry;
            EnableLogCheck.IsChecked = cfg.EnableDapLog;
            AttachPidBox.Text = cfg.AttachProcessId > 0 ? cfg.AttachProcessId.ToString() : string.Empty;
            SetAttachMode(cfg.AttachMode, refreshList: false);
        }

        private void SetAttachMode(bool attach, bool refreshList)
        {
            _attachMode = attach;
            LaunchCard.Visibility = attach ? Visibility.Collapsed : Visibility.Visible;
            AttachCard.Visibility = attach ? Visibility.Visible : Visibility.Collapsed;
            LaunchActionBtn.Content = attach ? "🔗  ATTACH VALKYRIEDBG" : "🚀  LAUNCH VALKYRIEDBG";
            ModeLaunchBtn.BorderBrush = new SolidColorBrush(attach ? Color.FromRgb(0x25, 0x35, 0x4C) : Color.FromRgb(0x00, 0xE5, 0xFF));
            ModeAttachBtn.BorderBrush = new SolidColorBrush(attach ? Color.FromRgb(0x00, 0xE5, 0xFF) : Color.FromRgb(0x25, 0x35, 0x4C));
            if (attach && refreshList)
                TriggerProcessRefresh();
        }

        private LaunchConfig ReadConfigFromUi()
        {
            int.TryParse(PortBox.Text.Trim(), out int port);
            if (port <= 0 || port > 65535) port = 47110;
            int.TryParse(AttachPidBox.Text.Trim(), out int attachPid);

            return new LaunchConfig
            {
                AttachMode = _attachMode,
                AttachProcessId = attachPid > 0 ? attachPid : 0,
                ExecutablePath = ExePathBox.Text.Trim(),
                WorkingDirectory = CwdBox.Text.Trim(),
                Arguments = ArgsBox.Text.Trim(),
                TargetDlls = TargetDllsBox.Text.Trim(),
                SymbolPaths = SymbolPathsToLines(SymbolPathsBox.Text),
                Host = string.IsNullOrWhiteSpace(HostBox.Text) ? "127.0.0.1" : HostBox.Text.Trim(),
                Port = port,
                AutoStartAgent = AutoStartCheck.IsChecked == true,
                FollowChildren = FollowChildrenCheck.IsChecked == true,
                StopOnEntry = StopOnEntryCheck.IsChecked == true,
                EnableDapLog = EnableLogCheck.IsChecked == true,
                StepTimeoutSeconds = _initialConfig.StepTimeoutSeconds,
                DevBinariesDir = _initialConfig.DevBinariesDir ?? string.Empty
            };
        }

        private void TriggerAgentPing()
        {
            if (AutoStartCheck.IsChecked == true)
            {
                StatusDot.Fill = new SolidColorBrush(Color.FromRgb(0x00, 0xE5, 0xFF));
                StatusText.Text = "LOCAL AUTO-START";
                return;
            }

            string host = string.IsNullOrWhiteSpace(HostBox.Text) ? "127.0.0.1" : HostBox.Text.Trim();
            int.TryParse(PortBox.Text.Trim(), out int port);
            if (port <= 0) port = 47110;

            StatusDot.Fill = new SolidColorBrush(Color.FromRgb(0xFF, 0xC1, 0x07));
            StatusText.Text = "PINGING...";

            ThreadHelper.JoinableTaskFactory.RunAsync(async () =>
            {
                var ping = await LaunchConfig.PingAgentAsync(host, port).ConfigureAwait(false);
                await ThreadHelper.JoinableTaskFactory.SwitchToMainThreadAsync();
                if (AutoStartCheck.IsChecked == true)
                    return;
                if (ping.State == LaunchConfig.AgentPingState.Online)
                {
                    StatusDot.Fill = new SolidColorBrush(Color.FromRgb(0x00, 0xE6, 0x76));
                    StatusText.Text = $"AGENT ONLINE ({port})";
                    StatusText.ToolTip = $"The agent at {host}:{port} answered the handshake (protocol v{ping.ProtocolVersion}).";
                }
                else if (ping.State == LaunchConfig.AgentPingState.Busy)
                {
                    StatusDot.Fill = new SolidColorBrush(Color.FromRgb(0xFF, 0xC1, 0x07));
                    StatusText.Text = $"AGENT BUSY ({port})";
                    StatusText.ToolTip = $"{host}:{port} accepted the connection but didn't answer the handshake. " +
                                         "The agent serves one debugger at a time; another session may be connected.";
                }
                else
                {
                    StatusDot.Fill = new SolidColorBrush(Color.FromRgb(0xFF, 0x91, 0x00));
                    StatusText.Text = $"OFFLINE ({port})";
                    StatusText.ToolTip = $"No agent answered at {host}:{port}. With adb forward, the port can accept " +
                                         "connections even when the agent on the device isn't running (Winlator closed or phone rebooted).";
                }
            }).FileAndForget("ValkyrieDbg/PingAgent");
        }

        private void Header_MouseLeftButtonDown(object sender, MouseButtonEventArgs e)
        {
            if (e.ButtonState == MouseButtonState.Pressed)
                DragMove();
        }

        private void Window_KeyDown(object sender, KeyEventArgs e)
        {
            if (e.Key == Key.Escape)
            {
                DialogResult = false;
                Close();
            }
            else if (e.Key == Key.Enter && (Keyboard.Modifiers & ModifierKeys.Control) != 0)
            {
                LaunchButton_Click(sender, e);
            }
        }

        private void BrowseExe_Click(object sender, RoutedEventArgs e)
        {
            var dlg = new OpenFileDialog
            {
                Title = "Select Target Executable (or Launcher EXE)",
                Filter = "Executables (*.exe)|*.exe|All Files (*.*)|*.*",
                CheckFileExists = true
            };

            string currentDir = CwdBox.Text.Trim();
            if (Directory.Exists(currentDir))
                dlg.InitialDirectory = currentDir;

            if (dlg.ShowDialog(this) == true)
            {
                ExePathBox.Text = dlg.FileName;
                string dir = Path.GetDirectoryName(dlg.FileName);
                if (!string.IsNullOrEmpty(dir))
                {
                    CwdBox.Text = dir;
                    AppendSymbolPath(dir);
                }
            }
        }

        private void BrowseCwd_Click(object sender, RoutedEventArgs e)
        {
            using (var dlg = new System.Windows.Forms.FolderBrowserDialog())
            {
                dlg.Description = "Select Working Directory";
                if (Directory.Exists(CwdBox.Text.Trim()))
                    dlg.SelectedPath = CwdBox.Text.Trim();

                if (dlg.ShowDialog() == System.Windows.Forms.DialogResult.OK)
                {
                    CwdBox.Text = dlg.SelectedPath;
                }
            }
        }

        private void AddSymbolFolder_Click(object sender, RoutedEventArgs e)
        {
            using (var dlg = new System.Windows.Forms.FolderBrowserDialog())
            {
                dlg.Description = "Add Local Folder Containing .pdb Symbols";
                if (dlg.ShowDialog() == System.Windows.Forms.DialogResult.OK)
                {
                    AppendSymbolPath(dlg.SelectedPath);
                }
            }
        }

        // Symbol paths are edited one folder per line. Saved configs may still use ';' (older versions, or
        // typed by hand); LaunchConfig splits on ';', CR and LF, so either form launches the same way.
        private static string[] SplitSymbolPaths(string text)
        {
            if (string.IsNullOrWhiteSpace(text)) return new string[0];
            var parts = text.Split(new[] { ';', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
            var result = new System.Collections.Generic.List<string>();
            foreach (string raw in parts)
            {
                string p = raw.Trim();
                if (p.Length > 0) result.Add(p);
            }
            return result.ToArray();
        }

        private static string SymbolPathsToLines(string text)
        {
            return string.Join(Environment.NewLine, SplitSymbolPaths(text));
        }

        private void AppendSymbolPath(string dir)
        {
            if (string.IsNullOrWhiteSpace(dir)) return;
            var existing = SplitSymbolPaths(SymbolPathsBox.Text);
            foreach (string p in existing)
            {
                if (string.Equals(p.TrimEnd('\\', '/'), dir.Trim().TrimEnd('\\', '/'), StringComparison.OrdinalIgnoreCase))
                    return;
            }
            SymbolPathsBox.Text = existing.Length == 0
                ? dir.Trim()
                : string.Join(Environment.NewLine, existing) + Environment.NewLine + dir.Trim();
        }

        private void ConvertToWinePath_Click(object sender, RoutedEventArgs e)
        {
            ExePathBox.Text = LaunchConfig.ConvertWindowsPathToWslWinePath(ExePathBox.Text);
            if (!string.IsNullOrWhiteSpace(CwdBox.Text))
                CwdBox.Text = LaunchConfig.ConvertWindowsPathToWslWinePath(CwdBox.Text);
        }

        private void PresetLocalWindows_Click(object sender, RoutedEventArgs e)
        {
            AutoStartCheck.IsChecked = true;
            HostBox.Text = "127.0.0.1";
            PortBox.Text = "47110";
            if (ExePathBox.Text.StartsWith("Z:\\mnt\\", StringComparison.OrdinalIgnoreCase) && ExePathBox.Text.Length > 9)
            {
                char drive = char.ToUpperInvariant(ExePathBox.Text[7]);
                ExePathBox.Text = $"{drive}:\\{ExePathBox.Text.Substring(9)}";
            }
            if (CwdBox.Text.StartsWith("Z:\\mnt\\", StringComparison.OrdinalIgnoreCase) && CwdBox.Text.Length > 9)
            {
                char drive = char.ToUpperInvariant(CwdBox.Text[7]);
                CwdBox.Text = $"{drive}:\\{CwdBox.Text.Substring(9)}";
            }
            TriggerAgentPing();
        }

        private void PresetWslWine_Click(object sender, RoutedEventArgs e)
        {
            AutoStartCheck.IsChecked = false;
            HostBox.Text = "127.0.0.1";
            PortBox.Text = "47110";
            ExePathBox.Text = LaunchConfig.ConvertWindowsPathToWslWinePath(ExePathBox.Text);
            CwdBox.Text = LaunchConfig.ConvertWindowsPathToWslWinePath(CwdBox.Text);
            FooterHint.Text = "WSL2: run `WINEDEBUG=-all wine dbg_agent.exe --console --port 47110` in Ubuntu";
            TriggerAgentPing();
        }

        private void PresetAndroid_Click(object sender, RoutedEventArgs e)
        {
            AutoStartCheck.IsChecked = false;
            HostBox.Text = "127.0.0.1";
            PortBox.Text = "47110";
            FooterHint.Text = "Android: `adb forward tcp:47110 tcp:47110`, then start dbg_agent.exe in Winlator (it opens a window; " +
                              "faster: Native\\ARM64EC\\dbg_agent.exe). Paths are as seen inside Winlator.";
            TriggerAgentPing();
        }

        private void AutoStartCheck_Changed(object sender, RoutedEventArgs e)
        {
            if (IsLoaded)
                TriggerAgentPing();
        }

        private void PingAgent_Click(object sender, RoutedEventArgs e)
        {
            TriggerAgentPing();
        }

        private void ModeLaunch_Click(object sender, RoutedEventArgs e)
        {
            SetAttachMode(false, refreshList: false);
        }

        private void ModeAttach_Click(object sender, RoutedEventArgs e)
        {
            SetAttachMode(true, refreshList: true);
        }

        private void RefreshProcesses_Click(object sender, RoutedEventArgs e)
        {
            TriggerProcessRefresh();
        }

        private void TriggerProcessRefresh()
        {
            bool localDirect = AutoStartCheck.IsChecked == true;
            string host = string.IsNullOrWhiteSpace(HostBox.Text) ? "127.0.0.1" : HostBox.Text.Trim();
            int.TryParse(PortBox.Text.Trim(), out int port);
            if (port <= 0 || port > 65535) port = 47110;

            string extDir = Path.GetDirectoryName(typeof(ValkyriePackage).Assembly.Location) ?? string.Empty;
            LaunchConfig.ResolveNativePaths(extDir, _initialConfig.DevBinariesDir,
                out string adapterPath, out _, out _, out _);

            FooterHint.Text = localDirect ? "Refreshing local Windows processes..." : $"Querying processes from {host}:{port}...";

            ThreadHelper.JoinableTaskFactory.RunAsync(async () =>
            {
                var (ok, procs, err) = await LaunchConfig.ListProcessesAsync(adapterPath, host, port, localDirect).ConfigureAwait(false);
                await ThreadHelper.JoinableTaskFactory.SwitchToMainThreadAsync();
                if (ok)
                {
                    _allProcesses = procs;
                    ApplyProcessFilter();
                    FooterHint.Text = $"Loaded {procs.Count} {(localDirect ? "local" : "remote")} processes. Select a process or enter its PID.";
                }
                else
                {
                    _allProcesses = new List<RemoteProcessItem>();
                    ProcessListBox.ItemsSource = null;
                    FooterHint.Text = $"Process list failed: {err}";
                }
            }).FileAndForget("ValkyrieDbg/ListProcesses");
        }

        private void ApplyProcessFilter()
        {
            string q = (ProcessFilterBox.Text ?? string.Empty).Trim();
            if (string.IsNullOrEmpty(q))
            {
                ProcessListBox.ItemsSource = _allProcesses;
                return;
            }
            var filtered = new List<RemoteProcessItem>();
            foreach (var p in _allProcesses)
            {
                if (p.Name.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0 ||
                    p.Pid.ToString().IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    filtered.Add(p);
                }
            }
            ProcessListBox.ItemsSource = filtered;
        }

        private void ProcessFilterBox_TextChanged(object sender, TextChangedEventArgs e)
        {
            ApplyProcessFilter();
        }

        private void ProcessListBox_SelectionChanged(object sender, SelectionChangedEventArgs e)
        {
            if (ProcessListBox.SelectedItem is RemoteProcessItem item)
            {
                AttachPidBox.Text = item.Pid.ToString();
            }
        }

        private void ProcessListBox_MouseDoubleClick(object sender, MouseButtonEventArgs e)
        {
            if (ProcessListBox.SelectedItem is RemoteProcessItem item)
            {
                AttachPidBox.Text = item.Pid.ToString();
                LaunchButton_Click(sender, e);
            }
        }

        private void AdbForward_Click(object sender, RoutedEventArgs e)
        {
            int.TryParse(PortBox.Text.Trim(), out int port);
            if (port <= 0 || port > 65535) port = 47110;
            AutoStartCheck.IsChecked = false;
            HostBox.Text = "127.0.0.1";
            FooterHint.Text = $"Running `adb forward tcp:{port} tcp:{port}`...";

            ThreadHelper.JoinableTaskFactory.RunAsync(async () =>
            {
                var (ok, msg) = await LaunchConfig.RunAdbForwardAsync(port).ConfigureAwait(false);
                await ThreadHelper.JoinableTaskFactory.SwitchToMainThreadAsync();
                FooterHint.Text = ok ? $"✓ {msg}" : $"adb forward failed: {msg}";
                TriggerAgentPing();
                if (ok && _attachMode)
                    TriggerProcessRefresh();
            }).FileAndForget("ValkyrieDbg/AdbForward");
        }

        private void LaunchButton_Click(object sender, RoutedEventArgs e)
        {
            if (_attachMode)
            {
                if (!int.TryParse(AttachPidBox.Text.Trim(), out int pid) || pid <= 0)
                {
                    MessageBox.Show(this, "Please select a running process or enter a valid numeric PID.", "ValkyrieDbg",
                        MessageBoxButton.OK, MessageBoxImage.Warning);
                    return;
                }
            }
            else if (string.IsNullOrWhiteSpace(ExePathBox.Text))
            {
                MessageBox.Show(this, "Please specify an executable to launch.", "ValkyrieDbg",
                    MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }

            ResultConfig = ReadConfigFromUi();
            ResultConfig.Save();
            DialogResult = true;
            Close();
        }

        private void CancelButton_Click(object sender, RoutedEventArgs e)
        {
            DialogResult = false;
            Close();
        }

        private void OpenAgentFolder_Click(object sender, RoutedEventArgs e)
        {
            try
            {
                string extDir = Path.GetDirectoryName(typeof(ValkyriePackage).Assembly.Location) ?? string.Empty;
                string nativeDir = Path.Combine(extDir, "Native");
                string dirToOpen = Directory.Exists(nativeDir) ? nativeDir : string.Empty;
                if (string.IsNullOrEmpty(dirToOpen))
                {
                    string devRel = LaunchConfig.DevBuildPath("Release");
                    if (!string.IsNullOrEmpty(devRel) && Directory.Exists(devRel))
                        dirToOpen = devRel;
                }
                if (string.IsNullOrEmpty(dirToOpen) || !Directory.Exists(dirToOpen))
                {
                    MessageBox.Show(this, "Could not locate the Native agent directory.", "ValkyrieDbg",
                        MessageBoxButton.OK, MessageBoxImage.Warning);
                    return;
                }
                Process.Start(new ProcessStartInfo("explorer.exe", $"\"{dirToOpen}\"") { UseShellExecute = true });
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, $"Failed to open agent folder:\n{ex.Message}", "ValkyrieDbg",
                    MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }

        private void ExportDiagnostics_Click(object sender, RoutedEventArgs e)
        {
            try
            {
                string desktop = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
                string defaultName = $"ValkyrieDbg_Diagnostics_{DateTime.Now:yyyyMMdd_HHmmss}.zip";
                var dlg = new SaveFileDialog
                {
                    Title = "Export ValkyrieDbg Diagnostic Bundle",
                    Filter = "ZIP Archive (*.zip)|*.zip",
                    FileName = defaultName,
                    InitialDirectory = Directory.Exists(desktop) ? desktop : LaunchConfig.SettingsDir
                };

                if (dlg.ShowDialog(this) != true)
                    return;

                int logCount = LaunchConfig.ExportDiagnosticsZip(dlg.FileName);
                FooterHint.Text = $"Exported {logCount} session log(s) to {Path.GetFileName(dlg.FileName)}";
                try
                {
                    System.Diagnostics.Process.Start("explorer.exe", $"/select,\"{dlg.FileName}\"");
                }
                catch
                {
                }
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, $"Failed to export diagnostics: {ex.Message}", "ValkyrieDbg",
                    MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }
    }
}

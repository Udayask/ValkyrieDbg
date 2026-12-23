using System;
using System.IO;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using Microsoft.Win32;

namespace ValkyrieDbg
{
    [DataContract]
    public sealed class ProfileRunConfig
    {
        [DataMember] public bool AttachMode { get; set; } = false;
        [DataMember] public int AttachPid { get; set; } = 0;
        [DataMember] public string Program { get; set; } = string.Empty;
        [DataMember] public string Arguments { get; set; } = string.Empty;
        [DataMember] public string WorkingDirectory { get; set; } = string.Empty;
        [DataMember] public string SymbolPaths { get; set; } = string.Empty;
        [DataMember] public string Host { get; set; } = "127.0.0.1";
        [DataMember] public int Port { get; set; } = 47110;
        [DataMember] public bool AutoStartAgent { get; set; } = true;
        [DataMember] public int SampleRateHz { get; set; } = 1000;
        [DataMember] public int DurationMs { get; set; } = 0;
        [DataMember] public bool ForceArm64Ec { get; set; } = false;
        [DataMember] public bool AndroidPmu { get; set; } = false;
        [DataMember] public string AdbSerial { get; set; } = string.Empty;

        public static string ConfigFilePath => Path.Combine(LaunchConfig.SettingsDir, "last_profile.json");

        public static ProfileRunConfig LoadWithLaunchFallback()
        {
            try
            {
                if (File.Exists(ConfigFilePath))
                {
                    using (var fs = File.OpenRead(ConfigFilePath))
                    {
                        var ser = new DataContractJsonSerializer(typeof(ProfileRunConfig));
                        if (ser.ReadObject(fs) is ProfileRunConfig saved)
                            return saved;
                    }
                }
            }
            catch { }

            var lc = LaunchConfig.Load();
            return new ProfileRunConfig
            {
                AttachMode = lc.AttachMode,
                AttachPid = lc.AttachProcessId,
                Program = lc.ExecutablePath ?? string.Empty,
                Arguments = lc.Arguments ?? string.Empty,
                WorkingDirectory = lc.WorkingDirectory ?? string.Empty,
                SymbolPaths = lc.SymbolPaths ?? string.Empty,
                Host = string.IsNullOrWhiteSpace(lc.Host) ? "127.0.0.1" : lc.Host,
                Port = (lc.Port > 0 && lc.Port <= 65535) ? lc.Port : 47110,
                AutoStartAgent = lc.AutoStartAgent,
                SampleRateHz = 1000,
                DurationMs = lc.AttachMode ? 5000 : 0,
            };
        }

        public void Save()
        {
            try
            {
                Directory.CreateDirectory(LaunchConfig.SettingsDir);
                using (var fs = File.Create(ConfigFilePath))
                {
                    var ser = new DataContractJsonSerializer(typeof(ProfileRunConfig));
                    ser.WriteObject(fs, this);
                }
            }
            catch { }
        }
    }

    public partial class ProfileTargetDialog : Window
    {
        public ProfileRunConfig ResultConfig { get; private set; }

        public ProfileTargetDialog()
        {
            InitializeComponent();
            LoadFromConfig(ProfileRunConfig.LoadWithLaunchFallback());
        }

        private void LoadFromConfig(ProfileRunConfig cfg)
        {
            RbAttach.IsChecked = cfg.AttachMode;
            RbLaunch.IsChecked = !cfg.AttachMode;
            TxtProgram.Text = cfg.Program ?? string.Empty;
            TxtArgs.Text = cfg.Arguments ?? string.Empty;
            TxtCwd.Text = cfg.WorkingDirectory ?? string.Empty;
            TxtPid.Text = cfg.AttachPid > 0 ? cfg.AttachPid.ToString() : string.Empty;
            TxtSymbols.Text = cfg.SymbolPaths ?? string.Empty;
            TxtHost.Text = string.IsNullOrWhiteSpace(cfg.Host) ? "127.0.0.1" : cfg.Host;
            TxtPort.Text = ((cfg.Port > 0 && cfg.Port <= 65535) ? cfg.Port : 47110).ToString();
            ChkAutoStart.IsChecked = cfg.AutoStartAgent;
            TxtRateHz.Text = (cfg.SampleRateHz > 0 ? cfg.SampleRateHz : 1000).ToString();
            TxtDurationMs.Text = Math.Max(0, cfg.DurationMs).ToString();
            ChkArm64Ec.IsChecked = cfg.ForceArm64Ec;
            ChkAndroidPmu.IsChecked = cfg.AndroidPmu;
            TxtAdbSerial.Text = cfg.AdbSerial ?? string.Empty;
            UpdateModePanels();
        }

        private void ModeRadio_Changed(object sender, RoutedEventArgs e)
        {
            UpdateModePanels();
        }

        private void UpdateModePanels()
        {
            if (PanelLaunch == null || PanelAttach == null) return;
            bool attach = (RbAttach.IsChecked == true);
            PanelLaunch.Visibility = attach ? Visibility.Collapsed : Visibility.Visible;
            PanelAttach.Visibility = attach ? Visibility.Visible : Visibility.Collapsed;
            if (attach && string.Equals((TxtDurationMs.Text ?? "").Trim(), "0", StringComparison.Ordinal))
            {
                TxtDurationMs.Text = "5000";
            }
        }

        private void BtnBrowseExe_Click(object sender, RoutedEventArgs e)
        {
            var dlg = new OpenFileDialog
            {
                Title = "Select Target Executable to Profile",
                Filter = "Executables (*.exe)|*.exe|All Files (*.*)|*.*",
            };
            if (dlg.ShowDialog(this) == true)
            {
                TxtProgram.Text = dlg.FileName;
                if (string.IsNullOrWhiteSpace(TxtCwd.Text))
                {
                    TxtCwd.Text = Path.GetDirectoryName(dlg.FileName) ?? string.Empty;
                }
            }
        }

        private void BtnBrowseCwd_Click(object sender, RoutedEventArgs e)
        {
            using (var dlg = new System.Windows.Forms.FolderBrowserDialog { Description = "Select Working Directory" })
            {
                if (Directory.Exists(TxtCwd.Text)) dlg.SelectedPath = TxtCwd.Text;
                if (dlg.ShowDialog() == System.Windows.Forms.DialogResult.OK)
                {
                    TxtCwd.Text = dlg.SelectedPath;
                }
            }
        }

        private async void BtnRefreshProcs_Click(object sender, RoutedEventArgs e)
        {
            BtnRefreshProcs.IsEnabled = false;
            TxtAgentStatus.Foreground = new SolidColorBrush(Color.FromRgb(0x8B, 0x98, 0xAD));
            TxtAgentStatus.Text = "Querying processes...";
            try
            {
                var lc = LaunchConfig.Load();
                string extDir = Path.GetDirectoryName(typeof(ValkyriePackage).Assembly.Location) ?? string.Empty;
                LaunchConfig.ResolveNativePaths(extDir, lc.DevBinariesDir, out string adapterPath, out _, out _, out _);
                string host = string.IsNullOrWhiteSpace(TxtHost.Text) ? "127.0.0.1" : TxtHost.Text.Trim();
                int port = int.TryParse(TxtPort.Text, out int p) && p > 0 && p <= 65535 ? p : 47110;
                bool localDirect = (ChkAutoStart.IsChecked == true);

                var res = await LaunchConfig.ListProcessesAsync(adapterPath, host, port, localDirect);
                if (!res.ok)
                {
                    TxtAgentStatus.Foreground = new SolidColorBrush(Color.FromRgb(0xEF, 0x53, 0x50));
                    TxtAgentStatus.Text = $"Process list failed: {res.error}";
                    return;
                }
                CmbProcesses.ItemsSource = res.processes;
                TxtAgentStatus.Foreground = new SolidColorBrush(Color.FromRgb(0x2E, 0xCC, 0x71));
                TxtAgentStatus.Text = $"Found {res.processes.Count} process(es).";
            }
            finally
            {
                BtnRefreshProcs.IsEnabled = true;
            }
        }

        private void CmbProcesses_SelectionChanged(object sender, SelectionChangedEventArgs e)
        {
            if (CmbProcesses.SelectedItem is RemoteProcessItem item)
            {
                TxtPid.Text = item.Pid.ToString();
            }
        }

        private async void BtnTestAgent_Click(object sender, RoutedEventArgs e)
        {
            string host = string.IsNullOrWhiteSpace(TxtHost.Text) ? "127.0.0.1" : TxtHost.Text.Trim();
            int port = int.TryParse(TxtPort.Text, out int p) && p > 0 && p <= 65535 ? p : 47110;
            TxtAgentStatus.Foreground = new SolidColorBrush(Color.FromRgb(0x8B, 0x98, 0xAD));
            TxtAgentStatus.Text = $"Pinging {host}:{port}...";
            var res = await LaunchConfig.PingAgentAsync(host, port);
            if (res.State == LaunchConfig.AgentPingState.Online)
            {
                TxtAgentStatus.Foreground = new SolidColorBrush(Color.FromRgb(0x2E, 0xCC, 0x71));
                TxtAgentStatus.Text = $"Online (protocol v{res.ProtocolVersion})";
            }
            else if (res.State == LaunchConfig.AgentPingState.Busy)
            {
                TxtAgentStatus.Foreground = new SolidColorBrush(Color.FromRgb(0xFF, 0x91, 0x00));
                TxtAgentStatus.Text = "Busy (another client is connected to ValkAgent)";
            }
            else
            {
                TxtAgentStatus.Foreground = new SolidColorBrush(Color.FromRgb(0xEF, 0x53, 0x50));
                TxtAgentStatus.Text = "Offline (start ValkAgent.exe on target or enable Auto-Start)";
            }
        }

        private async void BtnAdbForward_Click(object sender, RoutedEventArgs e)
        {
            int port = int.TryParse(TxtPort.Text, out int p) && p > 0 && p <= 65535 ? p : 47110;
            TxtAgentStatus.Foreground = new SolidColorBrush(Color.FromRgb(0x8B, 0x98, 0xAD));
            TxtAgentStatus.Text = $"Running adb forward tcp:{port}...";
            var res = await LaunchConfig.RunAdbForwardAsync(port);
            TxtAgentStatus.Foreground = new SolidColorBrush(res.ok ? Color.FromRgb(0x2E, 0xCC, 0x71) : Color.FromRgb(0xEF, 0x53, 0x50));
            TxtAgentStatus.Text = res.message;
        }

        private void BtnStart_Click(object sender, RoutedEventArgs e)
        {
            bool attach = (RbAttach.IsChecked == true);
            int pid = 0;
            if (attach)
            {
                if (!int.TryParse((TxtPid.Text ?? "").Trim(), out pid) || pid <= 0)
                {
                    MessageBox.Show(this, "Enter a valid positive Target PID to attach.", "ValkyrieProf", MessageBoxButton.OK, MessageBoxImage.Warning);
                    return;
                }
            }
            else if (string.IsNullOrWhiteSpace(TxtProgram.Text))
            {
                MessageBox.Show(this, "Enter or browse to a target executable.", "ValkyrieProf", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }

            int port = int.TryParse(TxtPort.Text, out int p) && p > 0 && p <= 65535 ? p : 47110;
            int rate = int.TryParse(TxtRateHz.Text, out int r) && r >= 10 && r <= 4000 ? r : 1000;
            int dur = int.TryParse(TxtDurationMs.Text, out int d) && d >= 0 ? d : (attach ? 5000 : 0);

            var cfg = new ProfileRunConfig
            {
                AttachMode = attach,
                AttachPid = pid,
                Program = (TxtProgram.Text ?? string.Empty).Trim(),
                Arguments = (TxtArgs.Text ?? string.Empty).Trim(),
                WorkingDirectory = (TxtCwd.Text ?? string.Empty).Trim(),
                SymbolPaths = (TxtSymbols.Text ?? string.Empty).Trim(),
                Host = string.IsNullOrWhiteSpace(TxtHost.Text) ? "127.0.0.1" : TxtHost.Text.Trim(),
                Port = port,
                AutoStartAgent = (ChkAutoStart.IsChecked == true),
                SampleRateHz = rate,
                DurationMs = dur,
                ForceArm64Ec = (ChkArm64Ec.IsChecked == true),
                AndroidPmu = (ChkAndroidPmu.IsChecked == true),
                AdbSerial = (TxtAdbSerial.Text ?? string.Empty).Trim(),
            };
            cfg.Save();
            ResultConfig = cfg;
            DialogResult = true;
        }
    }
}

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using EnvDTE;
using EnvDTE80;
using Microsoft.VisualStudio.Shell;
using Microsoft.Win32;

namespace ValkyrieDbg
{
    public partial class ProfilerToolWindowControl : UserControl
    {
        private ValkProfDocument _doc;
        private ValkProfFlameNode _selectedFlameNode;
        private System.Diagnostics.Process _activeRecordProc;
        private string _activeStopFile;

        public ProfilerToolWindowControl()
        {
            InitializeComponent();

            FlameGraph.FrameSelected += FlameGraph_FrameSelected;
            FlameGraph.ZoomChanged += FlameGraph_ZoomChanged;
            FlameGraph.NavigateRequested += FlameGraph_NavigateRequested;
            ValkyrieProfileStore.ProfileChanged += OnStoreProfileChanged;
            Unloaded += (s, e) => ValkyrieProfileStore.ProfileChanged -= OnStoreProfileChanged;

            if (ValkyrieProfileStore.ActiveProfile != null)
            {
                BindDocument(ValkyrieProfileStore.ActiveProfile);
            }
        }

        private void OnStoreProfileChanged(object sender, EventArgs e)
        {
#pragma warning disable VSTHRD001, VSTHRD110
            Dispatcher.BeginInvoke(new Action(() =>
            {
                if (!ReferenceEquals(_doc, ValkyrieProfileStore.ActiveProfile))
                {
                    BindDocument(ValkyrieProfileStore.ActiveProfile);
                }
            }));
#pragma warning restore VSTHRD001, VSTHRD110
        }

        private void BindDocument(ValkProfDocument doc)
        {
            _doc = doc;
            if (doc == null)
            {
                TxtMetaSummary.Text = "No profile loaded";
                EcBarGrid.Children.Clear();
                EcBarGrid.ColumnDefinitions.Clear();
                EcLegendPanel.Children.Clear();
                FlameGraph.SetFlameRoot(null);
                GridHotspots.ItemsSource = null;
                GridPmu.ItemsSource = null;
                GridEdges.ItemsSource = null;
                GridWaits.ItemsSource = null;
                ThreadTimeline.SetData(null, 1.0);
                TxtStatus.Text = "Profile cleared.";
                return;
            }

            var m = doc.Meta ?? new ValkProfMeta();
            TxtMetaSummary.Text =
                $"{m.Target}  |  {m.Host}  |  {m.TotalSamples} samples ({m.OnCpuSamples} on-CPU, {m.OffCpuSamples} off-CPU)  |  {m.DurationMs:0.#} ms @ {m.SampleRateHz} Hz";

            BuildEcBreakdownStrip(doc.EcBreakdown);
            FlameGraph.SetFlameRoot(doc.FlameGraph);
            ApplyHotspotFilter();
            BindGlobalPmu(doc);
            GridEdges.ItemsSource = doc.CallEdges;
            GridWaits.ItemsSource = doc.TopWaits;
            ThreadTimeline.SetData(doc.Threads, m.DurationMs);

            int heatFiles = doc.LineHeat?.Count ?? 0;
            TxtStatus.Text = $"Loaded {Path.GetFileName(doc.SourcePath)} ({heatFiles} source file(s) with line heat).";
        }

        private void BuildEcBreakdownStrip(List<ValkProfBucket> buckets)
        {
            EcBarGrid.Children.Clear();
            EcBarGrid.ColumnDefinitions.Clear();
            EcLegendPanel.Children.Clear();

            if (buckets == null || buckets.Count == 0) return;

            for (int i = 0; i < buckets.Count; ++i)
            {
                var b = buckets[i];
                if (b.Pct <= 0.0) continue;

                EcBarGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(Math.Max(0.5, b.Pct), GridUnitType.Star) });
                var brush = new SolidColorBrush(ValkyrieProfileStore.ParseHexColor(b.Color, Colors.SlateGray));
                brush.Freeze();

                var seg = new Border
                {
                    Background = brush,
                    ToolTip = $"{b.Name}: {b.Pct:0.00}% ({b.Samples} samples)",
                };
                Grid.SetColumn(seg, EcBarGrid.ColumnDefinitions.Count - 1);
                EcBarGrid.Children.Add(seg);

                var chip = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 0, 12, 0) };
                chip.Children.Add(new Border
                {
                    Width = 9,
                    Height = 9,
                    CornerRadius = new CornerRadius(2),
                    Background = brush,
                    VerticalAlignment = VerticalAlignment.Center,
                    Margin = new Thickness(0, 0, 5, 0),
                });
                chip.Children.Add(new TextBlock
                {
                    Text = $"{b.Name} {b.Pct:0.#}%",
                    Foreground = new SolidColorBrush(Color.FromRgb(0xC8, 0xD6, 0xE8)),
                    FontSize = 11,
                    VerticalAlignment = VerticalAlignment.Center,
                });
                EcLegendPanel.Children.Add(chip);
            }
        }

        private void ApplyHotspotFilter()
        {
            if (_doc == null || _doc.Hotspots == null)
            {
                GridHotspots.ItemsSource = null;
                return;
            }
            string needle = (TxtSearch.Text ?? string.Empty).Trim();
            if (string.IsNullOrEmpty(needle))
            {
                GridHotspots.ItemsSource = _doc.Hotspots;
            }
            else
            {
                GridHotspots.ItemsSource = _doc.Hotspots.Where(h =>
                    (!string.IsNullOrEmpty(h.Function) && h.Function.IndexOf(needle, StringComparison.OrdinalIgnoreCase) >= 0) ||
                    (!string.IsNullOrEmpty(h.Module) && h.Module.IndexOf(needle, StringComparison.OrdinalIgnoreCase) >= 0) ||
                    (!string.IsNullOrEmpty(h.Bucket) && h.Bucket.IndexOf(needle, StringComparison.OrdinalIgnoreCase) >= 0) ||
                    (!string.IsNullOrEmpty(h.SourceFile) && h.SourceFile.IndexOf(needle, StringComparison.OrdinalIgnoreCase) >= 0)).ToList();
            }
        }

        private void BindGlobalPmu(ValkProfDocument doc)
        {
            var rows = new List<PmuClusterRow>();
            if (doc?.GlobalPmu != null)
            {
                foreach (var kv in doc.GlobalPmu.OrderBy(k => k.Key))
                {
                    rows.Add(ToPmuRow("Global (All Hotspots)", kv.Key, kv.Value));
                }
            }
            if (doc?.Hotspots != null)
            {
                foreach (var h in doc.Hotspots.Where(x => x.Pmu != null && x.Pmu.Count > 0).Take(10))
                {
                    foreach (var kv in h.Pmu.OrderBy(k => k.Key))
                    {
                        rows.Add(ToPmuRow(h.Function, kv.Key, kv.Value));
                    }
                }
            }
            GridPmu.ItemsSource = rows;
            TxtPmuHeader.Text = rows.Count > 0
                ? $"Per-Cluster PMU Metrics ({rows.Count} cluster rows — click a hotspot to inspect)"
                : "Per-Cluster PMU Metrics (no hardware PMU counters in this capture)";
        }

        private static PmuClusterRow ToPmuRow(string scope, string cluster, ValkProfPmu p) => new PmuClusterRow
        {
            Scope = scope,
            Cluster = cluster,
            Ipc = p.Ipc,
            L1dMpki = p.L1dMpki,
            L2dMpki = p.L2dMpki,
            BranchMpki = p.BranchMpki,
            FrontendStallPct = p.FrontendStallPct,
            BackendStallPct = p.BackendStallPct,
            L1dTlbMpki = p.L1dTlbMpki,
            Cycles = p.Cycles,
            Instructions = p.Instructions,
        };

        private void BtnOpenProfile_Click(object sender, RoutedEventArgs e)
        {
            var dlg = new OpenFileDialog
            {
                Title = "Open ValkyrieProf Profile (.valkprof.json)",
                Filter = "ValkyrieProf JSON (*.valkprof.json;*.json)|*.valkprof.json;*.json|All Files (*.*)|*.*",
            };
            if (dlg.ShowDialog() == true)
            {
                try
                {
                    ValkyrieProfileStore.LoadFromFile(dlg.FileName);
                }
                catch (Exception ex)
                {
                    MessageBox.Show($"Failed to load profile:\n{ex.Message}", "ValkyrieProf", MessageBoxButton.OK, MessageBoxImage.Error);
                }
            }
        }

        private void BtnLoadSynthetic_Click(object sender, RoutedEventArgs e)
        {
            try
            {
                var cfg = LaunchConfig.Load();
                string extDir = Path.GetDirectoryName(typeof(ValkyriePackage).Assembly.Location) ?? string.Empty;
                string profExe = LaunchConfig.ResolveProfilerPath(extDir, cfg.DevBinariesDir, out string source);
                ValkyrieProfileStore.GenerateAndLoadSynthetic(profExe);
                TxtStatus.Text = $"Loaded synthetic ARM64EC demo via valk_prof.exe ({source}).";
            }
            catch (Exception ex)
            {
                MessageBox.Show($"Could not generate synthetic profile:\n{ex.Message}", "ValkyrieProf", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }

        private async void BtnRecordTarget_Click(object sender, RoutedEventArgs e)
        {
            var dlg = new ProfileTargetDialog();
            if (Application.Current?.MainWindow != null)
            {
                dlg.Owner = Application.Current.MainWindow;
            }
            if (dlg.ShowDialog() != true || dlg.ResultConfig == null)
            {
                return;
            }

            var rcfg = dlg.ResultConfig;
            var lcfg = LaunchConfig.Load();
            string extDir = Path.GetDirectoryName(typeof(ValkyriePackage).Assembly.Location) ?? string.Empty;
            string profExe = LaunchConfig.ResolveProfilerPath(extDir, lcfg.DevBinariesDir, out string profSource);
            LaunchConfig.ResolveNativePaths(extDir, lcfg.DevBinariesDir, out _, out string agentExe, out _, out _);

            if (!File.Exists(profExe))
            {
                MessageBox.Show($"Could not locate valk_prof.exe ({profExe}).", "ValkyrieProf", MessageBoxButton.OK, MessageBoxImage.Error);
                return;
            }

            string profDir = Path.Combine(LaunchConfig.SettingsDir, "profiles");
            Directory.CreateDirectory(profDir);
            string stamp = DateTime.Now.ToString("yyyyMMdd_HHmmss");
            string outPath = Path.Combine(profDir, $"capture_{stamp}.valkprof.json");
            string stopFile = outPath + ".stop";
            try { if (File.Exists(stopFile)) File.Delete(stopFile); } catch { }
            _activeStopFile = stopFile;

            var args = new StringBuilder();
            args.Append("record");
            if (rcfg.AttachMode)
            {
                args.Append($" --pid {rcfg.AttachPid}");
            }
            else
            {
                args.Append($" --program \"{rcfg.Program}\"");
                if (!string.IsNullOrWhiteSpace(rcfg.Arguments))
                    args.Append($" --args \"{rcfg.Arguments.Replace("\"", "\\\"")}\"");
                if (!string.IsNullOrWhiteSpace(rcfg.WorkingDirectory))
                    args.Append($" --cwd \"{rcfg.WorkingDirectory}\"");
            }

            args.Append($" --host \"{rcfg.Host}\"");
            args.Append($" --port {(rcfg.AutoStartAgent ? 0 : rcfg.Port)}");
            if (rcfg.AutoStartAgent)
            {
                args.Append(" --auto-start-agent");
                if (File.Exists(agentExe))
                    args.Append($" --agent-path \"{agentExe}\"");
            }
            args.Append($" --rate {rcfg.SampleRateHz}");
            if (rcfg.DurationMs > 0)
                args.Append($" --duration {rcfg.DurationMs}");
            if (!string.IsNullOrWhiteSpace(rcfg.SymbolPaths))
                args.Append($" --symbol-path \"{rcfg.SymbolPaths}\"");
            if (rcfg.ForceArm64Ec)
                args.Append(" --arm64ec");
            if (rcfg.AndroidPmu)
            {
                args.Append(" --android");
                if (!string.IsNullOrWhiteSpace(rcfg.AdbSerial))
                    args.Append($" --adb-serial \"{rcfg.AdbSerial}\"");
            }
            args.Append($" --stop-file \"{stopFile}\"");
            args.Append($" --out \"{outPath}\"");

            BtnRecordTarget.IsEnabled = false;
            BtnStopRecord.IsEnabled = true;
            BtnStopRecord.Visibility = Visibility.Visible;
            TxtStatus.Text = $"Recording live profile via valk_prof.exe ({profSource})...";

            try
            {
                var (exitCode, stderr) = await Task.Run(() =>
                {
                    var psi = new ProcessStartInfo
                    {
                        FileName = profExe,
                        Arguments = args.ToString(),
                        UseShellExecute = false,
                        CreateNoWindow = true,
                        RedirectStandardOutput = true,
                        RedirectStandardError = true,
                    };
                    var sbErr = new StringBuilder();
                    using (var proc = System.Diagnostics.Process.Start(psi))
                    {
                        if (proc == null) return (-1, "Failed to start valk_prof.exe.");
                        _activeRecordProc = proc;
                        proc.ErrorDataReceived += (s, ev) =>
                        {
                            if (!string.IsNullOrEmpty(ev.Data))
                            {
                                sbErr.AppendLine(ev.Data);
#pragma warning disable VSTHRD001, VSTHRD110
                                Dispatcher.BeginInvoke(new Action(() => TxtStatus.Text = ev.Data));
#pragma warning restore VSTHRD001, VSTHRD110
                            }
                        };
                        proc.BeginErrorReadLine();
                        _ = proc.StandardOutput.ReadToEnd();
                        proc.WaitForExit();
                        _activeRecordProc = null;
                        return (proc.ExitCode, sbErr.ToString().Trim());
                    }
                });

                if (exitCode == 0 && File.Exists(outPath))
                {
                    ValkyrieProfileStore.LoadFromFile(outPath);
                    TxtStatus.Text = $"Live profile captured and loaded: {Path.GetFileName(outPath)}";
                }
                else
                {
                    TxtStatus.Text = $"Capture ended (code {exitCode}).";
                    if (!string.IsNullOrWhiteSpace(stderr))
                    {
                        MessageBox.Show($"Live profile capture failed (exit {exitCode}):\n\n{stderr}",
                            "ValkyrieProf", MessageBoxButton.OK, MessageBoxImage.Warning);
                    }
                }
            }
            catch (Exception ex)
            {
                TxtStatus.Text = $"Capture error: {ex.Message}";
                MessageBox.Show($"Live profile capture error:\n{ex.Message}", "ValkyrieProf", MessageBoxButton.OK, MessageBoxImage.Error);
            }
            finally
            {
                _activeRecordProc = null;
                try { if (!string.IsNullOrEmpty(_activeStopFile) && File.Exists(_activeStopFile)) File.Delete(_activeStopFile); } catch { }
                _activeStopFile = null;
                BtnStopRecord.Visibility = Visibility.Collapsed;
                BtnRecordTarget.IsEnabled = true;
            }
        }

        private void BtnStopRecord_Click(object sender, RoutedEventArgs e)
        {
            if (!string.IsNullOrEmpty(_activeStopFile))
            {
                try
                {
                    File.WriteAllText(_activeStopFile, "stop");
                    TxtStatus.Text = "Stopping capture cleanly and finalizing profile...";
                    BtnStopRecord.IsEnabled = false;
                    return;
                }
                catch { }
            }
            var proc = _activeRecordProc;
            if (proc != null)
            {
                try
                {
                    if (!proc.HasExited)
                    {
                        proc.Kill();
                        TxtStatus.Text = "Stopped recording.";
                    }
                }
                catch { }
            }
        }

        private void BtnClear_Click(object sender, RoutedEventArgs e)
        {
            ValkyrieProfileStore.SetActiveProfile(null);
        }

        private void ChkHeatMargin_Changed(object sender, RoutedEventArgs e)
        {
            ValkyrieProfileStore.HeatMarginEnabled = (ChkHeatMargin.IsChecked == true);
        }

        private void TxtSearch_TextChanged(object sender, TextChangedEventArgs e)
        {
            FlameGraph.SearchFilter = TxtSearch.Text;
            ApplyHotspotFilter();
        }

        private void BtnZoomOut_Click(object sender, RoutedEventArgs e) => FlameGraph.ZoomOutOne();
        private void BtnResetZoom_Click(object sender, RoutedEventArgs e) => FlameGraph.ResetZoom();

        private void ChkBottomUp_Changed(object sender, RoutedEventArgs e)
        {
            FlameGraph.BottomUpFlame = (ChkBottomUp.IsChecked == true);
        }

        private void FlameGraph_ZoomChanged(object sender, ValkProfFlameNode zoomRoot)
        {
            BtnZoomOut.IsEnabled = FlameGraph.CanZoomOut;
            BtnResetZoom.IsEnabled = FlameGraph.CanZoomOut;
            TxtZoomScope.Text = zoomRoot == null
                ? "Root"
                : $"{(string.IsNullOrEmpty(zoomRoot.Module) ? "" : zoomRoot.Module + "!")}{zoomRoot.Name} ({zoomRoot.Pct:0.##}% — {zoomRoot.Samples} samples)";
        }

        private void FlameGraph_FrameSelected(object sender, ValkProfFlameNode node)
        {
            _selectedFlameNode = node;
            BtnOpenSelectedSource.IsEnabled = (node != null && !string.IsNullOrEmpty(node.SourceFile));
            if (node == null) return;
            string loc = string.IsNullOrEmpty(node.SourceFile) ? "" : $"  |  {node.SourceFile}{(node.Line > 0 ? ":" + node.Line : "")}";
            TxtSelectedFrame.Text =
                $"{(string.IsNullOrEmpty(node.Module) ? "" : node.Module + "!")}{node.Name}  —  Total {node.Pct:0.00}% ({node.Samples}), Self {node.SelfPct:0.00}% ({node.SelfSamples})  [{node.BucketId}]{loc}";
        }

        private void BtnOpenSelectedSource_Click(object sender, RoutedEventArgs e)
        {
            ThreadHelper.ThrowIfNotOnUIThread();
            if (_selectedFlameNode != null && !string.IsNullOrEmpty(_selectedFlameNode.SourceFile))
            {
                NavigateToSourceInVs(_selectedFlameNode.SourceFile, _selectedFlameNode.Line);
            }
        }

        private void FlameGraph_NavigateRequested(object sender, ValkProfFlameNode node)
        {
            ThreadHelper.ThrowIfNotOnUIThread();
            if (node != null && !string.IsNullOrEmpty(node.SourceFile))
            {
                NavigateToSourceInVs(node.SourceFile, node.Line);
            }
        }

        private void GridHotspots_SelectionChanged(object sender, SelectionChangedEventArgs e)
        {
            if (GridHotspots.SelectedItem is ValkProfHotspot h && h.Pmu != null && h.Pmu.Count > 0)
            {
                var rows = h.Pmu.OrderBy(k => k.Key).Select(kv => ToPmuRow(h.Function, kv.Key, kv.Value)).ToList();
                GridPmu.ItemsSource = rows;
                TxtPmuHeader.Text = $"Per-Cluster PMU Metrics for {h.Key}";
            }
            else if (_doc != null)
            {
                BindGlobalPmu(_doc);
            }
        }

        private void GridHotspots_MouseDoubleClick(object sender, MouseButtonEventArgs e)
        {
            ThreadHelper.ThrowIfNotOnUIThread();
            if (GridHotspots.SelectedItem is ValkProfHotspot h && !string.IsNullOrEmpty(h.SourceFile))
            {
                NavigateToSourceInVs(h.SourceFile, h.Line);
            }
        }

        private void NavigateToSourceInVs(string sourceFile, int line)
        {
            ThreadHelper.ThrowIfNotOnUIThread();
            try
            {
                var dte = Package.GetGlobalService(typeof(DTE)) as DTE2;
                string resolved = ResolveSourcePath(dte, sourceFile);
                if (string.IsNullOrEmpty(resolved) || !File.Exists(resolved))
                {
                    TxtStatus.Text = $"Source file not found on disk: {sourceFile} (open the solution or set VALKYRIEDBG_ROOT)";
                    return;
                }
                if (dte != null)
                {
                    var win = dte.ItemOperations.OpenFile(resolved, EnvDTE.Constants.vsViewKindTextView);
                    win?.Activate();
                    var doc = win?.Document ?? dte.ActiveDocument;
                    if (line > 0 && doc?.Selection is TextSelection sel)
                    {
                        sel.GotoLine(line, true);
                    }
                    TxtStatus.Text = $"Opened {resolved}{(line > 0 ? ":" + line : "")}";
                }
            }
            catch (Exception ex)
            {
                TxtStatus.Text = $"Could not open source file: {ex.Message}";
            }
        }

        private static string ResolveSourcePath(DTE2 dte, string sourceFile)
        {
            ThreadHelper.ThrowIfNotOnUIThread();
            if (string.IsNullOrWhiteSpace(sourceFile)) return null;
            if (File.Exists(sourceFile)) return sourceFile;

            string wantFile = Path.GetFileName(sourceFile);
            string[] wantParts = sourceFile.Replace('/', '\\').ToLowerInvariant()
                .Split(new[] { '\\' }, StringSplitOptions.RemoveEmptyEntries);

            // 1. Check already-open Visual Studio documents (longest path suffix match)
            if (dte?.Documents != null)
            {
                string bestOpen = null;
                int bestScore = 0;
                foreach (Document doc in dte.Documents)
                {
                    string fp = doc?.FullName;
                    if (string.IsNullOrEmpty(fp) || !File.Exists(fp)) continue;
                    int score = CountSuffixMatch(wantParts, fp);
                    if (score > bestScore) { bestScore = score; bestOpen = fp; }
                }
                if (!string.IsNullOrEmpty(bestOpen)) return bestOpen;
            }

            // 2. Gather candidate search roots: open VS solution, VALKYRIEDBG_ROOT, LaunchConfig dirs
            var roots = new List<string>();
            void AddRoot(string dir)
            {
                if (!string.IsNullOrEmpty(dir) && Directory.Exists(dir) &&
                    !roots.Any(r => string.Equals(r, dir, StringComparison.OrdinalIgnoreCase)))
                {
                    roots.Add(dir);
                }
            }

            try
            {
                string slnPath = dte?.Solution?.FullName;
                if (!string.IsNullOrEmpty(slnPath)) AddRoot(Path.GetDirectoryName(slnPath));
            }
            catch { }

            AddRoot(LaunchConfig.DevRoot);
            try
            {
                var cfg = LaunchConfig.Load();
                foreach (string raw in new[] { cfg.WorkingDirectory, cfg.DevBinariesDir, cfg.ExecutablePath })
                {
                    if (string.IsNullOrEmpty(raw)) continue;
                    string cur = File.Exists(raw) ? Path.GetDirectoryName(raw) : raw;
                    for (int up = 0; up < 4 && !string.IsNullOrEmpty(cur); ++up)
                    {
                        if (Directory.Exists(Path.Combine(cur, ".git")) || Directory.Exists(Path.Combine(cur, "test_harness")))
                        {
                            AddRoot(cur);
                            break;
                        }
                        cur = Path.GetDirectoryName(cur);
                    }
                }
            }
            catch { }

            // 3. Bounded search under roots (skipping build/obj/bin/.git) for best suffix match
            string bestFound = null;
            int bestFoundScore = 0;
            foreach (string root in roots)
            {
                SearchForSourceFile(root, wantFile, wantParts, 0, ref bestFound, ref bestFoundScore);
                if (bestFoundScore >= wantParts.Length && bestFound != null) return bestFound;
            }
            return bestFound ?? sourceFile;
        }

        private static void SearchForSourceFile(string dir, string wantFile, string[] wantParts, int depth,
                                                ref string bestPath, ref int bestScore)
        {
            if (depth > 4) return;
            try
            {
                string direct = Path.Combine(dir, wantFile);
                if (File.Exists(direct))
                {
                    int score = CountSuffixMatch(wantParts, direct);
                    if (score > bestScore) { bestScore = score; bestPath = direct; }
                }
                foreach (string sub in Directory.EnumerateDirectories(dir))
                {
                    string name = Path.GetFileName(sub);
                    if (string.IsNullOrEmpty(name)) continue;
                    if (name[0] == '.' || name.Equals("build", StringComparison.OrdinalIgnoreCase) ||
                        name.StartsWith("build-", StringComparison.OrdinalIgnoreCase) ||
                        name.Equals("bin", StringComparison.OrdinalIgnoreCase) ||
                        name.Equals("obj", StringComparison.OrdinalIgnoreCase) ||
                        name.Equals("dist", StringComparison.OrdinalIgnoreCase) ||
                        name.Equals("node_modules", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }
                    SearchForSourceFile(sub, wantFile, wantParts, depth + 1, ref bestPath, ref bestScore);
                }
            }
            catch { }
        }

        private static int CountSuffixMatch(string[] wantParts, string candidatePath)
        {
            string[] candParts = candidatePath.Replace('/', '\\').ToLowerInvariant()
                .Split(new[] { '\\' }, StringSplitOptions.RemoveEmptyEntries);
            int iw = wantParts.Length - 1, ic = candParts.Length - 1, n = 0;
            while (iw >= 0 && ic >= 0 && string.Equals(wantParts[iw], candParts[ic], StringComparison.Ordinal))
            {
                n++; iw--; ic--;
            }
            return n;
        }
    }
}

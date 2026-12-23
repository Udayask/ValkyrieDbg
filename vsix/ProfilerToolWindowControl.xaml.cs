using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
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
            if (node == null) return;
            string loc = string.IsNullOrEmpty(node.SourceFile) ? "" : $"  |  {node.SourceFile}{(node.Line > 0 ? ":" + node.Line : "")}";
            TxtSelectedFrame.Text =
                $"{(string.IsNullOrEmpty(node.Module) ? "" : node.Module + "!")}{node.Name}  —  Total {node.Pct:0.00}% ({node.Samples}), Self {node.SelfPct:0.00}% ({node.SelfSamples})  [{node.BucketId}]{loc}";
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
                string resolved = ResolveSourcePath(sourceFile);
                if (string.IsNullOrEmpty(resolved) || !File.Exists(resolved))
                {
                    TxtStatus.Text = $"Source file not found on disk: {sourceFile}";
                    return;
                }
                if (Package.GetGlobalService(typeof(DTE)) is DTE2 dte)
                {
                    dte.ItemOperations.OpenFile(resolved);
                    if (line > 0 && dte.ActiveDocument?.Selection is TextSelection sel)
                    {
                        sel.GotoLine(line, true);
                    }
                    TxtStatus.Text = $"Opened {Path.GetFileName(resolved)}:{line}";
                }
            }
            catch (Exception ex)
            {
                TxtStatus.Text = $"Could not open source file: {ex.Message}";
            }
        }

        private static string ResolveSourcePath(string sourceFile)
        {
            if (File.Exists(sourceFile)) return sourceFile;
            string devRoot = LaunchConfig.DevRoot;
            if (!string.IsNullOrEmpty(devRoot))
            {
                string cand = Path.Combine(devRoot, "test_harness", Path.GetFileName(sourceFile));
                if (File.Exists(cand)) return cand;
            }
            return sourceFile;
        }
    }
}

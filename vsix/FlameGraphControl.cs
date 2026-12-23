using System;
using System.Collections.Generic;
using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;

namespace ValkyrieDbg
{
    /// <summary>
    /// Native WPF interactive Flame Graph / Icicle Chart control rendered directly via DrawingContext.
    /// Supports click-to-zoom, hover tooltips, live search highlighting, and double-click navigation to source.
    /// </summary>
    public sealed class FlameGraphControl : FrameworkElement
    {
        private sealed class LayoutRect
        {
            public Rect Bounds;
            public ValkProfFlameNode Node;
            public int Depth;
        }

        private const double RowHeight = 23.0;
        private const double RowGap = 2.0;
        private const double TopPadding = 6.0;
        private const double SidePadding = 6.0;

        private ValkProfFlameNode _root;
        private ValkProfFlameNode _zoomRoot;
        private readonly Stack<ValkProfFlameNode> _zoomStack = new Stack<ValkProfFlameNode>();
        private readonly List<LayoutRect> _rects = new List<LayoutRect>();
        private LayoutRect _hovered;
        private ValkProfFlameNode _selected;
        private ValkProfFlameNode _lastClickNode;
        private bool _lastClickZoomed;
        private string _searchFilter = string.Empty;
        private bool _bottomUpFlame = false;

        private readonly ToolTip _tooltip;
        private readonly Typeface _labelTypeface = new Typeface(new FontFamily("Consolas, Segoe UI"), FontStyles.Normal, FontWeights.SemiBold, FontStretches.Normal);
        private static readonly Brush BgBrush = Freeze(new SolidColorBrush(Color.FromRgb(0x08, 0x0C, 0x12)));
        private static readonly Brush EmptyTextBrush = Freeze(new SolidColorBrush(Color.FromRgb(0x8B, 0x98, 0xAD)));
        private static readonly Brush TextDarkBrush = Freeze(new SolidColorBrush(Color.FromRgb(0x06, 0x0A, 0x10)));
        private static readonly Brush TextLightBrush = Freeze(new SolidColorBrush(Color.FromRgb(0xF0, 0xF6, 0xFC)));
        private static readonly Pen HoverPen = FreezePen(new SolidColorBrush(Color.FromRgb(0x00, 0xE5, 0xFF)), 1.6);
        private static readonly Pen SearchPen = FreezePen(new SolidColorBrush(Color.FromRgb(0xFF, 0xD6, 0x00)), 1.5);
        private static readonly Pen FrameEdgePen = FreezePen(new SolidColorBrush(Color.FromArgb(0x88, 0x08, 0x0C, 0x12)), 0.8);

        public event EventHandler<ValkProfFlameNode> FrameSelected;
        public event EventHandler<ValkProfFlameNode> ZoomChanged;
        public event EventHandler<ValkProfFlameNode> NavigateRequested;

        public FlameGraphControl()
        {
            Focusable = true;
            SnapsToDevicePixels = true;
            ClipToBounds = true;
            _tooltip = new ToolTip
            {
                Background = new SolidColorBrush(Color.FromRgb(0x11, 0x18, 0x24)),
                Foreground = new SolidColorBrush(Color.FromRgb(0xE6, 0xED, 0xF3)),
                BorderBrush = new SolidColorBrush(Color.FromRgb(0x00, 0xE5, 0xFF)),
                BorderThickness = new Thickness(1),
                Padding = new Thickness(10, 7, 10, 7),
                FontFamily = new FontFamily("Consolas, Segoe UI"),
                FontSize = 11.5,
            };
            ToolTip = _tooltip;
            ToolTipService.SetInitialShowDelay(this, 120);
            ToolTipService.SetShowDuration(this, 15000);
        }

        public ValkProfFlameNode ZoomRoot => _zoomRoot;
        public bool CanZoomOut => _zoomStack.Count > 0;

        public bool BottomUpFlame
        {
            get => _bottomUpFlame;
            set
            {
                if (_bottomUpFlame != value)
                {
                    _bottomUpFlame = value;
                    InvalidateVisual();
                }
            }
        }

        public string SearchFilter
        {
            get => _searchFilter;
            set
            {
                string next = (value ?? string.Empty).Trim();
                if (!string.Equals(_searchFilter, next, StringComparison.OrdinalIgnoreCase))
                {
                    _searchFilter = next;
                    InvalidateVisual();
                }
            }
        }

        public void SetFlameRoot(ValkProfFlameNode root)
        {
            _root = root;
            _zoomRoot = root;
            _zoomStack.Clear();
            _hovered = null;
            _selected = root;
            InvalidateMeasure();
            InvalidateVisual();
            ZoomChanged?.Invoke(this, _zoomRoot);
        }

        public void ResetZoom()
        {
            if (_root == null) return;
            _zoomRoot = _root;
            _zoomStack.Clear();
            InvalidateMeasure();
            InvalidateVisual();
            ZoomChanged?.Invoke(this, _zoomRoot);
        }

        public void ZoomOutOne()
        {
            if (_zoomStack.Count == 0) return;
            _zoomRoot = _zoomStack.Pop();
            InvalidateMeasure();
            InvalidateVisual();
            ZoomChanged?.Invoke(this, _zoomRoot);
        }

        private int ComputeMaxDepth(ValkProfFlameNode node)
        {
            if (node == null) return 0;
            int best = 0;
            if (node.Children != null)
            {
                foreach (var ch in node.Children)
                {
                    int d = ComputeMaxDepth(ch);
                    if (d > best) best = d;
                }
            }
            return best + 1;
        }

        protected override Size MeasureOverride(Size availableSize)
        {
            double w = double.IsInfinity(availableSize.Width) ? 800.0 : Math.Max(320.0, availableSize.Width);
            int rows = Math.Max(4, ComputeMaxDepth(_zoomRoot));
            double h = TopPadding * 2 + rows * (RowHeight + RowGap) + 12.0;
            return new Size(w, h);
        }

        protected override void OnRender(DrawingContext dc)
        {
            base.OnRender(dc);
            _rects.Clear();

            double width = ActualWidth;
            double height = ActualHeight;
            dc.DrawRectangle(BgBrush, null, new Rect(0, 0, width, height));

            double dpi = VisualTreeHelper.GetDpi(this).PixelsPerDip;
            if (_zoomRoot == null || _zoomRoot.Samples <= 0)
            {
                var emptyFt = new FormattedText(
                    "No profile loaded. Click 'Open .valkprof...' or 'Load Synthetic Demo' above.",
                    CultureInfo.InvariantCulture, FlowDirection.LeftToRight,
                    _labelTypeface, 12.5, EmptyTextBrush, dpi);
                dc.DrawText(emptyFt, new Point(16, 20));
                return;
            }

            int maxDepth = ComputeMaxDepth(_zoomRoot);
            double usableW = Math.Max(40.0, width - SidePadding * 2);
            BuildLayout(_zoomRoot, SidePadding, usableW, 0, maxDepth);

            bool hasFilter = !string.IsNullOrEmpty(_searchFilter);

            foreach (var r in _rects)
            {
                if (r.Bounds.Width < 1.2) continue;

                Color baseColor = ValkyrieProfileStore.ParseHexColor(r.Node.Color, Color.FromRgb(0x37, 0x47, 0x4F));
                bool matches = !hasFilter || NodeMatchesFilter(r.Node, _searchFilter);
                bool isHover = (_hovered != null && ReferenceEquals(_hovered.Node, r.Node));
                bool isSel = ReferenceEquals(_selected, r.Node);

                byte alpha = matches ? (byte)235 : (byte)64;
                if (isHover)
                {
                    baseColor = Color.FromRgb(
                        (byte)Math.Min(255, baseColor.R + 28),
                        (byte)Math.Min(255, baseColor.G + 28),
                        (byte)Math.Min(255, baseColor.B + 28));
                }
                var fill = new SolidColorBrush(Color.FromArgb(alpha, baseColor.R, baseColor.G, baseColor.B));
                fill.Freeze();

                Pen border = isHover ? HoverPen : (hasFilter && matches ? SearchPen : (isSel ? HoverPen : FrameEdgePen));
                dc.DrawRoundedRectangle(fill, border, r.Bounds, 2.5, 2.5);

                if (r.Bounds.Width >= 36.0)
                {
                    string label = FormatBarLabel(r.Node);
                    double luminance = 0.299 * baseColor.R + 0.587 * baseColor.G + 0.114 * baseColor.B;
                    Brush textBrush = (matches && luminance > 155) ? TextDarkBrush : TextLightBrush;

                    var ft = new FormattedText(
                        label, CultureInfo.InvariantCulture, FlowDirection.LeftToRight,
                        _labelTypeface, 11.0, textBrush, dpi)
                    {
                        MaxTextWidth = Math.Max(1.0, r.Bounds.Width - 8.0),
                        MaxLineCount = 1,
                        Trimming = TextTrimming.CharacterEllipsis,
                    };
                    double ty = r.Bounds.Y + Math.Max(1.0, (r.Bounds.Height - ft.Height) * 0.5);
                    dc.DrawText(ft, new Point(r.Bounds.X + 4.0, ty));
                }
            }
        }

        private void BuildLayout(ValkProfFlameNode node, double x, double width, int depth, int maxDepth)
        {
            if (node == null || width < 0.8) return;

            int row = _bottomUpFlame ? (maxDepth - 1 - depth) : depth;
            double y = TopPadding + row * (RowHeight + RowGap);
            _rects.Add(new LayoutRect
            {
                Bounds = new Rect(x, y, Math.Max(1.0, width - 1.0), RowHeight),
                Node = node,
                Depth = depth,
            });

            if (node.Children == null || node.Children.Count == 0 || node.Samples <= 0) return;

            double curX = x;
            foreach (var ch in node.Children)
            {
                if (ch.Samples <= 0) continue;
                double cw = width * ((double)ch.Samples / node.Samples);
                if (cw >= 0.8)
                {
                    BuildLayout(ch, curX, cw, depth + 1, maxDepth);
                }
                curX += cw;
            }
        }

        private static string FormatBarLabel(ValkProfFlameNode n)
        {
            string modPrefix = string.IsNullOrEmpty(n.Module) ? string.Empty : (n.Module + "!");
            return $"{modPrefix}{n.Name} ({n.Pct:0.#}%)";
        }

        private static bool NodeMatchesFilter(ValkProfFlameNode n, string needle)
        {
            return (!string.IsNullOrEmpty(n.Name) && n.Name.IndexOf(needle, StringComparison.OrdinalIgnoreCase) >= 0) ||
                   (!string.IsNullOrEmpty(n.Module) && n.Module.IndexOf(needle, StringComparison.OrdinalIgnoreCase) >= 0) ||
                   (!string.IsNullOrEmpty(n.BucketId) && n.BucketId.IndexOf(needle, StringComparison.OrdinalIgnoreCase) >= 0) ||
                   (!string.IsNullOrEmpty(n.SourceFile) && n.SourceFile.IndexOf(needle, StringComparison.OrdinalIgnoreCase) >= 0);
        }

        private LayoutRect HitTestRect(Point pt)
        {
            for (int i = _rects.Count - 1; i >= 0; --i)
            {
                if (_rects[i].Bounds.Contains(pt)) return _rects[i];
            }
            return null;
        }

        protected override void OnMouseMove(MouseEventArgs e)
        {
            base.OnMouseMove(e);
            var hit = HitTestRect(e.GetPosition(this));
            if (!ReferenceEquals(hit?.Node, _hovered?.Node))
            {
                _hovered = hit;
                Cursor = hit != null ? Cursors.Hand : Cursors.Arrow;
                if (hit != null)
                {
                    var n = hit.Node;
                    string loc = string.IsNullOrEmpty(n.SourceFile) ? "" : $"\nSource: {n.SourceFile}{(n.Line > 0 ? ":" + n.Line : "")}";
                    _tooltip.Content =
                        $"{(string.IsNullOrEmpty(n.Module) ? "" : n.Module + "!")}{n.Name}\n" +
                        $"Bucket: {n.BucketId}\n" +
                        $"Total:  {n.Pct:0.00}% ({n.Samples} samples)\n" +
                        $"Self:   {n.SelfPct:0.00}% ({n.SelfSamples} samples)" +
                        loc +
                        "\n\nClick to zoom  |  Double-click to open source";
                    _tooltip.IsOpen = true;
                }
                else
                {
                    _tooltip.IsOpen = false;
                }
                InvalidateVisual();
            }
        }

        protected override void OnMouseLeave(MouseEventArgs e)
        {
            base.OnMouseLeave(e);
            _hovered = null;
            _tooltip.IsOpen = false;
            InvalidateVisual();
        }

        protected override void OnMouseLeftButtonDown(MouseButtonEventArgs e)
        {
            base.OnMouseLeftButtonDown(e);
            var hit = HitTestRect(e.GetPosition(this));

            // Click #1 may have zoomed and moved the clicked bar out from under the cursor before Click #2 arrives;
            // honor the double-click against the node that Click #1 actually targeted!
            if (e.ClickCount >= 2)
            {
                var target = _lastClickNode ?? hit?.Node;
                if (target != null && !string.IsNullOrEmpty(target.SourceFile))
                {
                    if (_lastClickZoomed && CanZoomOut)
                    {
                        ZoomOutOne();
                    }
                    _lastClickZoomed = false;
                    NavigateRequested?.Invoke(this, target);
                    return;
                }
                if (hit == null) ResetZoom();
                return;
            }

            _lastClickNode = hit?.Node;
            _lastClickZoomed = false;
            if (hit == null) return;

            _selected = hit.Node;
            FrameSelected?.Invoke(this, hit.Node);

            if (!ReferenceEquals(hit.Node, _zoomRoot))
            {
                _zoomStack.Push(_zoomRoot);
                _zoomRoot = hit.Node;
                _lastClickZoomed = true;
                InvalidateMeasure();
                InvalidateVisual();
                ZoomChanged?.Invoke(this, _zoomRoot);
            }
            else if (CanZoomOut)
            {
                ZoomOutOne();
            }
        }

        private static Brush Freeze(SolidColorBrush b) { b.Freeze(); return b; }
        private static Pen FreezePen(Brush b, double t) { b.Freeze(); var p = new Pen(b, t); p.Freeze(); return p; }
    }
}

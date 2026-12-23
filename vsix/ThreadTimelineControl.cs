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
    /// Native WPF Per-Thread Running vs Off-CPU Wait Timeline control rendered via DrawingContext.
    /// </summary>
    public sealed class ThreadTimelineControl : FrameworkElement
    {
        private sealed class SpanHit
        {
            public Rect Bounds;
            public ValkProfThread Thread;
            public ValkProfSpan Span;
        }

        private const double HeaderHeight = 24.0;
        private const double LaneHeight = 36.0;
        private const double LaneGap = 6.0;
        private const double LabelColWidth = 188.0;
        private const double RightPad = 14.0;

        private List<ValkProfThread> _threads = new List<ValkProfThread>();
        private double _durationMs = 1.0;
        private readonly List<SpanHit> _hits = new List<SpanHit>();
        private SpanHit _hovered;

        private readonly ToolTip _tooltip;
        private readonly Typeface _nameTypeface = new Typeface(new FontFamily("Segoe UI"), FontStyles.Normal, FontWeights.SemiBold, FontStretches.Normal);
        private readonly Typeface _monoTypeface = new Typeface(new FontFamily("Consolas, Segoe UI"), FontStyles.Normal, FontWeights.Normal, FontStretches.Normal);

        private static readonly Brush BgBrush = Freeze(new SolidColorBrush(Color.FromRgb(0x08, 0x0C, 0x12)));
        private static readonly Brush LaneBgBrush = Freeze(new SolidColorBrush(Color.FromRgb(0x10, 0x17, 0x22)));
        private static readonly Brush TextPrimary = Freeze(new SolidColorBrush(Color.FromRgb(0xE6, 0xED, 0xF3)));
        private static readonly Brush TextMuted = Freeze(new SolidColorBrush(Color.FromRgb(0x8B, 0x98, 0xAD)));
        private static readonly Brush WaitFill = Freeze(new SolidColorBrush(Color.FromRgb(0x4A, 0x20, 0x2B)));
        private static readonly Brush WaitAccent = Freeze(new SolidColorBrush(Color.FromRgb(0xEF, 0x53, 0x50)));
        private static readonly Pen GridPen = FreezePen(new SolidColorBrush(Color.FromRgb(0x1E, 0x2B, 0x3E)), 1.0);
        private static readonly Pen HoverPen = FreezePen(new SolidColorBrush(Color.FromRgb(0x00, 0xE5, 0xFF)), 1.5);

        public ThreadTimelineControl()
        {
            SnapsToDevicePixels = true;
            ClipToBounds = true;
            _tooltip = new ToolTip
            {
                Background = new SolidColorBrush(Color.FromRgb(0x11, 0x18, 0x24)),
                Foreground = TextPrimary,
                BorderBrush = new SolidColorBrush(Color.FromRgb(0x00, 0xE5, 0xFF)),
                BorderThickness = new Thickness(1),
                Padding = new Thickness(10, 7, 10, 7),
                FontFamily = new FontFamily("Consolas, Segoe UI"),
                FontSize = 11.5,
            };
            ToolTip = _tooltip;
            ToolTipService.SetInitialShowDelay(this, 100);
        }

        public void SetData(List<ValkProfThread> threads, double durationMs)
        {
            _threads = threads ?? new List<ValkProfThread>();
            double maxEnd = durationMs;
            foreach (var t in _threads)
            {
                if (t.Spans == null) continue;
                foreach (var sp in t.Spans)
                {
                    if (sp.EndMs > maxEnd) maxEnd = sp.EndMs;
                }
            }
            _durationMs = maxEnd > 0.0 ? maxEnd : 1.0;
            _hovered = null;
            InvalidateMeasure();
            InvalidateVisual();
        }

        protected override Size MeasureOverride(Size availableSize)
        {
            double w = double.IsInfinity(availableSize.Width) ? 760.0 : Math.Max(360.0, availableSize.Width);
            int n = Math.Max(1, _threads.Count);
            double h = HeaderHeight + n * (LaneHeight + LaneGap) + 16.0;
            return new Size(w, h);
        }

        protected override void OnRender(DrawingContext dc)
        {
            base.OnRender(dc);
            _hits.Clear();

            double width = ActualWidth;
            double height = ActualHeight;
            dc.DrawRectangle(BgBrush, null, new Rect(0, 0, width, height));

            double dpi = VisualTreeHelper.GetDpi(this).PixelsPerDip;
            if (_threads.Count == 0)
            {
                var empty = new FormattedText("No thread timeline spans available.",
                    CultureInfo.InvariantCulture, FlowDirection.LeftToRight, _monoTypeface, 12.0, TextMuted, dpi);
                dc.DrawText(empty, new Point(16, 16));
                return;
            }

            double trackX = LabelColWidth;
            double trackW = Math.Max(80.0, width - LabelColWidth - RightPad);

            // Top millisecond time ruler (5 ticks)
            const int ticks = 5;
            for (int i = 0; i <= ticks; ++i)
            {
                double frac = (double)i / ticks;
                double x = trackX + frac * trackW;
                dc.DrawLine(GridPen, new Point(x, HeaderHeight - 4), new Point(x, height - 6));
                var tickFt = new FormattedText($"{frac * _durationMs:0.#} ms",
                    CultureInfo.InvariantCulture, FlowDirection.LeftToRight, _monoTypeface, 10.5, TextMuted, dpi);
                double tx = (i == ticks) ? Math.Max(trackX, x - tickFt.Width) : x + 2.0;
                dc.DrawText(tickFt, new Point(tx, 5));
            }

            // Thread lanes
            for (int ti = 0; ti < _threads.Count; ++ti)
            {
                var th = _threads[ti];
                double y = HeaderHeight + ti * (LaneHeight + LaneGap);

                // Label column
                var nameFt = new FormattedText(string.IsNullOrEmpty(th.Name) ? $"Thread {th.Tid}" : th.Name,
                    CultureInfo.InvariantCulture, FlowDirection.LeftToRight, _nameTypeface, 11.5, TextPrimary, dpi)
                {
                    MaxTextWidth = LabelColWidth - 16.0,
                    MaxLineCount = 1,
                    Trimming = TextTrimming.CharacterEllipsis,
                };
                dc.DrawText(nameFt, new Point(8, y + 3));

                var subFt = new FormattedText($"TID {th.Tid}  |  Wait {th.OffCpuPct:0.#}%",
                    CultureInfo.InvariantCulture, FlowDirection.LeftToRight, _monoTypeface, 10.0, TextMuted, dpi);
                dc.DrawText(subFt, new Point(8, y + 19));

                // Lane background
                var laneRect = new Rect(trackX, y + 2, trackW, LaneHeight - 4);
                dc.DrawRoundedRectangle(LaneBgBrush, GridPen, laneRect, 4, 4);

                if (th.Spans == null) continue;
                foreach (var sp in th.Spans)
                {
                    double sx = trackX + Math.Max(0.0, Math.Min(1.0, sp.StartMs / _durationMs)) * trackW;
                    double ex = trackX + Math.Max(0.0, Math.Min(1.0, sp.EndMs / _durationMs)) * trackW;
                    double sw = Math.Max(2.0, ex - sx);
                    var bar = new Rect(sx, y + 4, sw, LaneHeight - 8);
                    _hits.Add(new SpanHit { Bounds = bar, Thread = th, Span = sp });

                    bool isHover = (_hovered != null && ReferenceEquals(_hovered.Span, sp));
                    if (sp.IsOffCpu)
                    {
                        dc.DrawRoundedRectangle(WaitFill, isHover ? HoverPen : null, bar, 2, 2);
                        dc.DrawRectangle(WaitAccent, null, new Rect(bar.X, bar.Bottom - 3, bar.Width, 3));
                    }
                    else
                    {
                        Color c = ValkyrieProfileStore.ParseHexColor(sp.Color, Color.FromRgb(0x29, 0xB6, 0xF6));
                        var fill = new SolidColorBrush(Color.FromArgb(225, c.R, c.G, c.B));
                        fill.Freeze();
                        dc.DrawRoundedRectangle(fill, isHover ? HoverPen : null, bar, 2, 2);
                    }

                    if (sw >= 42.0 && !string.IsNullOrEmpty(sp.Label))
                    {
                        string lbl = sp.IsOffCpu ? $"wait:{sp.Label}" : sp.Label;
                        var lft = new FormattedText(lbl, CultureInfo.InvariantCulture, FlowDirection.LeftToRight,
                            _monoTypeface, 10.0, TextPrimary, dpi)
                        {
                            MaxTextWidth = sw - 6.0,
                            MaxLineCount = 1,
                            Trimming = TextTrimming.CharacterEllipsis,
                        };
                        dc.DrawText(lft, new Point(bar.X + 3, bar.Y + (bar.Height - lft.Height) * 0.5));
                    }
                }
            }
        }

        protected override void OnMouseMove(MouseEventArgs e)
        {
            base.OnMouseMove(e);
            Point pt = e.GetPosition(this);
            SpanHit hit = null;
            for (int i = _hits.Count - 1; i >= 0; --i)
            {
                if (_hits[i].Bounds.Contains(pt)) { hit = _hits[i]; break; }
            }
            if (!ReferenceEquals(hit?.Span, _hovered?.Span))
            {
                _hovered = hit;
                if (hit != null)
                {
                    var sp = hit.Span;
                    string state = sp.IsOffCpu ? "Off-CPU Wait" : $"On-CPU ({sp.BucketId})";
                    _tooltip.Content =
                        $"Thread:   {hit.Thread.Name} (TID {hit.Thread.Tid})\n" +
                        $"State:    {state}\n" +
                        $"Activity: {sp.Label}\n" +
                        $"Window:   {sp.StartMs:0.##} ms – {sp.EndMs:0.##} ms ({sp.EndMs - sp.StartMs:0.##} ms)";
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

        private static Brush Freeze(SolidColorBrush b) { b.Freeze(); return b; }
        private static Pen FreezePen(Brush b, double t) { b.Freeze(); var p = new Pen(b, t); p.Freeze(); return p; }
    }
}

using System;
using System.Collections.Generic;
using System.ComponentModel.Composition;
using System.Globalization;
using System.Windows;
using System.Windows.Media;
using Microsoft.VisualStudio.Text;
using Microsoft.VisualStudio.Text.Editor;
using Microsoft.VisualStudio.Utilities;

namespace ValkyrieDbg
{
    [Export(typeof(IWpfTextViewMarginProvider))]
    [Name(ProfileHeatMargin.MarginName)]
    [Order(After = PredefinedMarginNames.LineNumber)]
    [MarginContainer(PredefinedMarginNames.Left)]
    [ContentType("text")]
    [TextViewRole(PredefinedTextViewRoles.Document)]
    internal sealed class ProfileHeatMarginProvider : IWpfTextViewMarginProvider
    {
        [Import]
        internal ITextDocumentFactoryService TextDocumentFactoryService { get; set; }

        public IWpfTextViewMargin CreateMargin(IWpfTextViewHost wpfTextViewHost, IWpfTextViewMargin marginContainer)
        {
            if (wpfTextViewHost == null || wpfTextViewHost.TextView == null) return null;
            return new ProfileHeatMargin(wpfTextViewHost.TextView, TextDocumentFactoryService);
        }
    }

    /// <summary>
    /// Native Visual Studio editor left margin that renders per-line CPU self-% heat bars and badges
    /// directly alongside C++ source lines whenever a ValkyrieProf profile is loaded.
    /// Automatically collapses to zero width when no heat data applies to the open document.
    /// </summary>
    internal sealed class ProfileHeatMargin : FrameworkElement, IWpfTextViewMargin
    {
        public const string MarginName = "ValkyrieProfHeatMargin";
        private const double MarginWidth = 54.0;

        private readonly IWpfTextView _textView;
        private readonly ITextDocumentFactoryService _docFactory;
        private Dictionary<int, ValkProfLineHeatEntry> _lineHeat;
        private bool _disposed;

        private readonly Typeface _typeface = new Typeface(new FontFamily("Consolas, Segoe UI"), FontStyles.Normal, FontWeights.SemiBold, FontStretches.Normal);
        private static readonly Brush BgBrush = Freeze(new SolidColorBrush(Color.FromRgb(0x0E, 0x14, 0x1E)));
        private static readonly Brush TextBrush = Freeze(new SolidColorBrush(Color.FromRgb(0xE6, 0xED, 0xF3)));
        private static readonly Pen DividerPen = FreezePen(new SolidColorBrush(Color.FromRgb(0x23, 0x30, 0x44)), 1.0);

        public ProfileHeatMargin(IWpfTextView textView, ITextDocumentFactoryService docFactory)
        {
            _textView = textView;
            _docFactory = docFactory;
            ClipToBounds = true;
            SnapsToDevicePixels = true;

            _textView.LayoutChanged += OnLayoutChanged;
            _textView.Closed += OnViewClosed;
            ValkyrieProfileStore.ProfileChanged += OnProfileChanged;

            RefreshHeatData();
        }

        public FrameworkElement VisualElement => this;
        public double MarginSize => Visibility == Visibility.Visible ? MarginWidth : 0.0;
        public bool Enabled => !_disposed;

        public ITextViewMargin GetTextViewMargin(string marginName) =>
            string.Equals(marginName, MarginName, StringComparison.OrdinalIgnoreCase) ? this : null;

        private string GetDocumentFilePath()
        {
            if (_docFactory != null && _textView.TextDataModel?.DocumentBuffer != null &&
                _docFactory.TryGetTextDocument(_textView.TextDataModel.DocumentBuffer, out ITextDocument doc))
            {
                return doc?.FilePath;
            }
            return null;
        }

        private void RefreshHeatData()
        {
            if (_disposed) return;
            _lineHeat = ValkyrieProfileStore.GetLineHeatForFile(GetDocumentFilePath());
            if (_lineHeat != null && _lineHeat.Count > 0)
            {
                Width = MarginWidth;
                Visibility = Visibility.Visible;
            }
            else
            {
                Width = 0.0;
                Visibility = Visibility.Collapsed;
            }
            InvalidateVisual();
        }

        private void OnProfileChanged(object sender, EventArgs e)
        {
            if (_disposed) return;
#pragma warning disable VSTHRD001, VSTHRD110
            Dispatcher.BeginInvoke(new Action(RefreshHeatData));
#pragma warning restore VSTHRD001, VSTHRD110
        }

        private void OnLayoutChanged(object sender, TextViewLayoutChangedEventArgs e)
        {
            if (!_disposed && Visibility == Visibility.Visible)
            {
                InvalidateVisual();
            }
        }

        private void OnViewClosed(object sender, EventArgs e) => Dispose();

        protected override void OnRender(DrawingContext dc)
        {
            base.OnRender(dc);
            if (_disposed || _lineHeat == null || _lineHeat.Count == 0 || Visibility != Visibility.Visible) return;

            double w = ActualWidth;
            double h = ActualHeight;
            dc.DrawRectangle(BgBrush, null, new Rect(0, 0, w, h));
            dc.DrawLine(DividerPen, new Point(w - 0.5, 0), new Point(w - 0.5, h));

            double dpi = VisualTreeHelper.GetDpi(this).PixelsPerDip;
            var snapshot = _textView.TextSnapshot;

            foreach (var viewLine in _textView.TextViewLines)
            {
                int lineNum = snapshot.GetLineNumberFromPosition(viewLine.Start.Position) + 1;
                if (!_lineHeat.TryGetValue(lineNum, out var entry) || entry.SelfPct <= 0.0) continue;

                double top = viewLine.Top - _textView.ViewportTop;
                double lh = Math.Max(10.0, viewLine.Height);
                if (top + lh < 0 || top > h) continue;

                double frac = Math.Max(0.08, Math.Min(1.0, entry.SelfPct / 100.0));
                Color heatColor = entry.SelfPct >= 25.0
                    ? Color.FromRgb(0xEF, 0x53, 0x50)   // crimson hot
                    : (entry.SelfPct >= 5.0
                        ? Color.FromRgb(0xFF, 0x91, 0x00) // amber warm
                        : Color.FromRgb(0x00, 0xB8, 0xD4)); // cyan mild

                var barBrush = new SolidColorBrush(Color.FromArgb(140, heatColor.R, heatColor.G, heatColor.B));
                barBrush.Freeze();
                dc.DrawRectangle(barBrush, null, new Rect(2.0, top + 1.0, (w - 5.0) * frac, lh - 2.0));

                var stripeBrush = new SolidColorBrush(heatColor);
                stripeBrush.Freeze();
                dc.DrawRectangle(stripeBrush, null, new Rect(0.0, top + 1.0, 2.5, lh - 2.0));

                var ft = new FormattedText(
                    $"{entry.SelfPct:0.#}%", CultureInfo.InvariantCulture, FlowDirection.LeftToRight,
                    _typeface, 10.0, TextBrush, dpi);
                double tx = Math.Max(4.0, w - ft.Width - 4.0);
                double ty = top + Math.Max(0.0, (lh - ft.Height) * 0.5);
                dc.DrawText(ft, new Point(tx, ty));
            }
        }

        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            _textView.LayoutChanged -= OnLayoutChanged;
            _textView.Closed -= OnViewClosed;
            ValkyrieProfileStore.ProfileChanged -= OnProfileChanged;
        }

        private static Brush Freeze(SolidColorBrush b) { b.Freeze(); return b; }
        private static Pen FreezePen(Brush b, double t) { b.Freeze(); var p = new Pen(b, t); p.Freeze(); return p; }
    }
}

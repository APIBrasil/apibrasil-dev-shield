using System;
using System.Collections.Generic;
using System.Drawing;
using System.Globalization;
using System.Windows.Forms;

namespace DevShield
{
    internal sealed class OverviewPanel : Panel
    {
        private static readonly CultureInfo Locale = CultureInfo.GetCultureInfo("pt-BR");
        private readonly string[] labels = { "Arquivos", "Manifestos", "Versões de pacotes", "URLs encontradas" };
        private readonly string[] icons = { "\uE7C3", "\uE943", "\uE7B8", "\uE71B" };
        private readonly Color[] colors = { Theme.Accent, Theme.Sky, Theme.Mint, Theme.Amber };
        private readonly Font icon = new Font("Segoe MDL2 Assets", 14);
        internal readonly SeveritySummary Levels = new SeveritySummary();
        private readonly Font number = Theme.Face(18, true);
        private readonly Font compactNumber = Theme.Face(14, true);
        private readonly string[] formatted = new string[4];
        public int? Files { get; private set; }
        public int? Manifests { get; private set; }
        public int? Versions { get; private set; }
        public int? Urls { get; private set; }
        public int Cves { get; private set; }
        public int Critical { get; private set; }
        public int High { get; private set; }
        public int Review { get; private set; }
        public OverviewPanel()
        {
            BackColor = Theme.Canvas;
            DoubleBuffered = true;
            ResizeRedraw = true;
            AccessibleRole = AccessibleRole.Grouping;
            Controls.Add(Levels);
            Arrange();
            LoadResult(null, null);
        }

        internal void LoadResult(ScanResult scan, List<Alert> alerts)
        {
            Cves = Critical = High = Review = 0;
            if (scan == null)
            {
                Levels.Waiting(false);
                SetNumbers(null, null, null, null);
                return;
            }
            foreach (var alert in alerts)
            {
                if (alert.IsCve) Cves++;
                if (alert.Issue.Level == "Crítico") Critical++;
                else if (alert.Issue.Level == "Alto") High++;
                else Review++;
            }
            Levels.ShowTotals(Critical, High, Review);
            SetNumbers(scan.FileCount, scan.Manifests, scan.PackageCount, scan.UrlCount);
        }

        internal void LoadSummary(HistoryRun run)
        {
            Levels.Waiting(true);
            SetNumbers(run.FileCount, null, run.PackageCount, null);
        }

        internal void DuringScan(ScanProgressSnapshot progress)
        {
            Levels.Waiting(true);
            SetNumbers(progress.Files, progress.Manifests, progress.Versions, progress.Urls);
        }

        private static string Describe(int? value, string formattedValue, string singular, string plural)
        {
            if (!value.HasValue) return "Total de " + plural + " indisponível";
            return formattedValue + " " + (value == 1 ? singular : plural);
        }

        private void SetNumbers(int? files, int? manifests, int? versions, int? urls)
        {
            bool initial = formatted[0] == null;
            if (!initial && Files == files && Manifests == manifests && Versions == versions && Urls == urls) return;
            if (initial || Files != files) UpdateNumber(0, files);
            if (initial || Manifests != manifests) UpdateNumber(1, manifests);
            if (initial || Versions != versions) UpdateNumber(2, versions);
            if (initial || Urls != urls) UpdateNumber(3, urls);
            Files = files;
            Manifests = manifests;
            Versions = versions;
            Urls = urls;
            AccessibleName = String.Join(", ",
                Describe(files, formatted[0], "arquivo", "arquivos"),
                Describe(manifests, formatted[1], "manifesto", "manifestos"),
                Describe(versions, formatted[2], "versão de pacote", "versões de pacotes"),
                Describe(urls, formatted[3], "URL encontrada", "URLs encontradas"));
        }

        private void UpdateNumber(int index, int? value)
        {
            formatted[index] = value.HasValue ? value.Value.ToString("N0", Locale) : "—";
            Invalidate(Cell(index));
        }

        protected override void OnSizeChanged(EventArgs e)
        {
            base.OnSizeChanged(e);
            if (Levels != null) Arrange();
        }

        private void Arrange()
        {
            int width = Math.Min(Height * 7 / 2, Math.Max(Height * 12 / 5, Width * 41 / 100));
            Levels.SetBounds(0, 0, Math.Min(Width, width), Height);
        }

        private Rectangle Metrics
        {
            get
            {
                int left = Levels.Right + Math.Max(10, Height / 10);
                return new Rectangle(left, 0, Math.Max(1, Width - left), Height);
            }
        }

        private Rectangle Cell(int index)
        {
            var panel = Metrics;
            int columns = panel.Width >= 5 * Height ? 4 : 2;
            int rows = labels.Length / columns;
            int x = index % columns;
            int y = index / columns;
            int left = panel.Left + x * panel.Width / columns;
            int right = panel.Left + (x + 1) * panel.Width / columns;
            return Rectangle.FromLTRB(left, y * Height / rows, right, (y + 1) * Height / rows);
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            var panel = Metrics;
            if (panel.Width < 24 || Height < 24 || !panel.IntersectsWith(e.ClipRectangle)) return;
            var g = e.Graphics;
            int unit = Math.Max(1, (int)Math.Round(4 * g.DpiX / 96f));
            g.SmoothingMode = System.Drawing.Drawing2D.SmoothingMode.AntiAlias;
            using (var brush = new SolidBrush(Theme.Paper))
            using (var pen = new Pen(Theme.Line))
            using (var shape = Theme.RoundedRectangle(panel, 3 * unit, 1))
            {
                g.FillPath(brush, shape);
                g.DrawPath(pen, shape);
                for (int i = 0; i < labels.Length; i++)
                {
                    var cell = Cell(i);
                    if (cell.Left > panel.Left)
                        g.DrawLine(pen, cell.Left, cell.Top + 3 * unit, cell.Left, cell.Bottom - 3 * unit);
                    if (cell.Top > 0)
                        g.DrawLine(pen, cell.Left + 4 * unit, cell.Top, cell.Right - 4 * unit, cell.Top);
                    if (cell.IntersectsWith(e.ClipRectangle)) DrawMetric(g, cell, i, unit);
                }
            }
        }

        private void DrawMetric(Graphics g, Rectangle cell, int i, int unit)
        {
            const TextFormatFlags flags = TextFormatFlags.SingleLine | TextFormatFlags.NoPrefix |
                TextFormatFlags.VerticalCenter | TextFormatFlags.NoPadding | TextFormatFlags.PreserveGraphicsClipping;
            bool tall = cell.Height == Height;
            bool compact = !tall && cell.Width < 56 * unit;
            int pad = (compact ? 3 : 4) * unit;
            int side = (compact ? 9 : 10) * unit;
            int x = cell.Left + pad;
            int textLeft = tall ? x : x + side + (compact ? 2 : 3) * unit;
            int width = cell.Right - textLeft - pad;
            if (width <= 0) return;

            var face = number;
            if (TextRenderer.MeasureText(g, formatted[i], face, Size.Empty, flags).Width > width)
                face = TextRenderer.MeasureText(g, formatted[i], compactNumber, Size.Empty, flags).Width <= width
                    ? compactNumber : Font;
            int line = face.Height;
            int block = line + Font.Height;
            int top = cell.Top + (cell.Height - block - (tall ? side + 2 * unit : 0)) / 2;
            var tile = new Rectangle(x, tall ? top : cell.Top + (cell.Height - side) / 2, side, side);
            using (var shape = Theme.RoundedRectangle(tile, 2 * unit, 1))
            using (var tint = new SolidBrush(Color.FromArgb(30, colors[i])))
                g.FillPath(tint, shape);
            TextRenderer.DrawText(g, icons[i], icon, tile, colors[i], flags | TextFormatFlags.HorizontalCenter);
            int y = tall ? tile.Bottom + 2 * unit : top;
            TextRenderer.DrawText(g, formatted[i], face, new Rectangle(textLeft, y, width, line),
                formatted[i] == "—" ? Theme.Muted : Theme.Ink, flags);
            TextRenderer.DrawText(g, labels[i], Font, new Rectangle(textLeft, y + line, width, Font.Height),
                Theme.Muted, flags | TextFormatFlags.EndEllipsis);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing) { icon.Dispose(); compactNumber.Dispose(); number.Dispose(); }
            base.Dispose(disposing);
        }
    }

}

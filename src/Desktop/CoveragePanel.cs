using System;
using System.Drawing;
using System.Globalization;
using System.Windows.Forms;

namespace DevShield
{
    internal sealed class CoveragePanel : Panel
    {
        private static readonly CultureInfo Locale = CultureInfo.GetCultureInfo("pt-BR");
        private readonly AreaMenu areas;
        private readonly CoverageEntry[] entries;
        private readonly Font title = Theme.Face(10.5f, true);
        private readonly ToolTip details = new ToolTip();

        public CoveragePanel(AreaMenu menu)
        {
            BackColor = Theme.Canvas;
            DoubleBuffered = true;
            areas = menu;
            AccessibleName = "Cobertura por área";
            AccessibleRole = AccessibleRole.Grouping;
            entries = new CoverageEntry[menu.Items.Count - 1];
            for (int index = 0; index < entries.Length; index++)
            {
                int target = index + 1;
                var button = new CoverageEntry(title) { TabIndex = index, Cursor = Cursors.Hand };
                button.Click += (s,e) => areas.SelectedIndex = target;
                Controls.Add(button);
                entries[index] = button;
            }
            Resize += (s,e) => Arrange();
            Arrange();
        }

        private void Arrange()
        {
            int rows = (entries.Length + 1) / 2;
            int gap = Math.Max(2, Font.Height / 2);
            int step = Math.Min((Height + gap) / rows, entries[0].Font.Height * 4 + gap);
            int width = Math.Max(1, (Width - gap) / 2);
            for (int i = 0; i < entries.Length; i++)
            {
                int left = i < rows ? 0 : Width - width;
                entries[i].SetBounds(left, i % rows * step, width, Math.Max(1, step - gap));
            }
        }

        public void UpdateData(ScanResult scan)
        {
            for (int i = 0; i < entries.Length; i++)
            {
                var area = areas.AreaAt(i+1);
                int n = AreaMenu.FileCount(area, scan);
                string unit = n == 1 ? " arquivo" : " arquivos";
                string value = n.ToString("N0", Locale) + unit;
                if (area == Protection.Typos)
                    value = scan.PackageCount.ToString("N0", Locale) + (scan.PackageCount == 1 ? " versão" : " versões");
                int count = areas.CountFor(area);
                var entry = entries[i];
                entry.Describe(areas.Items[i+1].ToString(), value, count);
                entry.AccessibleDescription = AreaGuide.Explain(area, scan);
                details.SetToolTip(entry, entry.AccessibleName + Environment.NewLine + entry.AccessibleDescription);
            }
        }

        private sealed class CoverageEntry : ActionButton
        {
            private readonly Font title;
            private string value = "", alerts = "";
            private bool hasAlerts;

            internal CoverageEntry(Font title) : base(false)
            {
                this.title = title;
                AccessibleDefaultActionDescription = "Abrir área";
            }

            internal void Describe(string area, string coverage, int count)
            {
                Text = area;
                value = coverage;
                hasAlerts = count > 0;
                alerts = count.ToString("N0", Locale) + (count == 1 ? " alerta" : " alertas");
                AccessibleName = area + ", " + value + ", " + alerts;
                Invalidate();
            }

            protected override void PaintContent(Graphics g, Color color, float scale)
            {
                int unit = Math.Max(1, (int)Math.Round(4 * scale));
                int pad = 4 * unit;
                int right = Width - 3 * unit;
                int gap = Height >= title.Height + Font.Height + 5 * unit ? unit : 0;
                int top = (Height - title.Height - gap - Font.Height) / 2;
                var flags = TextFormatFlags.NoPadding | TextFormatFlags.NoPrefix | TextFormatFlags.SingleLine |
                    TextFormatFlags.VerticalCenter | TextFormatFlags.PreserveGraphicsClipping;
                var arrow = new Rectangle(right - pad, 0, pad, Height);
                TextRenderer.DrawText(g, "\uE76C", Theme.Symbol, arrow, Theme.Accent, flags | TextFormatFlags.HorizontalCenter);
                var countFont = hasAlerts ? title : Font;
                int countWidth = TextRenderer.MeasureText(g, alerts, countFont, Size.Empty, flags).Width;
                var count = new Rectangle(arrow.Left - 3 * unit - countWidth, 0, countWidth, Height);
                TextRenderer.DrawText(g, alerts, countFont, count, hasAlerts ? Theme.Amber : Theme.Muted,
                    flags | TextFormatFlags.Right);
                int width = Math.Max(0, count.Left - 2 * pad);
                flags |= TextFormatFlags.EndEllipsis;
                TextRenderer.DrawText(g, Text, title, new Rectangle(pad, top, width, title.Height), color, flags);
                TextRenderer.DrawText(g, value, Font, new Rectangle(pad, top + title.Height + gap, width, Font.Height),
                    Theme.Muted, flags);
            }

            protected override void Dispose(bool disposing)
            {
                if (disposing) title.Dispose();
                base.Dispose(disposing);
            }
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing) { details.Dispose(); title.Dispose(); }
            base.Dispose(disposing);
        }
    }
}

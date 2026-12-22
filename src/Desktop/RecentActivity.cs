using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Text;
using System.Windows.Forms;

namespace DevShield
{
    internal sealed class RecentActivity : Panel
    {
        private const int Limit = 6;
        private const TextFormatFlags LineText = TextFormatFlags.VerticalCenter | TextFormatFlags.NoPadding |
            TextFormatFlags.NoPrefix | TextFormatFlags.SingleLine | TextFormatFlags.PreserveGraphicsClipping;
        private static readonly char[] Separators = { '\\', '/' };
        private readonly ActivityEntry[] recent = new ActivityEntry[Limit];
        private readonly Font fileName = Theme.Face(10.5f, true);
        private readonly Font directory = Theme.Face(9.5f, false);
        private long start, displayed;
        private int count;
        private string fallback = "";
        internal readonly Button ShowLogs;
        internal string Latest { get { return count == 0 ? fallback : recent[0].Path; } }
        private string WaitingText { get { return fallback.Length > 0 ? fallback : "Procurando arquivos na pasta monitorada…"; } }

        public RecentActivity()
        {
            Size = new Size(912, 359);
            BackColor = Theme.Canvas;
            DoubleBuffered = ResizeRedraw = true;
            AccessibleName = "Arquivos recentes";
            AccessibleRole = AccessibleRole.Grouping;
            Theme.TextAt(this, "Arquivos recentes", 0, 1, 420, 40, 13, Theme.Ink, true);
            ShowLogs = Theme.ButtonAt(this, "Abrir logs ao vivo", 726, 1, 186, glyph: "\uE9D9");
            ShowLogs.Anchor = AnchorStyles.Top | AnchorStyles.Right;
        }

        public void Reset(ActivityJournal journal)
        {
            start = displayed = journal.Version;
            count = 0;
            Array.Clear(recent, 0, Limit);
            fallback = AccessibleDescription = "";
            Invalidate();
        }

        public void RefreshFrom(ActivityJournal journal, string path)
        {
            long version = journal.Version;
            if (version == displayed && fallback == path && !String.IsNullOrEmpty(AccessibleDescription)) return;
            fallback = path ?? "";
            count = journal.ReadLatestFiles(start, recent, out displayed);
            var description = new StringBuilder();
            for (int i = 0; i < count; i++) description.AppendLine(recent[i].ToString());
            AccessibleDescription = count == 0 ? WaitingText : description.ToString();
            Invalidate();
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics;
            int unit = Math.Max(1, (int)Math.Round(4 * g.DpiX / 96f));
            int top = ShowLogs.Bottom + 3 * unit;
            int height = Math.Min(Height - top, Limit * 16 * unit);
            if (height <= 0 || Width < 40 * unit) return;
            int minimum = fileName.Height + directory.Height + 2 * unit;
            int capacity = Math.Max(1, Math.Min(Limit, height / minimum));
            g.SmoothingMode = SmoothingMode.AntiAlias;
            int visible = Math.Max(1, Math.Min(count, capacity));
            using (var surface = Theme.RoundedRectangle(new Rectangle(0, top, Width, height * visible / capacity),
                3 * unit, 1))
            using (var background = new SolidBrush(Theme.Paper))
            using (var line = new Pen(Theme.Line))
            {
                g.FillPath(background, surface);
                if (count == 0)
                {
                    TextRenderer.DrawText(g, WaitingText, Font, new Rectangle(4 * unit, top, Width - 8 * unit, height / capacity),
                        Theme.Muted, LineText | TextFormatFlags.PathEllipsis);
                    g.DrawPath(line, surface);
                    return;
                }
                var state = g.Save();
                g.SetClip(surface, CombineMode.Intersect);
                using (var active = new LinearGradientBrush(ClientRectangle, Theme.Selected, Theme.Raised, 0f))
                    g.FillRectangle(active, 0, top, Width, height / capacity);
                int timeWidth = TextRenderer.MeasureText(g, "00:00:00", Font, Size.Empty, LineText).Width;
                for (int i = 0; i < visible; i++)
                {
                    int y = top + height * i / capacity;
                    int bottom = top + height * (i + 1) / capacity;
                    if (i > 1) g.DrawLine(line, 4 * unit, y, Width - 4 * unit, y);
                    DrawEntry(g, recent[i], y, bottom - y, unit, timeWidth, i == 0);
                }
                g.Restore(state);
                g.DrawPath(line, surface);
            }
        }

        private void DrawEntry(Graphics g, ActivityEntry item, int top, int height, int unit, int timeWidth, bool latest)
        {
            int separator = item.Path.LastIndexOfAny(Separators);
            string name = item.Path.Substring(separator + 1);
            string parent = separator < 0 ? "Pasta raiz" : item.Path.Substring(0, separator);
            int timeLeft = Width - 4 * unit - timeWidth;
            int infoLeft = timeLeft - Math.Max(Width / 4, 48 * unit);
            int textLeft = 12 * unit;
            int textWidth = infoLeft - textLeft - 4 * unit;
            int gap = height >= fileName.Height + directory.Height + 5 * unit ? unit / 2 : 0;
            int first = top + (height - fileName.Height - gap - directory.Height) / 2;
            TextRenderer.DrawText(g, "\uE7C3", Theme.Symbol, new Rectangle(4 * unit, top, 5 * unit, height),
                latest ? Theme.Accent : Theme.Muted, LineText | TextFormatFlags.HorizontalCenter);
            TextRenderer.DrawText(g, name, fileName, new Rectangle(textLeft, first, textWidth, fileName.Height),
                Theme.Ink, LineText | TextFormatFlags.EndEllipsis);
            TextRenderer.DrawText(g, parent, directory,
                new Rectangle(textLeft, first + fileName.Height + gap, textWidth, directory.Height),
                Theme.Muted, LineText | TextFormatFlags.PathEllipsis);
            TextRenderer.DrawText(g, item.Detail.Length == 0 ? item.Kind : item.Detail, Font,
                new Rectangle(infoLeft, top, timeLeft - infoLeft - 4 * unit, height), Theme.Body,
                LineText | TextFormatFlags.EndEllipsis);
            TextRenderer.DrawText(g, item.Time.ToString("HH:mm:ss"), Font,
                new Rectangle(timeLeft, top, timeWidth, height), latest ? Theme.Ink : Theme.Muted,
                LineText | TextFormatFlags.Right);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                fileName.Dispose();
                directory.Dispose();
            }
            base.Dispose(disposing);
        }
    }
}

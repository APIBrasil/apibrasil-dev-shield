using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Windows.Forms;

namespace DevShield
{
    internal sealed class DashboardNotice : Panel
    {
        private readonly Label title, instruction;
        private readonly Font icon = new Font("Segoe MDL2 Assets", 18);
        private string symbol;
        private Color tint;
        internal readonly ActionButton Action;

        internal DashboardNotice()
        {
            DoubleBuffered = ResizeRedraw = true;
            BackColor = Theme.Canvas;
            title = Theme.TextAt(this, "", 0, 0, 500, 36, 15, Theme.Ink, true);
            instruction = Theme.TextAt(this, "", 0, 0, 500, 50, 11, Theme.Muted);
            title.TextAlign = ContentAlignment.MiddleCenter;
            instruction.TextAlign = ContentAlignment.TopCenter;
            Action = (ActionButton)Theme.ButtonAt(this, "", 0, 0, 184);
        }

        internal void SetMessage(string headline, string body, string glyph, Color ink, string action = null)
        {
            symbol = glyph;
            tint = ink;
            title.Text = headline;
            instruction.Text = body;
            Action.Text = Action.AccessibleName = action ?? "";
            Action.Primary = glyph == Theme.FolderIcon;
            Action.Glyph = Action.Primary ? "\uE710" : "\uE711";
            Action.Visible = action != null;
            Arrange();
            Invalidate();
        }

        protected override void OnResize(EventArgs e)
        {
            base.OnResize(e);
            if (Action != null) Arrange();
        }

        private void Arrange()
        {
            int unit = Math.Max(1, title.Height / 9);
            int width = Math.Max(0, Math.Min(144 * unit, Width - 8 * unit));
            int buttonHeight = Action.Text.Length > 0 ? Action.Height + 2 * unit : 0;
            int height = title.Height + instruction.Height + buttonHeight;
            int top = Math.Max(0, (Height - height + 16 * unit) / 2);
            title.SetBounds(4 * unit, top, Math.Max(0, Width - 8 * unit), title.Height);
            instruction.SetBounds((Width - width) / 2, title.Bottom + unit, width, instruction.Height);
            Action.Location = new Point((Width - Action.Width) / 2, instruction.Bottom + unit);
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            base.OnPaint(e);
            if (String.IsNullOrEmpty(symbol)) return;
            int size = title.Height * 3 / 2;
            var area = new Rectangle((Width - size) / 2, title.Top - size - size / 5, size, size);
            var g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            using (var tile = Theme.RoundedRectangle(area, size / 3f, 1))
            using (var brush = new SolidBrush(Color.FromArgb(26, tint))) g.FillPath(brush, tile);
            if (symbol == Theme.FolderIcon)
                Theme.DrawFolderIcon(g, Rectangle.Inflate(area, -size / 4, -size / 4), tint);
            else
                TextRenderer.DrawText(g, symbol, icon, area, tint, TextFormatFlags.SingleLine |
                    TextFormatFlags.NoPadding | TextFormatFlags.VerticalCenter | TextFormatFlags.HorizontalCenter);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing) icon.Dispose();
            base.Dispose(disposing);
        }
    }
}

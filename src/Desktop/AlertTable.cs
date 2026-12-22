using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Windows.Forms;

namespace DevShield
{
    internal static class AlertTable
    {
        internal static void DrawHeader(Graphics g, ListView rows, Panel header)
        {
            int left = 0;
            foreach (ColumnHeader column in rows.Columns)
            {
                if (column.Width == 0) continue;
                var bounds = new Rectangle(left, 0, column.Width, header.Height);
                DrawCell(g, bounds, column.Text, Theme.Raised, Theme.Body, header.Font);
                left += column.Width;
            }
        }

        private static void DrawCell(Graphics g, Rectangle area, string text, Color background, Color ink, Font font)
        {
            using (var brush = new SolidBrush(background)) g.FillRectangle(brush, area);
            area.Inflate(-(int)Math.Round(6 * g.DpiX / 96f), 0);
            TextRenderer.DrawText(g, text, font, area, ink, TextFormatFlags.VerticalCenter |
                TextFormatFlags.EndEllipsis | TextFormatFlags.SingleLine | TextFormatFlags.NoPrefix);
        }

        internal static void DrawRow(DrawListViewSubItemEventArgs e, ListView rows, Font badgeFont, int hovered = -1)
        {
            if (e.Bounds.Width == 0) return;
            bool selected = e.Item.Selected;
            var background = !selected && e.ItemIndex == hovered ? Theme.Raised : ActivityRow.Background(e.ItemIndex, selected);
            if (e.ColumnIndex != 0)
            {
                DrawCell(e.Graphics, e.Bounds, e.SubItem.Text, background, e.SubItem.ForeColor, e.SubItem.Font);
                return;
            }
            var g = e.Graphics;
            var color = Theme.LevelColor(e.SubItem.Text);
            var cell = e.Bounds;
            using (var brush = new SolidBrush(background)) g.FillRectangle(brush, cell);
            if (selected)
                using (var line = new SolidBrush(rows.Focused ? Theme.Ink : Theme.Accent))
                    g.FillRectangle(line, cell.Left, cell.Top, Math.Max(3, cell.Height / 12), cell.Height);
            int pad = Math.Max(4, cell.Height / 5);
            var badge = Rectangle.FromLTRB(cell.Left + pad, cell.Top + 4,
                Math.Min(cell.Right - 2, cell.Left + pad + cell.Height * 2), cell.Bottom - 4);
            if (badge.Width < 10 || badge.Height < 10) return;
            var mode = g.SmoothingMode;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            using (var shape = Theme.RoundedRectangle(badge, 6, 1))
            using (var wash = new SolidBrush(Color.FromArgb(selected ? 18 : 27, color))) g.FillPath(wash, shape);
            g.SmoothingMode = mode;
            TextRenderer.DrawText(g, e.SubItem.Text, badgeFont, badge, color,
                TextFormatFlags.VerticalCenter | TextFormatFlags.NoPadding | TextFormatFlags.NoPrefix |
                TextFormatFlags.HorizontalCenter | TextFormatFlags.SingleLine);
        }
    }
}

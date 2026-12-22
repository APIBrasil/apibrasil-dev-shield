using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Windows.Forms;

namespace DevShield
{
    internal sealed class HistoryFolderFilter : PanelFilter
    {
        public HistoryFolderFilter() : base("Filtrar histórico por pasta") { }
    }

    internal class PanelFilter : ComboBox
    {
        private const TextFormatFlags PathFormat = TextFormatFlags.VerticalCenter | TextFormatFlags.NoPadding |
            TextFormatFlags.SingleLine | TextFormatFlags.NoPrefix | TextFormatFlags.PathEllipsis | TextFormatFlags.EndEllipsis;
        private bool over;

        protected PanelFilter(string name)
        {
            AccessibleName = name;
            DropDownStyle = ComboBoxStyle.DropDownList;
            DrawMode = DrawMode.OwnerDrawFixed;
            MaxDropDownItems = 10;
            Font = Theme.Face(10.5f, false);
            ItemHeight = Math.Max(32, Font.Height + 12);
            DropDownWidth = 468;
            BackColor = Theme.Paper;
            ForeColor = Theme.Ink;
            Cursor = Cursors.Hand;
            // A lista nativa mantém a navegação, a rolagem e o suporte aos leitores de tela.
            SetStyle(ControlStyles.UserPaint | ControlStyles.Opaque | ControlStyles.AllPaintingInWmPaint |
                ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
        }

        protected override void OnMouseEnter(EventArgs e) { over = true; base.OnMouseEnter(e); Invalidate(); }
        protected override void OnMouseLeave(EventArgs e) { over = false; base.OnMouseLeave(e); Invalidate(); }
        protected override void OnGotFocus(EventArgs e) { base.OnGotFocus(e); Invalidate(); }
        protected override void OnLostFocus(EventArgs e) { base.OnLostFocus(e); Invalidate(); }
        protected override void OnSelectedIndexChanged(EventArgs e) { base.OnSelectedIndexChanged(e); Invalidate(); }

        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics;
            g.Clear(Parent == null ? Theme.Raised : Parent.BackColor);
            float scale = g.DpiX / 96f;
            bool focus = Enabled && (Focused || DroppedDown);
            float weight = Math.Max(1f, (float)Math.Round(scale * (focus ? 2 : 1)));
            var stroke = !Enabled ? Theme.Line : over || focus ? Theme.Accent : Theme.ControlEdge;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.PixelOffsetMode = PixelOffsetMode.Half;
            using (var path = Theme.RoundedRectangle(ClientRectangle, 6 * scale, weight))
            using (var background = new SolidBrush(BackColor))
            using (var border = new Pen(stroke, weight))
            {
                if (path.PointCount == 0) return;
                g.FillPath(background, path);
                g.DrawPath(border, path);
            }
            int pad = (int)Math.Round(12 * scale);
            var area = new Rectangle(pad, 0, Math.Max(0, Width - 4 * pad), Height);
            var ink = Enabled ? ForeColor : Theme.Muted;
            TextRenderer.DrawText(g, Text, Font, area, ink, PathFormat);
            float x = Width - 19 * scale, y = Height / 2f;
            using (var pen = new Pen(ink, 1.6f * scale) { LineJoin = LineJoin.Round })
                g.DrawLines(pen, new[] { new PointF(x-4*scale, y-2*scale), new PointF(x, y+2*scale),
                    new PointF(x+4*scale, y-2*scale) });
        }

        protected override void OnDrawItem(DrawItemEventArgs e)
        {
            if (e.Index < 0 || e.Index >= Items.Count || (e.State & DrawItemState.ComboBoxEdit) != 0) return;
            bool selected = (e.State & DrawItemState.Selected) != 0;
            using (var background = new SolidBrush(selected ? Theme.Selected : BackColor))
                e.Graphics.FillRectangle(background, e.Bounds);
            if (selected) ActivityRow.MarkSelection(e.Graphics, e.Bounds);
            TextRenderer.DrawText(e.Graphics, GetItemText(Items[e.Index]), Font,
                Rectangle.Inflate(e.Bounds, -12, 0), ForeColor, PathFormat);
            if ((e.State & DrawItemState.Focus) != 0) e.DrawFocusRectangle();
        }
    }
}

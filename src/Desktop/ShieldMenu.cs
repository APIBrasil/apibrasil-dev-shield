using System.Drawing;
using System.Windows.Forms;

namespace DevShield
{
    internal sealed class ShieldMenu : ContextMenuStrip
    {
        public ShieldMenu()
        {
            Font = Theme.Face(10.5f, false);
            ShowImageMargin = false;
            if (SystemInformation.HighContrast) return;
            BackColor = Theme.Raised;
            ForeColor = Theme.Ink;
            Padding = new Padding(4);
            Renderer = new MenuRenderer();
        }

        protected override void OnItemAdded(ToolStripItemEventArgs e)
        {
            if (e.Item is ToolStripMenuItem && e.Item.AutoSize)
                e.Item.Padding = new Padding(10, 6, 10, 6);
            base.OnItemAdded(e);
        }

        private sealed class MenuRenderer : ToolStripRenderer
        {
            protected override void OnRenderMenuItemBackground(ToolStripItemRenderEventArgs e)
            {
                var item = (ToolStripMenuItem)e.Item;
                var area = new Rectangle(Point.Empty, item.Size);
                var fill = item.Selected && item.Enabled ? Theme.Selected : Theme.Raised;
                using (var bg = new SolidBrush(fill)) e.Graphics.FillRectangle(bg, area);
                if (item.Checked)
                    using (var mark = new SolidBrush(Theme.Accent))
                        e.Graphics.FillRectangle(mark, 0, 3, 3, area.Height - 6);
            }

            protected override void OnRenderItemText(ToolStripItemTextRenderEventArgs e)
            {
                var item = e.Item as ToolStripMenuItem;
                e.TextColor = !e.Item.Enabled ? Theme.Muted : item != null && item.Checked ? Theme.Accent : Theme.Ink;
                base.OnRenderItemText(e);
            }

            protected override void OnRenderSeparator(ToolStripSeparatorRenderEventArgs e)
            {
                int y = e.Item.Height / 2;
                using (var pen = new Pen(Theme.Line)) e.Graphics.DrawLine(pen, 8, y, e.Item.Width - 8, y);
            }

            protected override void OnRenderToolStripBorder(ToolStripRenderEventArgs e)
            {
                using (var pen = new Pen(Theme.Line))
                    e.Graphics.DrawRectangle(pen, 0, 0, e.ToolStrip.Width - 1, e.ToolStrip.Height - 1);
            }
        }
    }
}

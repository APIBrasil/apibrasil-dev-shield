using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Windows.Forms;

namespace DevShield
{
    internal sealed class SeverityFilter : ActionButton
    {
        private static readonly string[] Levels = { "Todos os níveis", "Crítico", "Alto", "Revisar" };
        private readonly ContextMenuStrip menu;
        private int selected = -1;

        public event EventHandler SelectedIndexChanged;

        public int SelectedIndex
        {
            get { return selected; }
            set
            {
                if (value < 0 || value >= Levels.Length) throw new ArgumentOutOfRangeException("value");
                if (selected == value) return;
                if (selected >= 0) ((ToolStripMenuItem)menu.Items[selected]).Checked = false;
                selected = value;
                ((ToolStripMenuItem)menu.Items[selected]).Checked = true;
                Text = Levels[selected];
                AccessibleName = "Filtrar alertas por nível. " + Text;
                if (IsHandleCreated) AccessibilityNotifyClients(AccessibleEvents.NameChange, -1);
                if (SelectedIndexChanged != null) SelectedIndexChanged(this, EventArgs.Empty);
            }
        }

        public SeverityFilter() : base(false)
        {
            Cursor = Cursors.Hand;
            Size = new Size(178, 35);
            Font = Theme.Face(10.5f, false);
            AccessibleRole = AccessibleRole.ButtonDropDown;
            AccessibleDescription = "Use as setas para mudar o nível ou Enter para abrir a lista.";
            menu = new ShieldMenu { AccessibleName = "Níveis de alerta" };
            foreach (var level in Levels)
            {
                var item = new ToolStripMenuItem(level) { AutoSize = false };
                item.Click += (s,e) => SelectedIndex = menu.Items.IndexOf(item);
                menu.Items.Add(item);
            }
            SelectedIndex = 0;
            Click += (s,e) => OpenMenu();
        }

        private void OpenMenu()
        {
            if (menu.Visible || !Enabled) return;
            menu.MinimumSize = new Size(Width, 0);
            foreach (ToolStripItem item in menu.Items)
                item.Size = new Size(Width - menu.Padding.Horizontal, Height);
            menu.Show(this, new Point(0, Height + 2));
            menu.Items[selected].Select();
        }

        protected override bool ProcessCmdKey(ref Message msg, Keys keyData)
        {
            switch (keyData)
            {
                case Keys.Alt | Keys.Down:
                case Keys.F4: OpenMenu(); break;
                case Keys.Home: SelectedIndex = 0; break;
                case Keys.End: SelectedIndex = Levels.Length - 1; break;
                case Keys.Down: SelectedIndex = Math.Min(selected + 1, Levels.Length - 1); break;
                case Keys.Up: SelectedIndex = Math.Max(selected - 1, 0); break;
                default: return base.ProcessCmdKey(ref msg, keyData);
            }
            return true;
        }

        protected override void PaintContent(Graphics g, Color color, float scale)
        {
            int pad = (int)Math.Round(12 * scale);
            if (selected > 0)
            {
                Color level = Theme.LevelColor(Text);
                g.SmoothingMode = SmoothingMode.AntiAlias;
                using (var dot = new SolidBrush(Enabled ? level : Theme.Muted))
                    g.FillEllipse(dot, pad, Height / 2f - 4 * scale, 8 * scale, 8 * scale);
            }
            int left = selected > 0 ? 2 * pad : pad;
            var area = new Rectangle(left, 0, Math.Max(0, Width - left - 3 * pad), Height);
            TextRenderer.DrawText(g, Text, Font, area, color, TextFormatFlags.VerticalCenter |
                TextFormatFlags.SingleLine | TextFormatFlags.NoPrefix | TextFormatFlags.EndEllipsis);
            float x = Width - 19 * scale, y = Height / 2f;
            using (var pen = new Pen(color, 1.6f * scale) { LineJoin = LineJoin.Round })
                g.DrawLines(pen, new[] { new PointF(x-4*scale, y-2*scale), new PointF(x, y+2*scale),
                    new PointF(x+4*scale, y-2*scale) });
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing) menu.Dispose();
            base.Dispose(disposing);
        }
    }
}

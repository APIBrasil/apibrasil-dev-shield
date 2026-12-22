using System;
using System.Drawing;
using System.Windows.Forms;

namespace DevShield
{
    // Os dois painéis pesquisam em conjuntos diferentes, mas usam os mesmos atalhos.
    internal sealed class ActivitySearch : TextBox
    {
        private readonly Action selectResult;

        private ActivitySearch(string name, Action select)
        {
            selectResult = select;
            AccessibleName = name;
            AccessibleDescription = "Ctrl+F para buscar. Enter seleciona o primeiro resultado. Esc limpa a busca.";
            MaxLength = 150;
            BorderStyle = BorderStyle.None;
            BackColor = Theme.Raised;
            ForeColor = Theme.Ink;
            Font = Theme.Face(10.5f, false);
        }

        internal static TextBox Place(Control parent, int x, int y, int width, string name, ToolTip tips, Action select)
        {
            var frame = Theme.Place(parent, new DialogFields.FieldFrame { Cursor = Cursors.IBeam }, x, y, width, 39);
            var box = Theme.Place(frame, new ActivitySearch(name, select), 38, 10, width - 110, 20);
            frame.MouseDown += (s,e) => box.Focus();
            frame.Paint += (s,e) => TextRenderer.DrawText(e.Graphics, "\uE721", Theme.Symbol,
                new Rectangle(0, 0, box.Left, frame.Height), frame.ContainsFocus ? Theme.Accent : Theme.Muted,
                TextFormatFlags.VerticalCenter | TextFormatFlags.HorizontalCenter | TextFormatFlags.NoPadding);

            var prompt = Theme.TextAt(box, "Buscar", 0, 0, box.Width, box.Height, 10.5f, Theme.Muted);
            prompt.Dock = DockStyle.Fill;
            var shortcut = Theme.TextAt(frame, "Ctrl+F", width - 72, 4, 60, 31, 10, Theme.Muted);
            shortcut.TextAlign = ContentAlignment.MiddleRight;
            foreach (var label in new[] { prompt, shortcut })
            {
                label.BackColor = Theme.Raised;
                label.AccessibleRole = AccessibleRole.None;
                label.MouseDown += (s,e) => box.Focus();
                tips.SetToolTip(label, name);
            }
            var clear = Theme.Place(frame, new Button { Text = "\uE711", Font = Theme.Symbol,
                AccessibleName = "Limpar busca", BackColor = Theme.Raised, ForeColor = Theme.Ink,
                FlatStyle = FlatStyle.Flat, Cursor = Cursors.Hand, Visible = false }, width - 37, 4, 32, 31);
            clear.FlatAppearance.BorderSize = 0;
            clear.FlatAppearance.MouseOverBackColor = Theme.Line;
            clear.FlatAppearance.MouseDownBackColor = Theme.Selected;
            clear.Click += (s,e) => { box.Focus(); box.Clear(); };
            tips.SetToolTip(clear, "Limpar busca (Esc)");
            tips.SetToolTip(box, box.AccessibleDescription);
            box.GotFocus += (s,e) => prompt.Visible = shortcut.Visible = false;
            box.LostFocus += (s,e) => prompt.Visible = shortcut.Visible = box.TextLength == 0;
            box.TextChanged += (s,e) => {
                clear.Visible = box.TextLength > 0;
                box.Width = (box.TextLength == 0 ? shortcut.Left : clear.Left) - box.Left;
                prompt.Visible = shortcut.Visible = !box.Focused && box.TextLength == 0;
            };
            return box;
        }

        protected override bool ProcessCmdKey(ref Message msg, Keys keyData)
        {
            if (keyData == Keys.Escape && TextLength != 0) { Clear(); return true; }
            if (keyData == Keys.Enter) { selectResult(); return true; }
            return base.ProcessCmdKey(ref msg, keyData);
        }
    }
}

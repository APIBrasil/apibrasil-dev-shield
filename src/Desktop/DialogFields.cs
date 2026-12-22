using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Windows.Forms;

namespace DevShield
{
    // O Windows continua responsável pela navegação, seleção e semântica dos controles.
    internal sealed class DialogCheckBox : CheckBox
    {
        public override Size GetPreferredSize(Size proposedSize)
        {
            if (!AutoSize) return base.GetPreferredSize(proposedSize);
            int inset = (int)Math.Ceiling(38 * DeviceDpi / 96f);
            var available = new Size(Math.Max(1, proposedSize.Width - inset), 0);
            Size label = TextRenderer.MeasureText(Text, Font, available, TextFormatFlags.NoPrefix |
                TextFormatFlags.NoPadding | TextFormatFlags.WordBreak);
            return new Size(label.Width + inset, Math.Max(MinimumSize.Height, label.Height + Font.Height / 2));
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            DialogFields.DrawChoice(e.Graphics, this, Checked, Focused && ShowFocusCues);
        }
    }

    internal sealed class DialogRadioButton : RadioButton
    {
        protected override void OnPaint(PaintEventArgs e)
        {
            DialogFields.DrawChoice(e.Graphics, this, Checked, Focused && ShowFocusCues);
        }
    }

    // O conteúdo pode rolar em telas baixas sem deslocar os botões de confirmação.
    internal sealed class DialogBody : TableLayoutPanel
    {
        internal DialogBody(Form owner, string title, string glyph, int height, string heading = null, int columns = 1)
        {
            Theme.Setup(owner, title, 720, height);
            owner.FormBorderStyle = FormBorderStyle.FixedDialog;
            owner.MinimizeBox = owner.MaximizeBox = owner.ShowInTaskbar = false;
            owner.StartPosition = FormStartPosition.CenterParent;
            Theme.FitToWorkingArea(owner);

            DoubleBuffered = true;
            AutoScroll = true;
            Size = new Size(owner.ClientSize.Width, owner.ClientSize.Height - 152);
            Padding = new Padding(24, 16, 24, 20);
            Dock = DockStyle.Fill;
            ColumnCount = columns;
            for (int i = 0; i < columns; i++) ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f / columns));
            owner.Controls.Add(this);
            DialogFields.Header(owner, glyph, heading ?? title);
        }

        protected override void OnLayout(LayoutEventArgs args)
        {
            base.OnLayout(args);
            if (Controls.Count == 0) return;
            // A primeira medição do TableLayoutPanel ainda não considera as novas quebras de linha.
            int height = Controls[Controls.Count - 1].Bottom - AutoScrollPosition.Y + Padding.Bottom;
            AutoScrollMinSize = new Size(0, height);
            AdjustFormScrollbars(AutoScroll);
        }

        internal T Row<T>(T control, int gap = 0, int indent = 0, int column = -1) where T : Control
        {
            if (column <= 0)
            {
                RowCount++;
                RowStyles.Add(new RowStyle(SizeType.AutoSize));
            }
            control.Margin = new Padding(indent, gap, 0, 0);
            control.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            if (control.Parent != this) Controls.Add(control);
            SetCellPosition(control, new TableLayoutPanelCellPosition(Math.Max(0, column), RowCount - 1));
            SetColumnSpan(control, column < 0 ? ColumnCount : 1);
            return control;
        }

        internal Label Paragraph(string text, int gap = 4, int indent = 0)
        {
            return Row(new Label {
                Text = text, AutoSize = true, ForeColor = Theme.Muted,
                UseMnemonic = false, Font = Theme.Face(10.5f, false)
            }, gap, indent);
        }

        internal void Section(string caption, bool divider = false)
        {
            if (divider) Row(new Panel { Height = 1, BackColor = Theme.Line }, 16);
            Row(new Label { Text = caption, AutoSize = true, Font = Theme.Face(12.5f, true) }, divider ? 16 : 0);
        }

        internal FlowLayoutPanel Actions()
        {
            return Row(new FlowLayoutPanel { AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink }, 8);
        }

        internal TextBox Output(string label, int height, bool code = false)
        {
            var box = DialogFields.Output(this, label, 0, 0, Width, height, code);
            Row(box.Parent, 12);
            return box;
        }
    }

    internal static class DialogFields
    {
        internal static void DrawChoice(Graphics g, ButtonBase control, bool selected, bool focus)
        {
            float scale = g.DpiX / 96f;
            bool radio = control is RadioButton;
            bool hot = control.Enabled && control.ClientRectangle.Contains(control.PointToClient(Cursor.Position));
            var ink = control.Enabled ? control.ForeColor : Theme.Muted;
            var accent = control.Enabled ? Theme.Accent : Theme.Muted;
            var edge = selected || hot ? accent : Theme.ControlEdge;
            int size = (int)Math.Round(20 * scale);
            var marker = new Rectangle((int)(6 * scale), (control.Height - size) / 2, size, size);
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.PixelOffsetMode = PixelOffsetMode.Half;
            g.Clear(control.Parent.BackColor);
            using (var row = Theme.RoundedRectangle(control.ClientRectangle, 7 * scale, 2 * scale))
            {
                if (hot || (radio && selected))
                    using (var bg = new SolidBrush(radio && selected ? Theme.Selected : Theme.Raised))
                        g.FillPath(bg, row);
                if (focus)
                    using (var ring = new Pen(Theme.Ink, 2 * scale)) g.DrawPath(ring, row);
            }
            using (var shape = Theme.RoundedRectangle(marker, radio ? size : 4 * scale, 1.5f * scale))
            using (var border = new Pen(edge, 1.5f * scale))
            using (var fill = new SolidBrush(selected && !radio ? accent : Theme.Canvas))
            {
                g.FillPath(fill, shape);
                g.DrawPath(border, shape);
            }
            if (selected && radio)
                using (var dot = new SolidBrush(accent))
                    g.FillEllipse(dot, Rectangle.Inflate(marker, -size / 4, -size / 4));
            if (selected && !radio)
                using (var check = new Pen(Theme.Canvas, 2 * scale) { LineJoin = LineJoin.Round })
                    g.DrawLines(check, new[] {
                        new PointF(marker.Left + size * .24f, marker.Top + size * .48f),
                        new PointF(marker.Left + size * .43f, marker.Top + size * .67f),
                        new PointF(marker.Left + size * .76f, marker.Top + size * .32f)
                    });
            int left = marker.Right + (int)(8 * scale);
            var text = new Rectangle(left, 0, control.Width - left - (int)(4 * scale), control.Height);
            TextRenderer.DrawText(g, control.Text, control.Font, text, ink,
                TextFormatFlags.NoPrefix | TextFormatFlags.NoPadding | TextFormatFlags.VerticalCenter |
                TextFormatFlags.WordBreak);
        }

        internal static void Header(Form owner, string glyph, string title)
        {
            int width = owner.ClientSize.Width;
            var header = Theme.Place(owner, new Panel { BackColor = Theme.Paper, Dock = DockStyle.Top }, 0, 0, width, 72);
            Theme.Place(header, new Label { Text = glyph, Font = new Font("Segoe MDL2 Assets", 18),
                ForeColor = Theme.Accent, TextAlign = ContentAlignment.MiddleCenter,
                AccessibleRole = AccessibleRole.None }, 24, 16, 32, 40);
            Theme.TextAt(header, title, 66, 12, width - 90, 48, 16, Theme.Ink, true).Anchor =
                AnchorStyles.Left | AnchorStyles.Right | AnchorStyles.Top;
            header.Controls.Add(new Panel { Dock = DockStyle.Bottom, Height = 1, BackColor = Theme.Line });
        }

        internal static Panel Footer(Form owner)
        {
            var footer = Theme.Place(owner, new Panel { BackColor = Theme.Paper, Dock = DockStyle.Bottom },
                0, owner.ClientSize.Height - 80, owner.ClientSize.Width, 80);
            footer.Controls.Add(new Panel { Dock = DockStyle.Top, Height = 1, BackColor = Theme.Line });
            return footer;
        }

        internal static Button FooterButton(Panel footer, string text, int width, int offset = 0, bool primary = false)
        {
            var button = Theme.ButtonAt(footer, text, footer.Width - 24 - offset - width, 20, width, primary);
            button.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            return button;
        }

        internal static TextBox Input(Control parent, string label, string text, int x, int y, int width,
            bool readOnly = false, string hint = "")
        {
            var frame = Theme.Place(parent, new FieldFrame { Padding = new Padding(12, 10, 12, 10) }, x, y, width, 39);
            var box = Theme.Place(frame, new TextBox {
                AccessibleName = label, AccessibleDescription = hint, Text = text ?? "", ReadOnly = readOnly,
                BorderStyle = BorderStyle.None, BackColor = Theme.Raised, ForeColor = Theme.Ink,
                Font = Theme.Face(10.5f, false), Dock = DockStyle.Top
            }, 12, 10, width - 24, 19);
            frame.MouseDown += (s,e) => box.Focus();
            if (hint.Length == 0) return box;

            var placeholder = Theme.TextAt(box, hint, 0, 0, width - 24, 19, 10.5f, Theme.Muted);
            placeholder.Dock = DockStyle.Fill;
            placeholder.BackColor = Theme.Raised;
            placeholder.Cursor = Cursors.IBeam;
            placeholder.MouseDown += (s,e) => box.Focus();
            placeholder.Visible = box.TextLength == 0;
            box.TextChanged += (s,e) => placeholder.Visible = !box.Focused && box.TextLength == 0;
            box.GotFocus += (s,e) => placeholder.Visible = false;
            box.LostFocus += (s,e) => placeholder.Visible = box.TextLength == 0;
            return box;
        }

        internal static TextBox Output(Control parent, string label, int x, int y, int width, int height, bool code = false)
        {
            var frame = Theme.Place(parent, new FieldFrame { Padding = new Padding(14, 12, 14, 12) }, x, y, width, height);
            var box = Theme.Place(frame, new TextBox {
                AccessibleName = label, ReadOnly = true, Multiline = true, BorderStyle = BorderStyle.None,
                BackColor = Theme.Raised, ForeColor = Theme.Ink, Dock = DockStyle.Fill,
                Font = code ? new Font("Consolas", 10.5f) : Theme.Face(10.5f, false)
            }, 14, 12, width - 28, height - 24);
            box.KeyDown += (s,e) => {
                if (e.KeyData != (Keys.Control | Keys.A)) return;
                box.SelectAll();
                e.SuppressKeyPress = true;
            };
            box.TextChanged += (s,e) => FitScrollBar(box);
            // ScrollBars recria o controle nativo. Não o recrie durante o WM_WINDOWPOSCHANGED da caixa.
            frame.SizeChanged += (s,e) => { if (box.IsHandleCreated) FitScrollBar(box); };
            return box;
        }

        private static void FitScrollBar(TextBox box)
        {
            int lines = box.GetLineFromCharIndex(box.TextLength) + 1;
            bool overflow = lines * box.Font.Height > box.ClientSize.Height;
            box.ScrollBars = overflow ? ScrollBars.Vertical : ScrollBars.None;
        }

        internal sealed class FieldFrame : Panel
        {
            public FieldFrame() { DoubleBuffered = true; }

            protected override void OnEnter(EventArgs e) { base.OnEnter(e); Invalidate(); }
            protected override void OnLeave(EventArgs e) { base.OnLeave(e); Invalidate(); }

            protected override void OnPaint(PaintEventArgs e)
            {
                var g = e.Graphics;
                float scale = g.DpiX / 96f;
                float weight = (ContainsFocus ? 2 : 1) * scale;
                g.SmoothingMode = SmoothingMode.AntiAlias;
                g.PixelOffsetMode = PixelOffsetMode.Half;
                using (var path = Theme.RoundedRectangle(ClientRectangle, 6 * scale, weight))
                using (var bg = new SolidBrush(Theme.Raised))
                using (var border = new Pen(ContainsFocus ? Theme.Accent : Theme.ControlEdge, weight))
                {
                    if (path.PointCount == 0) return;
                    g.FillPath(bg, path);
                    g.DrawPath(border, path);
                }
                base.OnPaint(e);
            }
        }
    }
}

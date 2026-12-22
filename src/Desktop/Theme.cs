using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace DevShield
{
    internal static class Theme
    {
        public static readonly Color Ink = Color.FromArgb(242, 246, 255);
        public static readonly Color Body = Color.FromArgb(210, 219, 236);
        public static readonly Color Muted = Color.FromArgb(169, 184, 208);
        public static readonly Color Accent = Color.FromArgb(169, 183, 255);
        public static readonly Color Mint = Color.FromArgb(91, 224, 181);
        public static readonly Color Line = Color.FromArgb(46, 58, 79);
        public static readonly Color Canvas = Color.FromArgb(12, 17, 27);
        public static readonly Color Paper = Color.FromArgb(20, 27, 42);
        public static readonly Color Raised = Color.FromArgb(31, 41, 61);
        public static readonly Color Selected = Color.FromArgb(40, 52, 87);
        public static readonly Color ControlEdge = Color.FromArgb(110, 128, 158);
        public static readonly Color Amber = Color.FromArgb(255, 199, 78);
        public static readonly Color Coral = Color.FromArgb(255, 147, 155);
        public static readonly Color Sky = Color.FromArgb(121, 194, 255);
        internal static readonly Font Symbol = new Font("Segoe MDL2 Assets", 11);
        internal const string FolderIcon = "\uE838";
        private const int CaptionColor = 35, CaptionTextColor = 36;

        [DllImport("dwmapi.dll")]
        private static extern int DwmSetWindowAttribute(IntPtr handle, int attribute, ref int color, int size);

        private static void MatchTitleBar(Form owner)
        {
            if (SystemInformation.HighContrast) return;
            int background = ColorTranslator.ToWin32(Canvas);
            int foreground = ColorTranslator.ToWin32(Ink);
            // As versões sem suporte mantêm as cores nativas da moldura.
            if (DwmSetWindowAttribute(owner.Handle, CaptionColor, ref background, sizeof(int)) == 0)
                DwmSetWindowAttribute(owner.Handle, CaptionTextColor, ref foreground, sizeof(int));
        }

        public static Font Face(float points, bool bold)
        {
            return new Font(bold ? "Segoe UI Semibold" : "Segoe UI", points, FontStyle.Regular);
        }

        internal static Color LevelColor(string level)
        {
            return level == "Crítico" ? Coral : level == "Alto" ? Amber : Accent;
        }

        internal static GraphicsPath RoundedRectangle(Rectangle bounds, float radius, float weight)
        {
            var path = new GraphicsPath();
            float inset = 1f + weight / 2f;
            float left = bounds.Left + inset, top = bounds.Top + inset;
            float right = bounds.Right - inset, bottom = bounds.Bottom - inset;
            float d = Math.Min(2 * radius, Math.Min(right-left, bottom-top));
            if (d <= 0) return path;
            path.AddArc(left, top, d, d, 180, 90);
            path.AddArc(right-d, top, d, d, 270, 90);
            path.AddArc(right-d, bottom-d, d, d, 0, 90);
            path.AddArc(left, bottom-d, d, d, 90, 90);
            path.CloseFigure();
            return path;
        }

        public static T Place<T>(Control parent, T control, int x, int y, int width, int height)
            where T : Control
        {
            control.SetBounds(x, y, width, height);
            parent.Controls.Add(control);
            return control;
        }

        public static Label TextAt(Control parent, string text, int x, int y, int w, int h, float size,
                                   Color ink, bool bold = false)
        {
            return Place(parent, new Label {
                Text = text, ForeColor = ink, Font = Face(size, bold), BackColor = Color.Transparent,
                UseMnemonic = false, AutoEllipsis = true, TextAlign = ContentAlignment.MiddleLeft
            }, x, y, w, h);
        }

        public static Button ButtonAt(Control parent, string text, int x, int y, int w, bool primary = false,
                                      string glyph = null)
        {
            return Place(parent, new ActionButton(primary) {
                Text = text, Cursor = Cursors.Hand, Font = Face(10.5f, true), AccessibleName = text, Glyph = glyph
            }, x, y, w, 39);
        }

        internal static void DrawFolderIcon(Graphics g, Rectangle bounds, Color color)
        {
            var state = g.Save();
            g.TranslateTransform(bounds.Left, bounds.Top);
            g.ScaleTransform(bounds.Width / 26f, bounds.Height / 26f);
            g.SmoothingMode = SmoothingMode.AntiAlias;
            using (var edge = new Pen(color, 1.9f) { LineJoin = LineJoin.Round })
            {
                g.DrawPolygon(edge, new[] { new Point(1, 4), new Point(10, 4), new Point(14, 8),
                    new Point(25, 8), new Point(25, 22), new Point(1, 22) });
                g.DrawLine(edge, 1, 11, 25, 11);
            }
            g.Restore(state);
        }

        internal static void DrawCaption(Graphics g, Control control, string glyph, Color color, Color? glyphColor = null)
        {
            const TextFormatFlags flags = TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine |
                TextFormatFlags.NoPrefix | TextFormatFlags.NoPadding;
            var area = control.ClientRectangle;
            int gap = (int)Math.Round(8 * g.DpiX / 96f);
            int iconWidth = gap * 2;
            if (!String.IsNullOrEmpty(glyph))
            {
                int width = TextRenderer.MeasureText(g, control.Text, control.Font, Size.Empty, flags).Width;
                int left = (area.Width - width - iconWidth - gap) / 2;
                if (left >= gap)
                {
                    if (glyph == FolderIcon)
                        DrawFolderIcon(g, new Rectangle(left, (area.Height - iconWidth) / 2, iconWidth, iconWidth),
                            glyphColor ?? color);
                    else
                        TextRenderer.DrawText(g, glyph, Symbol, new Rectangle(left, 0, iconWidth, area.Height),
                            glyphColor ?? color, flags | TextFormatFlags.HorizontalCenter);
                    area.X += iconWidth + gap;
                    area.Width -= iconWidth + gap;
                }
            }
            TextRenderer.DrawText(g, control.Text, control.Font, area, color,
                flags | TextFormatFlags.HorizontalCenter | TextFormatFlags.EndEllipsis);
        }

        public static void Setup(Form form, string title, int width, int height)
        {
            form.AutoScaleDimensions = new SizeF(96, 96);
            form.AutoScaleMode = AutoScaleMode.Dpi;
            form.Text = title;
            form.StartPosition = FormStartPosition.CenterScreen;
            form.BackColor = Canvas;
            form.ForeColor = Ink;
            form.Font = Face(10, false);
            form.ClientSize = new Size(width, height);
            form.Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath);
            form.HandleCreated += (s,e) => MatchTitleBar(form);
        }

        internal static void FitToWorkingArea(Form form)
        {
            form.Load += (s,e) => {
                var area = Screen.FromControl(form.Owner ?? form).WorkingArea;
                if (form.Width <= area.Width && form.Height <= area.Height) return;
                form.Size = new Size(Math.Min(form.Width, area.Width), Math.Min(form.Height, area.Height));
                form.Location = new Point(area.Left + Math.Max(0, (area.Width - form.Width) / 2),
                    area.Top + Math.Max(0, (area.Height - form.Height) / 2));
            };
        }
    }

    internal class ActionButton : Button
    {
        private string glyph;
        internal string Glyph
        {
            get { return glyph; }
            set { if (glyph != value) { glyph = value; Invalidate(); } }
        }
        private bool primary;
        internal bool Primary
        {
            get { return primary; }
            set { if (primary != value) { primary = value; Invalidate(); } }
        }
        private bool over;
        private bool pressingSpace;

        public ActionButton(bool primary)
        {
            this.primary = primary;
            FlatStyle = FlatStyle.Flat;
            FlatAppearance.BorderSize = 0;
            UseVisualStyleBackColor = false;
            BackColor = Theme.Paper;
            SetStyle(ControlStyles.UserPaint | ControlStyles.Opaque | ControlStyles.AllPaintingInWmPaint |
                ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
        }

        protected override void OnMouseEnter(EventArgs args) { over = true; base.OnMouseEnter(args); Invalidate(); }
        protected override void OnMouseLeave(EventArgs args) { over = false; base.OnMouseLeave(args); Invalidate(); }

        protected override void OnKeyDown(KeyEventArgs e)
        {
            if (e.KeyData == Keys.Space) { pressingSpace = true; Invalidate(); }
            base.OnKeyDown(e);
        }

        protected override void OnKeyUp(KeyEventArgs e)
        {
            if (e.KeyCode == Keys.Space) { pressingSpace = false; Invalidate(); }
            base.OnKeyUp(e);
        }

        protected override void OnLostFocus(EventArgs e)
        {
            pressingSpace = false;
            base.OnLostFocus(e);
            Invalidate();
        }

        protected override void OnEnabledChanged(EventArgs args)
        {
            over = false;
            base.OnEnabledChanged(args);
            Invalidate();
        }

        private void PaintBackdrop(Graphics g)
        {
            // Uma atualização parcial do Button pode preservar um retângulo do tema nativo.
            // Desenhamos também o que fica fora da curva.
            using (var background = new SolidBrush(Parent == null ? Theme.Canvas : Parent.BackColor))
                g.FillRectangle(background, ClientRectangle);
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics;
            PaintBackdrop(g);
            float scale = g.DpiX / 96f;
            bool hot = over && Enabled;
            bool pressed = Enabled && (pressingSpace || (hot && Capture && MouseButtons == MouseButtons.Left));
            bool focus = Enabled && Focused && ShowFocusCues;
            var fill = primary ? (pressed ? Color.FromArgb(142, 158, 238) : hot ? Color.FromArgb(193, 204, 255) : Theme.Accent)
                : (pressed ? Theme.Canvas : hot ? Theme.Selected : Theme.Raised);
            if (!Enabled) fill = Theme.Paper;
            var color = !Enabled ? Theme.Muted : primary ? Theme.Canvas : Theme.Ink;
            var stroke = focus ? Theme.Ink : !Enabled ? Theme.Line :
                primary ? fill : hot ? Theme.Accent : Theme.ControlEdge;
            float weight = Math.Max(1f, (float)Math.Round(scale * (focus ? 2 : 1)));
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.PixelOffsetMode = PixelOffsetMode.Half;
            using (var bg = new SolidBrush(fill))
            using (var path = Theme.RoundedRectangle(ClientRectangle, 8 * scale, weight))
            using (var border = new Pen(stroke, weight))
            {
                if (path.PointCount == 0) return;
                g.FillPath(bg, path);
                g.DrawPath(border, path);
                if (focus && primary)
                {
                    int inset = (int)weight;
                    using (var ring = Theme.RoundedRectangle(Rectangle.Inflate(ClientRectangle, -inset, -inset),
                        6 * scale, weight))
                    using (var edge = new Pen(Theme.Canvas, weight))
                        g.DrawPath(edge, ring);
                }
            }
            PaintContent(g, color, scale);
        }

        protected virtual void PaintContent(Graphics g, Color color, float scale)
        {
            Theme.DrawCaption(g, this, Glyph, color, !Enabled || primary ? color : Theme.Accent);
        }
    }
}

using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Windows.Forms;

namespace DevShield
{
    internal sealed class BrandBar : Panel
    {
        private readonly Bitmap logo;
        public BrandBar(string product)
        {
            DoubleBuffered = ResizeRedraw = true;
            BackColor = Theme.Canvas;
            AccessibleName = "APIBrasil " + product;
            using (var input = typeof(BrandBar).Assembly.GetManifestResourceStream("DevShield.apibrasil.png"))
            using (var original = new Bitmap(input))
                logo = new Bitmap(original);
            Theme.TextAt(this, product, 200, 9, 124, 50, 14, Theme.Ink, true);
        }

        protected override void OnPaintBackground(PaintEventArgs e)
        {
            if (Width < 1 || Height < 1) return;
            var g = e.Graphics;
            base.OnPaintBackground(e);
            using (var pen = new Pen(Theme.Line))
            {
                g.InterpolationMode = InterpolationMode.HighQualityBicubic;
                g.PixelOffsetMode = PixelOffsetMode.HighQuality;
                float s = Height / 80f;
                g.DrawImage(logo, 23*s, 22*s, 178*s, 35*s);
                float divider = 220 * s;
                g.DrawLine(pen, divider, 25*s, divider, 55*s);
                g.DrawLine(pen, 0, Height - 1, Width, Height - 1);
            }
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing && logo != null) logo.Dispose();
            base.Dispose(disposing);
        }
    }

    internal sealed class FolderPath : Label
    {
        public FolderPath()
        {
            UseMnemonic = false;
            AccessibleName = "Pasta monitorada";
            ForeColor = Theme.Ink;
            Font = Theme.Face(13, true);
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            TextRenderer.DrawText(e.Graphics, Text, Font, ClientRectangle, ForeColor,
                TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine | TextFormatFlags.NoPrefix |
                TextFormatFlags.PathEllipsis | TextFormatFlags.EndEllipsis);
        }
    }

    internal sealed class MonitorStatus : Label
    {
        public MonitorStatus()
        {
            AccessibleRole = AccessibleRole.StatusBar;
            Font = Theme.Face(10, true);
            DoubleBuffered = true;
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics;
            float unit = Height / 8f;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            using (var shape = Theme.RoundedRectangle(ClientRectangle, Height / 2f, 1))
            using (var tint = new SolidBrush(Color.FromArgb(28, ForeColor)))
            using (var dot = new SolidBrush(ForeColor))
            {
                g.FillPath(tint, shape);
                g.FillEllipse(dot, 3 * unit, 3 * unit, 2 * unit, 2 * unit);
            }
            TextRenderer.DrawText(g, Text, Font, new Rectangle((int)(7 * unit), 0, Width - Height, Height),
                ForeColor, TextFormatFlags.NoPadding | TextFormatFlags.SingleLine | TextFormatFlags.VerticalCenter);
        }
    }

    internal sealed class SectionButton : Button
    {
        private readonly string glyph;
        private bool selected;
        public bool Selected
        {
            get { return selected; }
            set
            {
                selected = value;
                ForeColor = selected ? Theme.Ink : Theme.Muted;
                AccessibleDescription = selected ? "Seção atual" : "Abrir seção";
                Invalidate();
            }
        }

        public SectionButton(string text, string glyph = null)
        {
            this.glyph = glyph;
            Text = text;
            Font = Theme.Face(11, true);
            FlatStyle = FlatStyle.Flat;
            FlatAppearance.BorderSize = 0;
            FlatAppearance.MouseOverBackColor = Theme.Paper;
            FlatAppearance.MouseDownBackColor = Theme.Raised;
            Cursor = Cursors.Hand;
            UseVisualStyleBackColor = false;
            BackColor = Theme.Canvas;
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics;
            if (Parent is BrandBar)
            {
                var state = g.Save();
                g.TranslateTransform(-Left, -Top);
                using (var background = new PaintEventArgs(g, Bounds)) InvokePaintBackground(Parent, background);
                g.Restore(state);
            }
            else g.Clear(BackColor);
            if (Selected && Parent is BrandBar)
                using (var tint = new LinearGradientBrush(ClientRectangle, Color.FromArgb(0, Theme.Accent),
                    Color.FromArgb(38, Theme.Accent), LinearGradientMode.Vertical))
                    g.FillRectangle(tint, ClientRectangle);
            else if (ClientRectangle.Contains(PointToClient(Cursor.Position)))
                using (var hover = new SolidBrush(Color.FromArgb(20, Theme.Accent))) g.FillRectangle(hover, ClientRectangle);
            Theme.DrawCaption(g, this, glyph, ForeColor, Selected ? Theme.Accent : ForeColor);
            if (Focused && ShowFocusCues)
                ControlPaint.DrawFocusRectangle(g, Rectangle.Inflate(ClientRectangle,-4,-6), ForeColor, BackColor);
            if (Selected)
                using (var brush = new SolidBrush(Theme.Accent))
                {
                    int thickness = Math.Max(2, (int)Math.Round(2.5f * g.DpiX / 96f));
                    e.Graphics.FillRectangle(brush, 0, Height - thickness, Width, thickness);
                }
        }
    }
}

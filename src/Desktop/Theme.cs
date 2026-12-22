using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Windows.Forms;

namespace DevShield
{
    internal static class Theme
    {
        public static readonly Color Ink = Color.FromArgb(19, 38, 53);
        public static readonly Color Muted = Color.FromArgb(73, 94, 112);
        public static readonly Color Teal = Color.FromArgb(0, 108, 93);
        public static readonly Color Mint = Color.FromArgb(109, 240, 198);
        public static readonly Color Line = Color.FromArgb(211, 222, 226);
        public static readonly Color Paper = Color.FromArgb(244, 248, 249);
        public static readonly Color Amber = Color.FromArgb(151, 77, 10);

        public static Font Face(float points, bool bold)
        {
            return new Font("Segoe UI", points, bold ? FontStyle.Bold : FontStyle.Regular);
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

        public static Button ButtonAt(Control parent, string text, int x, int y, int w, bool primary = false)
        {
            var button = new Button {
                Text = text, FlatStyle = FlatStyle.Flat, Cursor = Cursors.Hand,
                BackColor = primary ? Teal : Color.White, ForeColor = primary ? Color.White : Ink,
                Font = Face(10, true), AccessibleName = text
            };
            button.FlatAppearance.BorderColor = primary ? Teal : Line;
            button.FlatAppearance.MouseOverBackColor = primary ? Color.FromArgb(0, 86, 75) : Paper;
            return Place(parent, button, x, y, w, 38);
        }

        public static void Setup(Form form, string title, int width, int height)
        {
            form.AutoScaleDimensions = new SizeF(96, 96);
            form.AutoScaleMode = AutoScaleMode.Dpi;
            form.Text = title;
            form.StartPosition = FormStartPosition.CenterScreen;
            form.BackColor = Color.White;
            form.ForeColor = Ink;
            form.Font = Face(10, false);
            form.ClientSize = new Size(width, height);
            form.Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath);
        }
    }

    internal sealed class Shield : Control
    {
        public Shield() { DoubleBuffered = true; }

        protected override void OnPaint(PaintEventArgs e)
        {
            e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
            e.Graphics.ScaleTransform(Width / 48f, Height / 48f);
            using (var brush = new SolidBrush(Theme.Mint))
            using (var pen = new Pen(Theme.Ink, 3.1f))
            {
                e.Graphics.FillPolygon(brush, new[] { new Point(24,1), new Point(44,8), new Point(42,26),
                    new Point(35,38), new Point(24,46), new Point(13,38), new Point(6,26), new Point(4,8) });
                e.Graphics.DrawLines(pen, new[] { new Point(18,16), new Point(12,22), new Point(18,28) });
                e.Graphics.DrawLines(pen, new[] { new Point(30,16), new Point(36,22), new Point(30,28) });
                e.Graphics.DrawLine(pen, 26, 13, 22, 31);
            }
        }
    }
}

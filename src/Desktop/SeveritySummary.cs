using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Globalization;
using System.Windows.Forms;

namespace DevShield
{
    internal sealed class SeveritySummary : Panel
    {
        private static readonly string[] Names = { "Críticos", "Altos", "Revisar" };
        private static readonly Color[] Colors = { Theme.Coral, Theme.Amber, Theme.Accent };
        private static readonly CultureInfo Locale = CultureInfo.GetCultureInfo("pt-BR");
        private const TextFormatFlags Center = TextFormatFlags.SingleLine | TextFormatFlags.NoPrefix |
            TextFormatFlags.NoPadding | TextFormatFlags.VerticalCenter | TextFormatFlags.HorizontalCenter;
        private readonly LevelButton[] buttons = new LevelButton[3];
        private readonly Font number = Theme.Face(21, true), small = Theme.Face(15, true);
        private readonly Font legend = Theme.Face(10.5f, true);
        private readonly Font statusIcon = new Font("Segoe MDL2 Assets", 23);
        private readonly int[] values = new int[3];
        private int total = -1;
        private bool reading;
        public event Action<int> Picked;

        public SeveritySummary()
        {
            DoubleBuffered = true;
            ResizeRedraw = true;
            BackColor = Theme.Canvas;
            AccessibleRole = AccessibleRole.Grouping;
            AccessibleName = "Distribuição dos alertas";
            for (int i = 0; i < buttons.Length; i++)
            {
                int level = i + 1;
                var button = new LevelButton(Names[i], Colors[i]) { TabIndex = i, Font = legend };
                button.Click += (s,e) => { if (Picked != null) Picked(level); };
                buttons[i] = button;
                Controls.Add(button);
            }
            Resize += (s,e) => Arrange();
            Arrange();
            Waiting(false);
        }

        private void Arrange()
        {
            int pad = Height / 10;
            int span = Height - 2 * pad;
            for (int i = 0; i < buttons.Length; i++)
            {
                int top = pad + i * span / buttons.Length;
                int bottom = pad + (i + 1) * span / buttons.Length;
                buttons[i].SetBounds(Height, top, Math.Max(1, Width - Height - pad), bottom - top);
            }
        }

        public void SelectLevel(int level)
        {
            for (int i = 0; i < buttons.Length; i++) buttons[i].SetActive(level == i + 1);
        }

        public void Waiting(bool busy)
        {
            if (total < 0 && reading == busy && AccessibleDescription != null) return;
            total = -1;
            reading = busy;
            AccessibleDescription = busy ? "Conferindo arquivos" : "Aguardando a leitura";
            foreach (var button in buttons) button.Visible = false;
            Invalidate();
        }

        public void ShowTotals(int critical, int high, int review)
        {
            if (total >= 0 && values[0] == critical && values[1] == high && values[2] == review) return;
            values[0] = critical;
            values[1] = high;
            values[2] = review;
            total = critical + high + review;
            string description = total.ToString("N0", Locale) + (total == 1 ? " alerta" : " alertas");
            for (int i = 0; i < buttons.Length; i++)
            {
                buttons[i].ShowCount(values[i]);
                description += ", " + Names[i] + " " + values[i].ToString("N0", Locale);
            }
            AccessibleDescription = description;
            Invalidate();
        }

        private static LinearGradientBrush Surface(Rectangle bounds)
        {
            return new LinearGradientBrush(bounds, Theme.Raised, Theme.Paper, 15f);
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            if (Height < 40 || Width < Height) return;
            var g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            float unit = Height / 130f;
            using (var shape = Theme.RoundedRectangle(ClientRectangle, 12 * unit, 1))
            using (var fill = Surface(ClientRectangle))
            using (var edge = new Pen(Theme.Line))
            {
                g.FillPath(fill, shape);
                g.DrawPath(edge, shape);
            }
            var ring = new RectangleF(19 * unit, 19 * unit, 92 * unit, 92 * unit);
            using (var pen = new Pen(Theme.Line, 9 * unit))
            {
                g.DrawEllipse(pen, ring);
                if (total > 0) DrawSlices(g, pen, ring);
            }
            if (total < 0)
            {
                DrawStatus(g, unit);
                return;
            }
            DrawTotal(g, unit);
        }

        private void DrawTotal(Graphics g, float scale)
        {
            string value = total.ToString("N0", Locale);
            var face = number;
            if (TextRenderer.MeasureText(g, value, number, Size.Empty, Center).Width > 77 * scale)
            {
                face = TextRenderer.MeasureText(g, value, small, Size.Empty, Center).Width <= 80 * scale ? small : legend;
                if (face == legend && TextRenderer.MeasureText(g, value, legend, Size.Empty, Center).Width > 80 * scale)
                    value = total.ToString(Locale);
            }
            int y = (Height - face.Height - Font.Height) / 2;
            TextRenderer.DrawText(g, value, face, new Rectangle(0, y, Height, face.Height), Theme.Ink, Center);
            TextRenderer.DrawText(g, total == 1 ? "alerta" : "alertas", Font,
                new Rectangle(0, y + face.Height, Height, Font.Height), Theme.Muted, Center);
        }

        private void DrawStatus(Graphics g, float scale)
        {
            TextRenderer.DrawText(g, reading ? "\uE721" : "\uE83D", statusIcon,
                new Rectangle(0, 0, Height, Height), reading ? Theme.Accent : Theme.Muted, Center);
            int gap = (int)Math.Round(4 * scale);
            int y = (Height - small.Height - gap - Font.Height) / 2;
            int width = Math.Max(0, Width - Height - 3 * gap);
            var flags = (Center & ~TextFormatFlags.HorizontalCenter) | TextFormatFlags.EndEllipsis;
            TextRenderer.DrawText(g, reading ? "Em análise" : "Visão de risco", small,
                new Rectangle(Height, y, width, small.Height), Theme.Ink, flags);
            TextRenderer.DrawText(g, reading ? "Conferindo arquivos…" : "Aguardando leitura", Font,
                new Rectangle(Height, y + small.Height + gap, width, Font.Height), Theme.Muted, flags);
        }

        private void DrawSlices(Graphics g, Pen pen, RectangleF ring)
        {
            int slices = 0;
            foreach (int count in values)
                if (count > 0) slices++;

            // O GDI+ pode falhar ao traçar arcos minúsculos. Reserve um pixel por nível
            // presente e distribua o restante do anel proporcionalmente aos totais.
            const float gap = 3.5f;
            float pixel = (float)(360 / (Math.PI * ring.Width));
            float available = 360 - slices * (gap + pixel);
            float angle = -90 + gap / 2;
            for (int i = 0; i < values.Length; i++)
            {
                if (values[i] == 0) continue;
                pen.Color = Colors[i];
                if (slices == 1) { g.DrawEllipse(pen, ring); return; }
                float sweep = pixel + available * values[i] / total;
                g.DrawArc(pen, ring, angle, sweep);
                angle += sweep + gap;
            }
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing) { number.Dispose(); small.Dispose(); legend.Dispose(); statusIcon.Dispose(); }
            base.Dispose(disposing);
        }

        private sealed class LevelButton : Button
        {
            private readonly Color color;
            private bool active, hovered;
            private string value = "";

            public LevelButton(string name, Color color)
            {
                this.color = color;
                Text = name;
                Cursor = Cursors.Hand;
                UseVisualStyleBackColor = false;
                BackColor = Theme.Paper;
                FlatStyle = FlatStyle.Flat;
                FlatAppearance.BorderSize = 0;
                SetStyle(ControlStyles.UserPaint | ControlStyles.Opaque | ControlStyles.AllPaintingInWmPaint |
                    ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
                AccessibleRole = AccessibleRole.PushButton;
                AccessibleDescription = "Filtra os alertas por nível. Pressione novamente para limpar o filtro.";
                MouseEnter += (s,e) => { hovered = true; Invalidate(); };
                MouseLeave += (s,e) => { hovered = false; Invalidate(); };
            }

            public void ShowCount(int count)
            {
                value = count.ToString("N0", Locale);
                Enabled = count > 0 || active;
                Visible = true;
                Announce();
            }

            public void SetActive(bool selected)
            {
                if (active == selected) return;
                active = selected;
                Enabled = active || value != "0";
                Announce();
            }

            private void Announce()
            {
                AccessibleName = Text + ", " + value + (active ? ", filtro ativo" : "");
                AccessibleDefaultActionDescription = active ? "Limpar filtro" : "Filtrar por nível";
                if (IsHandleCreated) AccessibilityNotifyClients(AccessibleEvents.NameChange, -1);
                Invalidate();
            }

            protected override void OnPaint(PaintEventArgs e)
            {
                var g = e.Graphics;
                // O WinForms pode reutilizar um buffer com desenhos de outros controles.
                // Recrie a superfície da legenda no mesmo ponto do gradiente do painel.
                var bounds = Parent == null ? ClientRectangle : Parent.ClientRectangle;
                if (bounds.Width < 1 || bounds.Height < 1) return;
                if (Parent != null) bounds.Offset(-Left, -Top);
                using (var background = Surface(bounds)) g.FillRectangle(background, ClientRectangle);
                g.SmoothingMode = SmoothingMode.AntiAlias;
                int unit = Math.Max(1, (int)Math.Round(4 * g.DpiX / 96f));
                bool focused = Enabled && Focused && ShowFocusCues;
                float stroke = focused ? unit / 2f : 1;
                using (var shape = Theme.RoundedRectangle(ClientRectangle, 2 * unit, stroke))
                {
                    if (active || (hovered && Enabled))
                    {
                        int opacity = active ? 36 : 20;
                        if (hovered && Capture && MouseButtons == MouseButtons.Left) opacity += 16;
                        using (var fill = new SolidBrush(Color.FromArgb(opacity, color))) g.FillPath(fill, shape);
                    }
                    if (focused)
                        using (var edge = new Pen(Theme.Ink, stroke)) g.DrawPath(edge, shape);
                }
                if (active)
                    TextRenderer.DrawText(g, "\uE73E", Theme.Symbol, new Rectangle(2 * unit, 0, 4 * unit, Height),
                        color, Center | TextFormatFlags.PreserveGraphicsClipping);
                else
                    using (var dot = new SolidBrush(Enabled ? color : Theme.ControlEdge))
                        g.FillEllipse(dot, 3 * unit, Height / 2 - unit, 2 * unit, 2 * unit);
                var left = (Center & ~TextFormatFlags.HorizontalCenter) | TextFormatFlags.PreserveGraphicsClipping;
                int countWidth = TextRenderer.MeasureText(g, value, Font, Size.Empty, left).Width;
                int right = Width - 3 * unit;
                var count = new Rectangle(right - countWidth, 0, countWidth, Height);
                var label = new Rectangle(8 * unit, 0, Math.Max(0, count.Left - 10 * unit), Height);
                TextRenderer.DrawText(g, Text, Font, label, Enabled ? Theme.Ink : Theme.Muted, left | TextFormatFlags.EndEllipsis);
                TextRenderer.DrawText(g, value, Font, count, Enabled ? color : Theme.Muted, left | TextFormatFlags.Right);
            }
        }
    }
}

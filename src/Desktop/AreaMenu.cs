using System;
using System.Collections.Generic;
using System.Drawing;
using System.Windows.Forms;

namespace DevShield
{
    // O mecanismo preserva a origem de cada pacote. A navegação agrupa por função.
    internal sealed class AreaMenu : ListBox
    {
        private readonly int[] counts = new int[Enum.GetValues(typeof(Protection)).Length];
        private static readonly Protection[] Sections = {
            Protection.Overview, Protection.Dependencies, Protection.Typos, Protection.Scripts,
            Protection.Credentials, Protection.Agents, Protection.Git, Protection.Extensions,
            Protection.Docker
        };
        private static readonly string[] Icons = {
            "\uE80F", "\uE74C", "\uE721", "\uE756", "\uE8D7", "\uE945",
            "\uE8AB", "\uE74E", "\uE7B8"
        };
        private readonly Font strong = Theme.Face(10.5f, true);
        private readonly Font counter = Theme.Face(9.5f, true);
        private int hover = -1;

        public AreaMenu()
        {
            AccessibleName = "Áreas de proteção";
            DrawMode = DrawMode.OwnerDrawFixed;
            IntegralHeight = false;
            BorderStyle = BorderStyle.None;
            BackColor = Theme.Paper;
            ForeColor = Theme.Body;
            Font = Theme.Face(10.5f, false);
            Items.AddRange(new object[] {
                "Visão geral", "Dependências",
                "Nomes parecidos", "Scripts externos", "Credenciais", "Agentes de IA e MCP",
                "Git", "Extensões VS Code", "Docker"
            });
            SelectedIndex = 0;
            Cursor = Cursors.Hand;
        }

        public Protection Active { get { return Sections[Math.Max(0, SelectedIndex)]; } }

        public int CountFor(Protection area) { return counts[(int)area]; }

        public static int FileCount(Protection area, ScanResult result)
        {
            if (area == Protection.Overview) return result.FileCount;
            if (area == Protection.Dependencies)
                return result.Covered(area) + result.Covered(Protection.Composer) + result.Covered(Protection.Ecosystems);
            return result.Covered(area);
        }

        internal Protection AreaAt(int index) { return Sections[index]; }

        private static Protection Section(Protection area)
        {
            return area == Protection.Composer || area == Protection.Ecosystems ? Protection.Dependencies : area;
        }

        public static bool Includes(Protection area, Alert alert)
        {
            return area == Protection.Overview || area == Section(alert.Issue.Area)
                || (area == Protection.Git && IsWorkflowCredential(alert));
        }

        private static bool IsWorkflowCredential(Alert alert)
        {
            return alert.Issue.Area == Protection.Credentials && WorkflowRules.IsWorkflow(alert.RelativePath);
        }

        public void UpdateCounts(List<Alert> alerts)
        {
            Array.Clear(counts, 0, counts.Length);
            if (alerts != null)
            {
                foreach (var alert in alerts)
                {
                    counts[(int)Section(alert.Issue.Area)]++;
                    if (IsWorkflowCredential(alert)) counts[(int)Protection.Git]++;
                }
                counts[(int)Protection.Overview] = alerts.Count;
            }
            Invalidate();
        }

        protected override void OnResize(EventArgs e)
        {
            base.OnResize(e);
            if (Items.Count == 0) return;
            ItemHeight = Math.Max(Font.Height + 7, Math.Min(Font.Height * 5 / 2, ClientSize.Height / Items.Count));
        }

        protected override void OnMouseMove(MouseEventArgs e)
        {
            base.OnMouseMove(e);
            SetHover(IndexFromPoint(e.Location));
        }

        protected override void OnMouseLeave(EventArgs e)
        {
            base.OnMouseLeave(e);
            SetHover(-1);
        }

        private void SetHover(int index)
        {
            if (hover == index) return;
            if (hover >= 0) Invalidate(GetItemRectangle(hover));
            hover = index;
            if (hover >= 0) Invalidate(GetItemRectangle(hover));
        }

        protected override void OnDrawItem(DrawItemEventArgs e)
        {
            if (e.Index < 0) return;
            bool active = (e.State & DrawItemState.Selected) != 0;
            var rect = e.Bounds;
            var g = e.Graphics;
            int unit = Math.Max(1, (int)Math.Round(4 * g.DpiX / 96f));
            using (var brush = new SolidBrush(BackColor)) g.FillRectangle(brush, rect);
            if (active || hover == e.Index)
            {
                g.SmoothingMode = System.Drawing.Drawing2D.SmoothingMode.AntiAlias;
                var inset = Rectangle.Inflate(rect, -unit * 2, -1);
                using (var shape = Theme.RoundedRectangle(inset, 1.7f * unit, 1))
                using (var brush = new SolidBrush(active ? Theme.Selected : Theme.Raised))
                {
                    g.FillPath(brush, shape);
                    if (active && Focused && ShowFocusCues)
                        using (var outline = new Pen(Theme.Accent)) g.DrawPath(outline, shape);
                }
                if (active)
                    using (var marker = new SolidBrush(Theme.Accent))
                        g.FillRectangle(marker, 3 * unit, rect.Top + rect.Height / 4, unit, rect.Height / 2);
            }
            const TextFormatFlags flags = TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine |
                TextFormatFlags.NoPadding | TextFormatFlags.EndEllipsis;
            Color fg = active || hover == e.Index ? Theme.Ink : ForeColor;
            var glyph = new Rectangle(unit * 5, rect.Top, unit * 6, rect.Height);
            TextRenderer.DrawText(g, Icons[e.Index], Theme.Symbol, glyph, active ? Theme.Accent : Theme.Muted,
                flags | TextFormatFlags.HorizontalCenter);
            int total = CountFor(Sections[e.Index]);
            int right = rect.Right - unit * 4;
            if (total > 0)
            {
                var number = total > 999 ? "999+" : total.ToString();
                var numberFlags = flags & ~TextFormatFlags.EndEllipsis;
                int width = Math.Max(7 * unit, TextRenderer.MeasureText(g, number, counter, Size.Empty, numberFlags).Width + 3 * unit);
                int height = Math.Min(6 * unit, rect.Height - unit);
                var badge = new Rectangle(right - width, rect.Top + (rect.Height - height) / 2, width, height);
                g.SmoothingMode = System.Drawing.Drawing2D.SmoothingMode.AntiAlias;
                using (var shape = Theme.RoundedRectangle(badge, 1.5f * unit, 1))
                using (var fill = new SolidBrush(active ? Theme.Accent : Theme.Line))
                    g.FillPath(fill, shape);
                TextRenderer.DrawText(g, number, counter, badge, active ? Theme.Canvas : Theme.Body,
                    numberFlags | TextFormatFlags.HorizontalCenter);
                right = badge.Left - unit;
            }
            var label = Rectangle.FromLTRB(unit * 12, rect.Top, right, rect.Bottom);
            TextRenderer.DrawText(g, Items[e.Index].ToString(), active ? strong : Font, label, fg, flags);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing) { strong.Dispose(); counter.Dispose(); }
            base.Dispose(disposing);
        }
    }

    internal static class AreaGuide
    {
        public static string Action(Protection area)
        {
            switch (area)
            {
                case Protection.Extensions: return "Ajustar cobertura";
                case Protection.Git: return "Antes do commit";
                default: return "";
            }
        }

        public static string Explain(Protection area, ScanResult scan)
        {
            switch (area)
            {
                case Protection.Dependencies: return "Pacotes, scripts de instalação e, se ativadas em Fontes e ajustes, CVEs de Node.js, Python, PHP, .NET, Go e Rust.";
                case Protection.Typos: return "Compara nomes com uma seleção de pacotes populares. Confira a grafia e o autor.";
                case Protection.Scripts: return "Examina arquivos locais citados nos comandos de instalação, sem executá-los.";
                case Protection.Credentials: return "Procura possíveis chaves e senhas no código e nas configurações. Arquivos .env ficam de fora.";
                case Protection.Agents: return "Instruções de agentes, skills, tarefas e servidores MCP que merecem revisão antes de abrir o projeto.";
                case Protection.Git: return "Workflows do GitHub Actions, segredos, arquivos .env, hooks e mudanças nos remotos.";
                case Protection.Extensions: return "Recomendações e ativação de extensões. " + (scan == null ? "A leitura fora do projeto é opcional." : scan.ExtensionsStatus + ".");
                case Protection.Docker: return "Dockerfile e Compose com privilégios, portas, volumes e comandos que merecem revisão.";
                default: return "Todos os alertas da pasta monitorada, em ordem de prioridade.";
            }
        }
    }
}

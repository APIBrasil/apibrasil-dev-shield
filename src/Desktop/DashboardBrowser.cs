using System;
using System.Drawing;
using System.Windows.Forms;

namespace DevShield
{
    internal sealed partial class Dashboard
    {
        internal readonly Button Investigate;
        internal string[] Exclusions { get; set; }
        private readonly AlertBrowser browser = new AlertBrowser();
        private readonly ShieldMenu browserMenu = new ShieldMenu();
        private TextBox alertSearch;
        private ActionButton browse;

        private void SetupBrowser()
        {
            alertSearch = ActivitySearch.Place(content, 0, 1, 201,
                "Buscar alertas por projeto, arquivo, motivo, CVE ou pacote", tips, () => Rows.Focus());
            alertSearch.TextChanged += (s,e) => {
                var query = alertSearch.Text.Trim();
                if (browser.Text == query) return;
                browser.Text = query;
                RefreshRows();
            };
            browse = (ActionButton)Theme.ButtonAt(content, "Filtros", 209, 1, 111, glyph: "\uE71C");
            browse.Click += (s,e) => FilterOptions().Show(browse, 0, browse.Height);
        }

        private void ArrangeBrowser()
        {
            if (filter == null || Rows == null) return;
            bool ready = current != null;
            int gap = Math.Max(6, Investigate.Width / 11);
            int boundary = Repair.Visible ? Repair.Left : AreaAction.Left;
            Investigate.Left = boundary - gap - Investigate.Width;
            bool fits = Investigate.Left - heading.Left > TextRenderer.MeasureText(heading.Text, heading.Font).Width + gap;
            Investigate.Visible = ready && !ShowingCoverage && fits;
            heading.Width = Math.Max(1, (ready && !ShowingCoverage && fits ? Investigate.Left : boundary) - heading.Left - gap);
            Investigate.Enabled = ready && (Rows.SelectedIndices.Count > 0 ||
                (current.Packages != null && current.Packages.Length > 0));
            browse.Visible = alertSearch.Parent.Visible = ready;
            bool overview = Areas.Active == Protection.Overview;
            int right = overview && ready && Overview.Cves > 0 ? cveFilter.Left : filter.Left;
            count.Visible = ready && right - count.Left >= count.Width;
            totals.Visible = ready && !overview && totals.Width >= 174;
            browse.Primary = browser.Source.Length != 0 || browser.Group.Length != 0 || browser.OnlyNew;
            string info = (browser.Source.Length == 0 ? "Todas as origens" : browser.Source) +
                (browser.Group.Length == 0 ? "" : " · " + browser.Group) + (browser.OnlyNew ? " · Novos" : "");
            browse.AccessibleDescription = info;
            tips.SetToolTip(browse, info + "\nAgrupar, comparar ou desfazer limpeza");
        }

        private void ResetBrowser()
        {
            browser.Reset();
            alertSearch.Clear();
        }

        private bool BrowserShortcut(Keys key)
        {
            if (current == null) return false;
            if (key == (Keys.Control | Keys.F))
            {
                if (ShowingCoverage) ToggleCoverage();
                alertSearch.Focus();
                alertSearch.SelectAll();
            }
            else if (key == (Keys.Control | Keys.Z) && CanUndo && !alertSearch.Focused) UndoClear();
            else if (key == (Keys.Control | Keys.I) && Investigate.Enabled) RunInvestigation();
            else return false;
            return true;
        }

        internal event Action InvestigationRequested;
        private void RunInvestigation()
        {
            if (InvestigationRequested != null) InvestigationRequested();
        }

        private ToolStripMenuItem Option(string title, Action callback, bool enabled = true, bool selected = false)
        {
            var item = new ToolStripMenuItem(title) { Enabled = enabled, Checked = selected };
            item.Click += (s,e) => callback();
            browserMenu.Items.Add(item);
            return item;
        }

        internal ShieldMenu FilterOptions()
        {
            while (browserMenu.Items.Count > 0) browserMenu.Items[0].Dispose();
            Option("Limpar filtros", ClearFilters, browser.Active || onlyCves || filter.SelectedIndex != 0)
                .ShortcutKeyDisplayString = "Esc";
            var origins = Option("Origem", () => {});
            origins.DropDown = new ShieldMenu();
            foreach (var origin in AlertBrowser.Origins)
            {
                string choice = origin;
                var item = new ToolStripMenuItem(choice.Length > 0 ? choice : "Todas as origens");
                item.Checked = browser.Source == choice;
                item.Click += (s,e) => { browser.Source = choice; RefreshRows(); };
                origins.DropDownItems.Add(item);
            }
            Option("Somente novos", () => { browser.OnlyNew = !browser.OnlyNew; RefreshRows(); },
                browser.IsNew != null, browser.OnlyNew);
            browserMenu.Items.Add(new ToolStripSeparator());
            bool canGroup = browser.Group.Length == 0 && visibleAlerts.Count > 0;
            Option("Agrupar por projeto…", () => PickGroup(true), canGroup);
            Option("Agrupar por vulnerabilidade…", () => PickGroup(false), canGroup);
            if (browser.Group.Length > 0) Option("Sair do grupo", () => { browser.Group = ""; RefreshRows(); });
            browserMenu.Items.Add(new ToolStripSeparator());
            Option("Investigar…", RunInvestigation, Investigate.Enabled).ShortcutKeyDisplayString = "Ctrl+I";
            AddTriageOptions();
            Option("Desfazer limpeza", UndoClear, CanUndo).ShortcutKeyDisplayString = "Ctrl+Z";
            return browserMenu;
        }

        private void PickGroup(bool project)
        {
            var snapshot = current;
            var groups = browser.Groups(snapshot, visibleAlerts, project);
            string group = PanelChoices.Pick(this, project ? "Projetos" : "Vulnerabilidades e pacotes",
                "Selecione um grupo para ver as ocorrências nos arquivos. Esc no painel limpa os filtros.",
                groups, "Ver ocorrências");
            if (group == null || snapshot != current) return;
            SelectGroup(project, group);
        }

        internal void SelectGroup(bool project, string group)
        {
            browser.Group = group;
            browser.ByProject = project;
            RefreshRows();
            Rows.Focus();
        }

        private void SetupSourceDetails(Panel footer)
        {
            lastScan.Width -= 140;
            var button = Theme.ButtonAt(footer, "Cobertura", 1052, 3, 124, glyph: "\uE946");
            button.Height = 27;
            button.Anchor = RightTop;
            button.AccessibleName = "Detalhes de cobertura, fontes e exclusões";
            button.Click += (s,e) => {
                string excluded = Exclusions == null || Exclusions.Length == 0 ? "Nenhuma" : String.Join("\r\n", Exclusions);
                string body = lastScan.Text + "\r\n" + sources.Text + (transfer.Text.Length > 0 ? "\r\n" + transfer.Text : "") +
                    (usingPrevious ? "\r\nParte dos dados vem da leitura anterior." : "") +
                    (current == null ? "" : "\r\n" + current.ExtensionsStatus + "\r\n" + current.TrustStatus) +
                    "\r\n\r\nPastas excluídas nas preferências\r\n" + excluded;
                using (var dialog = new DetailDialog("Cobertura", "Fontes, leituras e exclusões", activeRoot, body, ""))
                    dialog.ShowDialog(this);
            };
        }
    }
}

using System;
using System.Drawing;
using System.Windows.Forms;

namespace DevShield
{
    internal sealed partial class Dashboard : Form
    {
        private const AnchorStyles RightTop = AnchorStyles.Right | AnchorStyles.Top;
        private const AnchorStyles Wide = RightTop | AnchorStyles.Left;
        private const AnchorStyles AcrossBottom = AnchorStyles.Bottom | AnchorStyles.Right | AnchorStyles.Left;
        public readonly Button Choose, Pause, Rescan, Scan, Options, AreaAction, Repair;
        internal readonly Button UpdateApp;
        public readonly AreaMenu Areas;
        private readonly Label heading, summary;
        public ScanResult Current { get { return current; } }
        public Alert Selection { get { var row = SelectedRow; return row == null ? null : (Alert)row.Tag; } }
        public readonly ListView Rows;
        private int columnsWidth;
        private readonly Panel tableHeader;
        private readonly Label status, folder, totals, lastScan, sources, count, detail, location;
        private readonly DashboardNotice empty;
        private readonly SeverityFilter filter;
        private readonly Panel content;
        private readonly Button clearAlerts, details;
        private readonly Button coverageToggle;
        private readonly CoveragePanel coverage;
        private readonly ActionButton cveFilter;
        private bool onlyCves;
        private bool scanning;
        private bool showLive;
        private bool preview;
        private ScanProgressSnapshot lastProgress;
        private string notice;
        internal readonly OverviewPanel Overview;
        internal readonly RecentActivity Activity;
        internal SeverityFilter Level { get { return filter; } }
        internal bool ShowingCoverage { get; private set; }
        private readonly ToolTip tips = new ToolTip { AutoPopDelay = 12000 };
        private ScanResult current;
        private bool usingPrevious;
        internal bool UsingPrevious { get { return usingPrevious; } }
        private string savedReading;

        internal readonly ActivityJournal Journal = new ActivityJournal();
        internal readonly LogPanel Logs;
        private readonly Panel alerts;
        private readonly SectionButton alertTab, logTab, historyTab;
        internal readonly HistoryPanel History;
        internal HistoryStore HistoryStore { get; set; }
        private string activeRoot = "";
        private readonly Label transfer;
        public bool LogsOpen { get { return logTab.Selected; } }

        public Dashboard()
        {
            SuspendLayout();
            Theme.Setup(this, "APIBrasil Dev Shield", 1200, 760);
            MinimumSize = new Size(1048, 704);
            Theme.FitToWorkingArea(this);
            var header = Theme.Place(this, new BrandBar("Dev Shield"), 0, 0, 1200, 68);
            header.Anchor = Wide;
            alertTab = Theme.Place(header, new SectionButton("Painel", "\uE8A9"), 328, 0, 94, 68);
            logTab = Theme.Place(header, new SectionButton("Logs ao vivo", "\uE9D9"), 426, 0, 134, 68);
            historyTab = Theme.Place(header, new SectionButton("Histórico", "\uE81C"), 564, 0, 119, 68);
            alertTab.Click += (s,e) => OpenAlerts();
            logTab.Click += (s,e) => OpenLogs();
            historyTab.Click += (s,e) => OpenHistory();
            tips.SetToolTip(alertTab, "Painel de alertas (Ctrl+1)");
            tips.SetToolTip(logTab, "Logs ao vivo (Ctrl+L)");
            tips.SetToolTip(historyTab, "Histórico de verificações (Ctrl+H)");
            Options = Theme.ButtonAt(header, "Fontes e ajustes", 1000, 14, 176, glyph: "\uE713");
            UpdateApp = Theme.ButtonAt(header, "Atualizar", 866, 14, 122, glyph: "\uE896");
            header.ClientSizeChanged += (s,e) => ArrangeHeader(header);
            UpdateApp.Visible = !WindowsPackage.Current.HasIdentity;
            UpdateApp.AccessibleDescription = "Versão " + typeof(Program).Assembly.GetName().Version.ToString(3) +
                ". Baixar a versão mais recente do GitHub, instalar e reabrir o Dev Shield.";
            tips.SetToolTip(UpdateApp, UpdateApp.AccessibleDescription);

            var bar = Theme.Place(this, new Panel { BackColor = Theme.Paper }, 0, 68, 1200, 74);
            bar.Anchor = Wide;
            bar.Paint += DrawFolder;
            Theme.TextAt(bar, "Pasta monitorada", 77, 8, 130, 26, 10, Theme.Muted);
            folder = Theme.Place(bar, new FolderPath(), 76, 34, 400, 32);
            status = Theme.Place(bar, new MonitorStatus(), 211, 8, 156, 26);
            Choose = Theme.ButtonAt(bar, "Escolher pasta", 602, 17, 156);
            Pause = Theme.ButtonAt(bar, "Pausar", 768, 17, 116);
            Rescan = Theme.ButtonAt(bar, "Verificar agora", 894, 17, 142, glyph: "\uE72C");
            Scan = Theme.ButtonAt(bar, "Escanear", 1046, 17, 130, true, "\uE721");
            tips.SetToolTip(Choose, "Escolha a pasta que o Dev Shield vai acompanhar.");
            tips.SetToolTip(Rescan, "Verificar novamente a pasta monitorada.");
            tips.SetToolTip(Scan, "Escaneia uma pasta, uma unidade ou o PC completo.");
            Choose.Anchor = Pause.Anchor = Rescan.Anchor = Scan.Anchor = RightTop;
            Choose.LocationChanged += (s,e) => ArrangeFolder();
            var boundary = Theme.Place(bar, new Panel { BackColor = Theme.Line }, 0, 73, 1200, 1);
            boundary.Anchor = Wide;

            alerts = Theme.Place(this, new Panel { BackColor = Theme.Canvas }, 0, 142, 1200, 558);
            alerts.Anchor = Wide | AnchorStyles.Bottom;
            var sidebar = Theme.Place(alerts, new Panel { BackColor = Theme.Paper }, 0, 0, 248, alerts.Height);
            sidebar.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Bottom;
            Theme.TextAt(sidebar, "Áreas de proteção", 21, 10, 207, 32, 11, Theme.Muted, true);
            Areas = Theme.Place(sidebar, new AreaMenu(), 0, 46, sidebar.Width - 1, sidebar.Height - 54);
            Areas.Anchor = Wide | AnchorStyles.Bottom;
            Theme.Place(sidebar, new Panel { BackColor = Theme.Line }, sidebar.Width - 1, 0, 1, sidebar.Height).Anchor =
                RightTop | AnchorStyles.Bottom;

            int panelLeft = sidebar.Right + 24;
            int panelWidth = alerts.Width - panelLeft - 24;
            heading = Theme.TextAt(alerts, Areas.Text, panelLeft - 2, 9, 468, 46, 17, Theme.Ink, true);
            heading.Anchor = Wide;
            AreaAction = Theme.ButtonAt(alerts, "", 976, 12, 200);
            Repair = Theme.ButtonAt(alerts, "Reparar .gitignore", 754, 12, 208, true, "\uE90F");
            Repair.Anchor = RightTop;
            Repair.Visible = false;
            coverageToggle = Theme.ButtonAt(alerts, "Cobertura por área", 990, 12, 186, glyph: "\uE8FD");
            coverageToggle.Click += (s,e) => ToggleCoverage();
            AreaAction.Anchor = coverageToggle.Anchor = RightTop;
            Investigate = Theme.ButtonAt(alerts, "Investigar", 828, 12, 136, glyph: "\uE721");
            Investigate.Anchor = RightTop;
            Investigate.Click += (s,e) => RunInvestigation();
            tips.SetToolTip(Investigate, "Investigar o alerta ou consultar um pacote (Ctrl+I)");
            summary = Theme.TextAt(alerts, "", panelLeft - 2, 56, panelWidth, 44, 10.5f, Theme.Body);
            summary.Anchor = Wide;
            summary.TextAlign = ContentAlignment.TopLeft;
            Overview = Theme.Place(alerts, new OverviewPanel(), panelLeft, 56, panelWidth, 130);
            Overview.Anchor = Wide;
            coverage = Theme.Place(alerts, new CoveragePanel(Areas), panelLeft, 198, panelWidth, 348);
            coverage.Anchor = Wide | AnchorStyles.Bottom;
            coverage.Visible = false;
            content = Theme.Place(alerts, new Panel { BackColor = Theme.Canvas }, panelLeft, 168, panelWidth, 372);
            content.Anchor = Wide | AnchorStyles.Bottom;
            SetupBrowser();
            count = Theme.TextAt(content, "Alertas", 330, 1, 151, 40, 11, Theme.Ink, true);
            cveFilter = (ActionButton)Theme.ButtonAt(content, "Só CVEs", panelWidth - 338, 3, 150);
            cveFilter.Height = 35;
            tips.SetToolTip(cveFilter, "Filtra a lista por CVEs. Clique novamente para ver os outros alertas.");
            cveFilter.Anchor = RightTop;
            cveFilter.Click += (s,e) => { onlyCves = !onlyCves; RefreshRows(); };
            totals = Theme.TextAt(content, "", 480, 1, panelWidth - 668, 40, 10, Theme.Muted);
            totals.Anchor = Wide;
            filter = Theme.Place(content, new SeverityFilter(), panelWidth - 178, 3, 178, 35);
            tips.SetToolTip(filter, "Filtrar por nível. Pressione Esc para limpar os filtros.");
            filter.Anchor = RightTop;
            Overview.Levels.Picked += level => {
                if (ShowingCoverage) ShowingCoverage = false;
                filter.SelectedIndex = filter.SelectedIndex == level ? 0 : level;
            };
            filter.SelectedIndexChanged += (s,e) => RefreshRows();

            tableHeader = Theme.Place(content, new Panel { BackColor = Theme.Raised, Font = Theme.Face(10, true) },
                0, 45, panelWidth, 32);
            tableHeader.Anchor = Wide;
            Rows = Theme.Place(content, new BufferedListView {
                View = View.Details, HideSelection = false, FullRowSelect = true, MultiSelect = false,
                HeaderStyle = ColumnHeaderStyle.None, AccessibleName = "Alertas da área selecionada",
                Font = Theme.Face(10.5f, false), BorderStyle = BorderStyle.None, ShowItemToolTips = true,
                BackColor = Theme.Paper, ForeColor = Theme.Ink, OwnerDraw = true,
                SmallImageList = new ImageList { ImageSize = new Size(1, 35) }
            }, 0, 77, panelWidth, 211);
            Rows.Anchor = Wide | AnchorStyles.Bottom;
            Rows.Columns.Add("Nível", 90);
            Rows.Columns.Add("Motivo", 300);
            Rows.Columns.Add("Pacote", 216);
            Rows.Columns.Add("Arquivo no projeto", 275);
            tableHeader.Paint += (s,e) => AlertTable.DrawHeader(e.Graphics, Rows, tableHeader);
            Rows.DrawSubItem += (s,e) => AlertTable.DrawRow(e, Rows, tableHeader.Font, hoveredAlert);
            Rows.RetrieveVirtualItem += (s,e) => e.Item = VirtualAlertRow(e.ItemIndex);
            Rows.SearchForVirtualItem += FindAlertLevel;
            Rows.VisibleChanged += (s,e) => {
                // Quando o programa inicia na bandeja, a lista virtual só recebe a seleção ao aparecer.
                if (!bindingAlerts && Rows.Visible && Rows.VirtualMode && Rows.VirtualListSize > 0 &&
                    Rows.SelectedIndices.Count == 0)
                    Rows.Items[0].Selected = true;
            };
            // O ListView ainda está ajustando a rolagem em SizeChanged. Espere o layout do painel terminar.
            content.SizeChanged += (s,e) => { ResizeColumns(); ArrangeBrowser(); };
            Rows.SelectedIndexChanged += (s,e) => { if (!bindingAlerts) ShowSelected(); };
            clearAlerts = Theme.ButtonAt(content, "Limpar", panelWidth - 476, 332, 104, glyph: "\uE75C");
            clearAlerts.Anchor = AnchorStyles.Bottom | AnchorStyles.Right;
            clearAlerts.Height = 34;
            clearAlerts.AccessibleDescription = "Inclui alertas fora dos filtros. Preserva os arquivos e o histórico.";
            clearAlerts.Click += (s,e) => ClearArea();
            details = Theme.ButtonAt(content, "Ver detalhes", panelWidth - 362, 332, 140, glyph: "\uE946");
            details.Anchor = AnchorStyles.Bottom | AnchorStyles.Right;
            details.Height = 34;
            details.Visible = false;
            details.Click += (s,e) => ShowFullDetail();
            tips.SetToolTip(details, "Ver o alerta completo (Enter na lista)");
            ConfigurePackageLinks();
            SetupTriageMenu();

            detail = Theme.TextAt(content, "", 14, 291, panelWidth - 20, 41, 10.5f, Theme.Ink);
            location = Theme.Place(content, new FolderPath { Font = Theme.Face(10, false), ForeColor = Theme.Muted,
                AccessibleName = "Arquivo do alerta" }, 14, 337, clearAlerts.Left - 26, 24);
            content.Paint += DrawDetailGuide;
            detail.Anchor = location.Anchor = AcrossBottom;
            empty = Theme.Place(content, new DashboardNotice(), 0, 51, panelWidth, 308);
            empty.Anchor = Wide | AnchorStyles.Bottom;
            empty.Action.Click += (s,e) => {
                if (current == null) Choose.PerformClick();
                else if (CanUndo && Areas.CountFor(Areas.Active) == 0) UndoClear();
                else ClearFilters();
            };
            Activity = Theme.Place(content, new RecentActivity(), 0, 0, panelWidth, 359);
            Activity.Anchor = Wide | AnchorStyles.Bottom;
            Activity.ShowLogs.Click += (s,e) => OpenLogs();

            Logs = Theme.Place(this, new LogPanel(Journal), 24, 160, 1152, 528);
            Logs.Anchor = Wide | AnchorStyles.Bottom;
            History = Theme.Place(this, new HistoryPanel(), 24, 160, 1152, 528);
            History.Anchor = Wide | AnchorStyles.Bottom;
            var footer = Theme.Place(this, new Panel { BackColor = Theme.Paper }, 0, 700, 1200, 60);
            footer.Anchor = AcrossBottom;
            Theme.Place(footer, new Panel { BackColor = Theme.Line }, 0, 0, 1200, 1).Anchor = Wide;
            lastScan = Theme.TextAt(footer, "", 46, 6, 1132, 24, 10, Theme.Ink);
            sources = Theme.TextAt(footer, "OSV desativado   ·   Sem listas locais", 46, 30, 1132, 24, 9.5f, Theme.Muted);
            footer.Paint += (s,e) => {
                var icon = new Rectangle(lastScan.Left - lastScan.Height, lastScan.Top, lastScan.Height, lastScan.Height);
                var flags = TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine | TextFormatFlags.NoPadding;
                TextRenderer.DrawText(e.Graphics, "\uE81C", Theme.Symbol, icon, Theme.Muted, flags);
                icon.Y = sources.Top;
                TextRenderer.DrawText(e.Graphics, "\uE774", Theme.Symbol, icon, Theme.Muted, flags);
            };
            transfer = Theme.TextAt(footer, "", 668, 30, 508, 24, 9.5f, Theme.Sky);
            transfer.TextAlign = ContentAlignment.MiddleRight;
            transfer.Anchor = RightTop;
            transfer.Visible = false;
            SetupSourceDetails(footer);
            lastScan.Anchor = sources.Anchor = Wide;
            Areas.SelectedIndexChanged += (s,e) => {
                ShowingCoverage = false;
                browser.Group = "";
                onlyCves = false;
                if (filter.SelectedIndex != 0) filter.SelectedIndex = 0;
                else RefreshRows();
            };
            OpenAlerts();
            lastScan.Text = "Nenhuma verificação nesta sessão";
            SetMonitor("", "Aguardando pasta", false, false);
            RefreshRows();
            ResumeLayout(true);
            ArrangeHeader(header);
        }

        // O Windows pode limitar a área útil a menos que a largura mínima da janela.
        private void ArrangeHeader(BrandBar header)
        {
            double scale = header.ClientSize.Height / 68.0;
            int gap = (int)Math.Round(12 * scale);
            int right = header.ClientSize.Width - 2 * gap;
            int available = Math.Max(0, right - historyTab.Right - 2 * gap);
            int actions = Math.Min(available, (int)Math.Round(298 * scale));
            int optionsWidth = WindowsPackage.Current.HasIdentity ? (int)Math.Round(176 * scale) :
                (int)Math.Round(actions * 176.0 / 298);
            Options.SetBounds(right - optionsWidth, Options.Top, optionsWidth, Options.Height);
            UpdateApp.SetBounds(right - actions - gap, UpdateApp.Top, Math.Max(0, actions - optionsWidth), UpdateApp.Height);
        }

        private void ArrangeFolder()
        {
            status.Width = TextRenderer.MeasureText(status.Text, status.Font).Width + status.Height;
            folder.Width = Math.Max(0, Choose.Left - folder.Left - folder.Height / 2);
        }

        private static void DrawFolder(object sender, PaintEventArgs e)
        {
            var g = e.Graphics;
            float scale = g.DpiX / 96f;
            g.ScaleTransform(scale, scale);
            g.SmoothingMode = System.Drawing.Drawing2D.SmoothingMode.AntiAlias;
            using (var tile = Theme.RoundedRectangle(new Rectangle(22, 14, 46, 46), 10, 1))
            using (var fill = new SolidBrush(Theme.Selected))
                g.FillPath(fill, tile);
            Theme.DrawFolderIcon(g, new Rectangle(32, 24, 26, 26), Theme.Accent);
            g.ResetTransform();
        }

        public void SetTransfer(string text, bool failed)
        {
            transfer.Text = text;
            transfer.Visible = !String.IsNullOrEmpty(text);
            sources.Width = transfer.Visible ? transfer.Left - sources.Left - 8 : lastScan.Width;
            transfer.ForeColor = failed ? Theme.Amber : Theme.Sky;
            tips.SetToolTip(transfer, text);
        }

        public void OpenAlerts()
        {
            SelectSection(alertTab);
        }

        internal void OpenNotification()
        {
            OpenAlerts();
            bool filtered = onlyCves || browser.Active;
            ResetBrowser();
            onlyCves = false;
            if (Areas.SelectedIndex != 0) Areas.SelectedIndex = 0;
            else if (filter.SelectedIndex != 0) filter.SelectedIndex = 0;
            else if (filtered) RefreshRows();
            if (ShowingCoverage) ToggleCoverage();
        }

        public void OpenLogs()
        {
            SelectSection(logTab);
            Logs.RefreshEntries();
        }

        public void OpenHistory()
        {
            SelectSection(historyTab);
            History.Open(HistoryStore, activeRoot);
        }

        private void SelectSection(SectionButton selected)
        {
            alerts.Visible = alertTab.Selected = selected == alertTab;
            Logs.Visible = logTab.Selected = selected == logTab;
            History.Visible = historyTab.Selected = selected == historyTab;
        }

        protected override bool ProcessCmdKey(ref Message msg, Keys keyData)
        {
            if (alerts.Visible && BrowserShortcut(keyData)) return true;
            if (keyData == (Keys.Control | Keys.L)) { OpenLogs(); Logs.Search.Focus(); return true; }
            if (keyData == (Keys.Control | Keys.H)) { OpenHistory(); return true; }
            if (keyData == (Keys.Control | Keys.D1)) { OpenAlerts(); return true; }
            if (keyData == (Keys.Control | Keys.F) && (Logs.Visible || History.Visible))
            {
                var search = Logs.Visible ? Logs.Search : History.Search;
                if (search.Focus()) search.SelectAll();
                return true;
            }
            if (keyData == Keys.Escape && alerts.Visible)
            {
                if (ShowingCoverage) ToggleCoverage();
                else if (onlyCves || filter.SelectedIndex > 0 || browser.Active) ClearFilters();
                else return base.ProcessCmdKey(ref msg, keyData);
                return true;
            }
            return base.ProcessCmdKey(ref msg, keyData);
        }

        private void ClearFilters()
        {
            ResetBrowser();
            onlyCves = false;
            if (filter.SelectedIndex != 0) filter.SelectedIndex = 0;
            else RefreshRows();
            Rows.Focus();
        }

        private void ResizeColumns()
        {
            if (Rows.Columns.Count < 4 || Rows.IsDisposed) return;
            int width = Math.Max(480, Rows.ClientSize.Width - 1);
            if (width == columnsWidth) return;
            columnsWidth = width;
            int level = Math.Max(88, Rows.Font.Height * 5);
            int remaining = width - level;
            int package = hasPackages ? remaining * 27 / 100 : 0;
            int reason = (remaining - package) * 53 / 100;
            Rows.BeginUpdate();
            Rows.Columns[0].Width = level;
            Rows.Columns[1].Width = reason;
            Rows.Columns[2].Width = package;
            Rows.Columns[3].Width = remaining - package - reason;
            Rows.EndUpdate();
            tableHeader.Invalidate();
        }

        public void SetMonitor(string root, string state, bool paused, bool busy)
        {
            activeRoot = root ?? "";
            scanning = busy;
            if (!busy) { showLive = false; preview = false; }
            var hasFolder = !String.IsNullOrEmpty(root);
            bool ready = hasFolder && !paused && !busy;
            Repair.Enabled = ready && current != null && !current.IsSaved;
            status.Text = state;
            status.ForeColor = paused ? Theme.Amber : !hasFolder ? Theme.Muted : busy ? Theme.Sky : Theme.Mint;
            folder.Text = hasFolder ? root : "Nenhuma pasta selecionada";
            ArrangeFolder();
            tips.SetToolTip(folder, root);
            Choose.Text = hasFolder ? "Trocar pasta" : "Escolher pasta";
            ((ActionButton)Choose).Glyph = hasFolder ? "\uE8AB" : Theme.FolderIcon;
            ((ActionButton)Scan).Primary = hasFolder && !paused;
            ((ActionButton)Pause).Primary = paused && hasFolder;
            ((ActionButton)Pause).Glyph = paused ? "\uE768" : "\uE769";
            Pause.Text = paused ? "Retomar" : "Pausar";
            tips.SetToolTip(Pause, paused ? "Retomar o monitoramento e conferir a pasta." : "Pausar o monitoramento da pasta.");
            Pause.Enabled = hasFolder;
            Rescan.Enabled = ready;
            Pause.AccessibleName = Pause.Text;
            Choose.AccessibleName = Choose.Text;
        }

        public void BeginFolder(HistoryRun saved = null)
        {
            ResetBrowser();
            ResetCleared();
            browser.ResetIndex();
            lastProgress = null;
            current = saved == null ? null : saved.Dashboard;
            browser.IsNew = null;
            usingPrevious = saved != null && saved.UsingPrevious;
            savedReading = saved == null ? null : "Leitura de " + saved.Started.ToString("dd/MM/yyyy HH:mm") +
                "   ·   " + saved.AlertCount.ToString("N0") + (saved.AlertCount == 1 ? " alerta" : " alertas") +
                (saved.Status == "Parcial" ? "   ·   Cobertura parcial" : "");
            notice = null;
            scanning = true;
            preview = false;
            showLive = true;
            Activity.Reset(Journal);
            ShowingCoverage = false;
            SetPanelAlerts(current == null ? null : current.Alerts);
            onlyCves = false;
            if (current == null && saved != null) Overview.LoadSummary(saved);
            ClearAlertRows();
            filter.SelectedIndex = 0;
            lastScan.Text = "Iniciando a leitura da pasta…";
            lastScan.ForeColor = Theme.Muted;
            RefreshRows();
        }

        internal void StartingScan(bool complete)
        {
            undoKeys = null;
            if (empty.Visible && empty.Action.Text == "Desfazer limpeza") RefreshRows();
            lastProgress = null;
            scanning = true;
            preview = false;
            notice = null;
            showLive = complete || current == null;
            if (savedReading != null) lastScan.Text = savedReading + "   ·   Conferindo alterações…";
            else if (current == null) RefreshRows();
            else if (showLive) lastScan.Text = "Nova leitura em andamento   ·   Exibindo a última verificação";
        }

        internal void ShowProgress(ScanProgressSnapshot state)
        {
            if (!scanning || (preview && !state.WaitingForNetwork) || notice != null || state.Files == 0) return;
            if (current == null && alertTab.Selected && Areas.Active == Protection.Overview)
                Activity.RefreshFrom(Journal, state.LastPath);
            if (lastProgress == state) return;
            lastProgress = state;
            if (current == null && savedReading == null) Overview.DuringScan(state);
            lastScan.Text = (savedReading != null ? savedReading + "   ·   Conferindo alterações" :
                showLive ? "Verificando a pasta" : "Verificando alterações") +
                "   ·   " + state.Files.ToString("N0") + (state.Files == 1 ? " arquivo lido" : " arquivos lidos") +
                "   ·   " + state.Timing +
                (state.Incomplete > 0 ? "   ·   " + state.Incomplete +
                    (state.Incomplete == 1 ? " leitura incompleta" : " leituras incompletas") : "") +
                (preview ? "   ·   Resultados locais" :
                current != null && savedReading == null ? "   ·   Resultados da leitura anterior" : "");
            tips.SetToolTip(lastScan, lastScan.Text);
        }

        public void Notice(string text)
        {
            notice = text;
            lastScan.Text = text;
            lastScan.ForeColor = Theme.Amber;
            if (current == null) { Overview.Levels.Waiting(false); RefreshRows(); }
        }

        internal void ToggleCoverage()
        {
            if (current == null || Areas.Active != Protection.Overview) return;
            ShowingCoverage = !ShowingCoverage;
            RefreshRows();
        }

        public void SetSources(string osv, string urls)
        {
            sources.Text = osv + "   ·   " + urls;
            tips.SetToolTip(sources, sources.Text);
        }

        public void Display(ScanResult result, string osv, string urls, DateTime time, bool previous = false,
            ScanProgressSnapshot finished = null)
        {
            if (!scanning || !preview) ResetCleared();
            browser.ResetIndex();
            savedReading = null;
            usingPrevious = previous;
            preview = true;
            notice = null;
            bool fromHistory = current != null && current.IsSaved;
            current = result;
            browser.IsNew = result.Comparison == null ? null : new Predicate<Alert>(result.Comparison.IsNew);
            if (browser.IsNew == null) browser.OnlyNew = false;
            SetPanelAlerts(result.Alerts);

            lastScan.Text = "Última leitura às " + time.ToString("HH:mm:ss") +
                "   ·   " + result.Unresolved.ToString("N0") +
                (result.Unresolved == 1 ? " referência sem versão exata" : " referências sem versão exata") +
                "   ·   " + result.Incomplete.ToString("N0") +
                (result.Incomplete == 1 ? " leitura incompleta" : " leituras incompletas");
            if (result.SourceFailed) lastScan.Text += "   ·   Fonte indisponível";
            if (decisions != null && decisions.Failed)
                lastScan.Text = "Falha ao abrir decisões locais. Alertas visíveis.   ·   " + lastScan.Text;
            if (result.Comparison != null) lastScan.Text += "   ·   " + result.Comparison.Summary;
            if (finished != null) lastScan.Text += "   ·   " + finished.Timing;
            tips.SetToolTip(lastScan, lastScan.Text);
            lastScan.ForeColor = result.Incomplete > 0 || result.SourceFailed ? Theme.Amber : Theme.Ink;
            SetSources(osv, urls);
            RefreshRows(fromHistory);
        }

        private void RefreshRows(bool fromHistory = false)
        {
            var area = Areas.Active;
            bool overview = area == Protection.Overview;
            heading.Text = Areas.Text;
            Overview.Visible = overview;
            summary.Visible = !overview;
            summary.Text = AreaGuide.Explain(area, current);
            tips.SetToolTip(summary, summary.Text);
            UpdateAction();
            coverageToggle.Visible = overview && current != null;
            coverageToggle.Text = coverageToggle.AccessibleName = ShowingCoverage ? "Voltar aos alertas" : "Cobertura por área";
            ((ActionButton)coverageToggle).Glyph = ShowingCoverage ? "\uE72B" : "\uE8FD";
            if (ShowingCoverage && current != null) coverage.UpdateData(current);
            coverage.Visible = ShowingCoverage;
            content.Visible = !ShowingCoverage;
            int top = overview ? coverage.Top - 4 : summary.Bottom + 2;
            content.SetBounds(content.Left, top, content.Width, alerts.ClientSize.Height - top - 6);
            bool hasAlerts = current != null && Areas.CountFor(area) > 0;
            Overview.Levels.SelectLevel(filter.SelectedIndex);
            bool canFilter = overview && current != null && Overview.Cves > 0;
            if (!canFilter) onlyCves = false;
            cveFilter.Visible = canFilter;
            cveFilter.Primary = onlyCves;
            cveFilter.Glyph = onlyCves ? "\uE73E" : "\uE71C";
            cveFilter.Text = "CVEs (" + Overview.Cves.ToString("N0") + ")";
            cveFilter.AccessibleName = onlyCves ? "Limpar filtro de CVEs" : "Filtrar CVEs, " + Overview.Cves;
            filter.Visible = hasAlerts;
            ArrangeBrowser();
            bool firstScan = current == null && notice == null && scanning && overview;
            Activity.Visible = firstScan;
            if (current == null || ShowingCoverage) clearAlerts.Visible = details.Visible = showLocation.Visible = Repair.Visible = false;
            if (firstScan)
            {
                tableHeader.Visible = Rows.Visible = detail.Visible = location.Visible = empty.Visible = false;
                return;
            }
            if (current == null)
            {
                if (notice != null) ShowEmpty("Verificação interrompida", notice);
                else if (scanning)
                    ShowEmpty("Verificando arquivos", "Os totais são atualizados durante a leitura. Acompanhe os detalhes em Logs ao vivo.");
                else ShowEmpty("Qual pasta você quer monitorar?",
                    "Escolha a pasta dos seus projetos. O Dev Shield acompanha as subpastas e avisa quando há algo para revisar.");
                return;
            }
            totals.Text = Totals(area);
            tips.SetToolTip(totals, totals.Text);
            int total = BindAlerts(area, fromHistory);
            count.Text = total == 1 ? "1 alerta" : total.ToString("N0") + " alertas";
            tips.SetToolTip(count, Totals(area));
            if (total == 0)
            {
                Repair.Visible = false;
                ArrangeBrowser();
                if (!hasAlerts && clearedKeys != null && current.Alerts.Exists(a => AreaMenu.Includes(area, a) && clearedKeys.Contains(a.Identity)))
                    ShowEmpty("Lista de alertas limpa", "Os problemas que persistirem voltarão na próxima verificação.", true);
                else if (!hasAlerts && panelAlerts != current.Alerts && current.Alerts.Exists(a => AreaMenu.Includes(area, a)))
                    ShowEmpty("Alertas ignorados", "Abra Filtros e consulte os alertas ignorados para reativá-los.", true);
                else if ((filter.SelectedIndex > 0 || browser.Active) && hasAlerts)
                    ShowEmpty("Nenhum alerta com esses filtros", "Altere a busca ou limpe os filtros para ver os demais alertas.");
                else if (current.IsSaved) ShowEmpty("Nenhum alerta na leitura salva", "Aguarde a conferência da pasta para ver o resultado atual.");
                else if (current.FileCount == 0) ShowEmpty("Nenhum arquivo compatível", "Confira a pasta selecionada e as permissões de leitura.");
                else if (area != Protection.Overview) ShowEmpty("Nenhum alerta nesta área", "Confira a cobertura e as leituras incompletas antes de prosseguir.");
                else ShowEmpty("Nenhum alerta nas verificações realizadas",
                    "Consulte a cobertura por área e confira no rodapé quais fontes estavam disponíveis.");
                return;
            }
            empty.Visible = false;
            clearAlerts.AccessibleName = overview ? "Limpar alertas de todas as áreas" : "Limpar alertas de " + Areas.Text;
            tips.SetToolTip(clearAlerts, clearAlerts.AccessibleName + ". " + clearAlerts.AccessibleDescription);
            clearAlerts.Visible = !ShowingCoverage;
            tableHeader.Visible = Rows.Visible = detail.Visible = location.Visible = true;
            ResizeColumns();
            ShowSelected();
        }

        private string Totals(Protection area)
        {
            if (area == Protection.Git) return "Workflows, configurações e regras de exclusão";
            if (area == Protection.Typos) return current.PackageCount.ToString("N0") + " versões identificadas";
            if (area == Protection.Overview)
                return String.Format("{0:N0} arquivos  ·  {1:N0} versões  ·  {2:N0} URLs",
                    current.FileCount, current.PackageCount, current.UrlCount);
            int n = AreaMenu.FileCount(area, current);
            return n == 1 ? "1 arquivo examinado" : n.ToString("N0") + " arquivos examinados";
        }

        private void UpdateAction()
        {
            string action = AreaGuide.Action(Areas.Active);
            AreaAction.Visible = action.Length > 0;
            AreaAction.Text = AreaAction.AccessibleName = action;
            ((ActionButton)AreaAction).Glyph = Areas.Active == Protection.Git ? "\uE8AB" : "\uE713";
        }

        private void ShowEmpty(string title, string instruction, bool cleared = false)
        {
            clearAlerts.Visible = details.Visible = showLocation.Visible = Repair.Visible = false;
            tableHeader.Visible = Rows.Visible = detail.Visible = location.Visible = false;
            int top = current == null ? 0 : tableHeader.Top;
            empty.SetBounds(0, top, content.Width, Activity.Bottom - top);
            empty.Visible = true;
            bool warning = current == null ? notice != null : current.Incomplete > 0 || current.SourceFailed;
            if (cleared) empty.SetMessage(title, instruction, "\uE75C", Theme.Sky,
                CanUndo && clearedKeys != null && current.Alerts.Exists(a =>
                    AreaMenu.Includes(Areas.Active, a) && undoKeys.Contains(a.Identity)) ? "Desfazer limpeza" : null);
            else if (current != null && (filter.SelectedIndex > 0 || browser.Active) && Areas.CountFor(Areas.Active) > 0)
                empty.SetMessage(title, instruction, "\uE71C", Theme.Accent, "Limpar filtros");
            else if (warning) empty.SetMessage(title, instruction, "\uE7BA", Theme.Amber);
            else if (current == null && !scanning)
                empty.SetMessage(title, instruction, Theme.FolderIcon, Theme.Accent, "Escolher pasta");
            else if (current == null || current.IsSaved) empty.SetMessage(title, instruction, "\uE9D9", Theme.Sky);
            else if (current.FileCount == 0) empty.SetMessage(title, instruction, "\uE721", Theme.Muted);
            else empty.SetMessage(title, instruction, "\uE73E", Theme.Mint);
        }

        private void ShowSelected()
        {
            var alert = Selection;
            UpdateLocationAction(alert);
            PackageFix fix = alert == null ? null : alert.Fix;
            bool canUpdate = fix != null && !usingPrevious && !ShowingCoverage && current != null && !current.IsSaved &&
                DependencyRepair.CanApply(current.Root, alert.RelativePath, fix.Package, fix.Target);
            Repair.Visible = !ShowingCoverage && (canUpdate || (alert != null && alert.CanRepairIgnore));
            ArrangeBrowser();
            details.Visible = alert != null && !ShowingCoverage;
            detail.Visible = location.Visible = alert != null && !ShowingCoverage;
            content.Invalidate(new Rectangle(0, detail.Top, 10, location.Bottom - detail.Top));
            if (alert == null) return;
            Repair.Text = Repair.AccessibleName = canUpdate ? "Reparar dependência" : "Reparar .gitignore";
            tips.SetToolTip(Repair, canUpdate ? "Confere a versão corrigida no OSV e altera só a declaração após confirmação." :
                "Adiciona /.env ao .gitignore da mesma pasta, sem alterar o índice do Git.");
            detail.Text = AlertBrowser.Origin(alert.RelativePath) + "  ·  " + alert.Issue.Detail;
            location.Text = alert.RelativePath;
            tips.SetToolTip(location, location.Text);
            tips.SetToolTip(detail, detail.Text);
        }

        private void ShowFullDetail()
        {
            var alert = Selection;
            if (alert == null) return;
            DetailDialog.ShowAlert(this, alert);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                tips.Dispose();
                browserMenu.Dispose();
                rowMenu.Dispose();
                if (linkFont != null) linkFont.Dispose();
                if (Rows != null && Rows.SmallImageList != null) Rows.SmallImageList.Dispose();
            }
            base.Dispose(disposing);
        }
    }
}

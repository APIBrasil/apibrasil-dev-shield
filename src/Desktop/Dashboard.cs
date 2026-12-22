using System;
using System.Drawing;
using System.Windows.Forms;

namespace DevShield
{
    internal sealed class Dashboard : Form
    {
        private const AnchorStyles RightTop = AnchorStyles.Right | AnchorStyles.Top;
        private const AnchorStyles Wide = RightTop | AnchorStyles.Left;
        private const AnchorStyles AcrossBottom = AnchorStyles.Bottom | AnchorStyles.Right | AnchorStyles.Left;
        public readonly Button Choose, Pause, Rescan, Options;
        public readonly ListView Rows;
        private readonly Label status, folder, totals, lastScan, sources, count, message, help, detail, location;
        private readonly Panel empty;
        private readonly ComboBox filter;
        private readonly ToolTip tips = new ToolTip { AutoPopDelay = 12000 };
        private ScanResult current;

        public Dashboard()
        {
            SuspendLayout();
            Theme.Setup(this, "APIBrasil Dev Shield", 966, 660);
            MinimumSize = new Size(890, 645);
            var header = Theme.Place(this, new Panel { BackColor = Theme.Ink }, 0, 0, 966, 84);
            header.Anchor = Wide;
            Theme.Place(header, new Shield(), 25, 18, 48, 48);
            Theme.TextAt(header, "APIBRASIL", 84, 12, 180, 20, 9, Theme.Mint, true);
            Theme.TextAt(header, "Dev Shield", 81, 28, 270, 44, 21, Color.White, true);
            status = Theme.TextAt(header, "", 399, 23, 337, 38, 11, Theme.Mint, true);
            status.Anchor = RightTop;
            status.TextAlign = ContentAlignment.MiddleRight;
            Options = Theme.ButtonAt(header, "Fontes e ajustes", 761, 23, 176);
            Options.BackColor = Theme.Ink;
            Options.ForeColor = Color.White;
            Options.FlatAppearance.BorderColor = Color.FromArgb(98, 126, 142);
            Options.FlatAppearance.MouseOverBackColor = Color.FromArgb(45, 72, 92);
            Options.Anchor = RightTop;

            var bar = Theme.Place(this, new Panel { BackColor = Theme.Paper }, 0, 84, 966, 106);
            bar.Anchor = Wide;
            Theme.TextAt(bar, "PASTA MONITORADA", 26, 21, 240, 21, 9, Theme.Muted, true);
            folder = Theme.TextAt(bar, "", 24, 42, 441, 39, 13, Theme.Ink, true);
            folder.Anchor = Wide;
            Choose = Theme.ButtonAt(bar, "Escolher pasta", 487, 33, 158, true);
            Pause = Theme.ButtonAt(bar, "Pausar", 657, 33, 110);
            Rescan = Theme.ButtonAt(bar, "Verificar agora", 779, 33, 158);
            Choose.Anchor = Pause.Anchor = Rescan.Anchor = RightTop;

            count = Theme.TextAt(this, "Alertas", 24, 209, 202, 38, 16, Theme.Ink, true);
            totals = Theme.TextAt(this, "", 221, 210, 498, 38, 10, Theme.Muted);
            totals.Anchor = Wide;
            filter = Theme.Place(this, new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList,
                AccessibleName = "Filtrar alertas por nível", Font = Theme.Face(10.5f, false) }, 742, 216, 195, 34);
            filter.Items.AddRange(new object[] { "Todos os níveis", "Crítico", "Alto", "Revisar" });
            filter.SelectedIndex = 0;
            filter.Anchor = RightTop;
            filter.SelectedIndexChanged += (s,e) => RefreshRows();

            Rows = Theme.Place(this, new ListView {
                View = View.Details, HideSelection = false, FullRowSelect = true, MultiSelect = false,
                HeaderStyle = ColumnHeaderStyle.Nonclickable, AccessibleName = "Alertas de dependências",
                Font = Theme.Face(10, false), BorderStyle = BorderStyle.FixedSingle, ShowItemToolTips = true,
                SmallImageList = new ImageList { ImageSize = new Size(1, 32) }
            }, 28, 264, 909, 201);
            Rows.Anchor = Wide | AnchorStyles.Bottom;
            Rows.Columns.Add("Nível", 90);
            Rows.Columns.Add("Motivo", 300);
            Rows.Columns.Add("Pacote", 216);
            Rows.Columns.Add("Arquivo no projeto", 275);
            Rows.SizeChanged += (s,e) => ResizeColumns();
            Rows.SelectedIndexChanged += (s,e) => ShowSelected();
            Rows.DoubleClick += (s,e) => ShowFullDetail();
            Rows.KeyDown += (s,e) => { if (e.KeyCode == Keys.Enter) ShowFullDetail(); };

            detail = Theme.TextAt(this, "", 26, 478, 910, 55, 10.5f, Theme.Ink, true);
            location = Theme.TextAt(this, "", 26, 532, 910, 28, 10, Theme.Muted);
            detail.Anchor = location.Anchor = AcrossBottom;
            empty = Theme.Place(this, new Panel { BackColor = Theme.Paper }, 28, 264, 909, 298);
            empty.Anchor = Wide | AnchorStyles.Bottom;
            message = Theme.TextAt(empty, "", 27, 78, 855, 52, 17, Theme.Ink, true);
            help = Theme.TextAt(empty, "", 42, 130, 825, 76, 11, Theme.Muted);
            message.TextAlign = help.TextAlign = ContentAlignment.MiddleCenter;
            message.Anchor = help.Anchor = AnchorStyles.Left | AnchorStyles.Right;
            var footer = Theme.Place(this, new Panel { BackColor = Theme.Paper }, 0, 586, 966, 74);
            footer.Anchor = AcrossBottom;
            lastScan = Theme.TextAt(footer, "", 26, 7, 911, 29, 10, Theme.Ink, true);
            sources = Theme.TextAt(footer, "OSV desativado   ·   URLhaus sem lista", 26, 35, 911, 27, 9.5f, Theme.Muted);
            lastScan.Anchor = sources.Anchor = Wide;

            ShowEmpty("Escolha a pasta dos seus projetos",
                "O Dev Shield acompanha projetos Node.js e Python nas subpastas.\nOs alertas ajudam você a revisar as dependências sem alterar arquivos.");
            lastScan.Text = "Análise local   ·   Nenhuma verificação realizada";
            SetMonitor("", "Aguardando pasta", false, false);
            ResumeLayout(true);
        }

        private void ResizeColumns()
        {
            var width = Math.Max(580, Rows.ClientSize.Width - 24);
            int[] portions = { 10, 33, 24, 33 };
            for (int i = 0; i < portions.Length; i++) Rows.Columns[i].Width = width * portions[i] / 100;
        }

        public void SetMonitor(string root, string state, bool paused, bool busy)
        {
            var hasFolder = !String.IsNullOrEmpty(root);
            status.Text = state;
            status.ForeColor = paused ? Color.Khaki : Theme.Mint;
            folder.Text = hasFolder ? root : "Nenhuma pasta selecionada";
            tips.SetToolTip(folder, root);
            Choose.Text = hasFolder ? "Trocar pasta" : "Escolher pasta";
            Pause.Text = paused ? "Retomar" : "Pausar";
            Pause.Enabled = hasFolder;
            Rescan.Enabled = hasFolder && !paused && !busy;
            Pause.AccessibleName = Pause.Text;
            Choose.AccessibleName = Choose.Text;
        }

        public void BeginFolder()
        {
            current = null;
            Rows.Items.Clear();
            totals.Text = "";
            count.Text = "Alertas";
            lastScan.Text = "Aguardando a primeira leitura desta pasta";
            ShowEmpty("Verificando dependências", "Você pode fechar a janela. O monitor continua na bandeja do Windows.");
        }

        public void Notice(string notice)
        {
            lastScan.Text = notice;
            lastScan.ForeColor = Theme.Amber;
            if (current == null) ShowEmpty("Verificação interrompida", notice);
        }

        public void SetSources(string osv, string urls)
        {
            sources.Text = osv + "   ·   " + urls;
            tips.SetToolTip(sources, sources.Text);
        }

        public void Display(ScanResult result, string osv, string urls, DateTime time)
        {
            current = result;
            totals.Text = String.Format("{0:N0} arquivos   ·   {1:N0} versões   ·   {2:N0} URLs",
                result.FileCount, result.Packages.Length, result.UrlCount);
            lastScan.Text = "Última leitura às " + time.ToString("HH:mm:ss") +
                "   ·   " + result.Unresolved + " referências sem versão exata" +
                "   ·   " + result.Incomplete + " leituras incompletas";
            lastScan.ForeColor = result.Incomplete > 0 ? Theme.Amber : Theme.Ink;
            SetSources(osv, urls);
            RefreshRows();
        }

        private void RefreshRows()
        {
            if (current == null) return;
            string selected = Rows.SelectedItems.Count == 0 ? "" : ((Alert)Rows.SelectedItems[0].Tag).Identity;
            Rows.BeginUpdate();
            Rows.Items.Clear();
            int total = 0;
            foreach (var alert in current.Alerts)
            {
                if (filter.SelectedIndex > 0 && alert.Issue.Level != filter.Text) continue;
                total++;
                if (Rows.Items.Count >= 2000) continue;
                var row = new ListViewItem(new[] { alert.Issue.Level, alert.Issue.Title,
                    String.IsNullOrEmpty(alert.Issue.Package) ? "—" : alert.Issue.Package, alert.RelativePath });
                row.Tag = alert;
                row.ToolTipText = alert.Issue.Detail + "\n" + alert.RelativePath;
                row.UseItemStyleForSubItems = false;
                row.SubItems[0].ForeColor = alert.Issue.Level == "Crítico" ? Color.Firebrick :
                    alert.Issue.Level == "Alto" ? Theme.Amber : Theme.Teal;
                Rows.Items.Add(row);
                if (alert.Identity == selected) row.Selected = true;
            }
            Rows.EndUpdate();
            count.Text = total > 2000 ? "2.000 de " + total : "Alertas  " + total;
            if (total == 0)
            {
                if (current.Alerts.Count > 0) ShowEmpty("Nenhum alerta neste nível", "Selecione outro filtro para ver os demais alertas.");
                else if (current.FileCount == 0) ShowEmpty("Nenhum manifesto encontrado", "Confira a pasta selecionada e as permissões de leitura.");
                else ShowEmpty("Nenhum alerta nas verificações realizadas",
                    "O monitor continua acompanhando a pasta.\nConfira abaixo as fontes disponíveis e os limites da leitura.");
                return;
            }
            empty.Visible = false;
            Rows.Visible = detail.Visible = location.Visible = true;
            ResizeColumns();
            if (Rows.SelectedItems.Count == 0) Rows.Items[0].Selected = true;
            ShowSelected();
        }

        private void ShowEmpty(string title, string instruction)
        {
            Rows.Visible = detail.Visible = location.Visible = false;
            empty.Visible = true;
            message.Text = title;
            help.Text = instruction;
        }

        private void ShowSelected()
        {
            if (Rows.SelectedItems.Count == 0) return;
            var alert = (Alert)Rows.SelectedItems[0].Tag;
            detail.Text = alert.Issue.Detail;
            location.Text = alert.RelativePath;
            tips.SetToolTip(location, location.Text);
            tips.SetToolTip(detail, detail.Text);
        }

        private void ShowFullDetail()
        {
            if (Rows.SelectedItems.Count == 0) return;
            var alert = (Alert)Rows.SelectedItems[0].Tag;
            MessageBox.Show(this, alert.Issue.Title + "\n" + alert.Issue.Package + "\n\n" +
                alert.Issue.Detail + "\n\n" + alert.RelativePath, "Detalhes do alerta", MessageBoxButtons.OK,
                MessageBoxIcon.Information);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                tips.Dispose();
                if (Rows != null && Rows.SmallImageList != null) Rows.SmallImageList.Dispose();
            }
            base.Dispose(disposing);
        }
    }
}

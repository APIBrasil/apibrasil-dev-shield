using System;
using System.Drawing;
using System.Linq;
using System.Windows.Forms;

namespace DevShield
{
    internal sealed class ScanResultsPanel : Panel
    {
        private readonly Label title, total, action, pdf, empty;
        private readonly Panel header;
        private readonly ToolTip tips = new ToolTip { AutoPopDelay = 12000 };
        private readonly BufferedListView rows;
        private readonly TextBox details;
        private readonly ImageList spacing = new ImageList { ImageSize = new Size(1, 32) };
        private ManualScanResult result;

        public ScanResultsPanel()
        {
            title = Theme.TextAt(this, "", 24, 10, 696, 32, 13, Theme.Ink, true);
            title.AccessibleRole = AccessibleRole.StatusBar;
            total = Theme.TextAt(this, "", 24, 44, 696, 26, 10.5f, Theme.Body);
            action = Theme.TextAt(this, "", 24, 70, 696, 26, 10, Theme.Muted);
            pdf = Theme.TextAt(this, "", 24, 96, 696, 26, 10, Theme.Muted);
            header = Theme.Place(this, new Panel { BackColor = Theme.Raised, Font = Theme.Face(10, true) },
                26, 134, 692, 32);
            rows = Theme.Place(this, new BufferedListView {
                AccessibleName = "Alertas por gravidade", BackColor = Theme.Paper, ForeColor = Theme.Ink,
                AccessibleDescription = "Pressione Enter ou clique duas vezes para abrir os detalhes do alerta.",
                Font = Theme.Face(10.5f, false), BorderStyle = BorderStyle.None, HeaderStyle = ColumnHeaderStyle.None,
                View = View.Details, MultiSelect = false, FullRowSelect = true, HideSelection = false,
                VirtualMode = true, SmallImageList = spacing, OwnerDraw = true, ShowItemToolTips = true
            }, 26, 166, 692, 134);
            rows.Columns.Add("Nível", 88);
            rows.Columns.Add("Alerta", 320);
            rows.Columns.Add("Arquivo", 256);
            header.Paint += (s,e) => AlertTable.DrawHeader(e.Graphics, rows, header);
            rows.DrawSubItem += (s,e) => AlertTable.DrawRow(e, rows, header.Font);
            rows.RetrieveVirtualItem += (s,e) => {
                var alert = result.Alerts[e.ItemIndex];
                e.Item = new ListViewItem(new[] { alert.Issue.Level, alert.Issue.Title, alert.RelativePath });
                e.Item.ToolTipText = alert.Issue.Title + "\n" + alert.RelativePath;
            };
            rows.ItemActivate += (s,e) => {
                if (result != null && rows.SelectedIndices.Count > 0)
                    DetailDialog.ShowAlert(this, result.Alerts[rows.SelectedIndices[0]]);
            };
            rows.SelectedIndexChanged += (s,e) => ShowDetail();
            empty = Theme.TextAt(this, "Nenhum alerta nos arquivos verificados.", 26, 134, 692, 166, 11, Theme.Body);
            empty.TextAlign = ContentAlignment.MiddleCenter;
            empty.BackColor = Theme.Paper;
            details = DialogFields.Output(this, "Cobertura e detalhes do alerta", 26, 314, 692, 110);
        }

        public void Display(ManualScanResult reading)
        {
            result = reading;
            bool partial = result.Incomplete > 0;
            title.Text = (partial ? "Leitura parcial" : "Varredura concluída") + "   ·   " + result.Scope;
            title.ForeColor = partial ? Theme.Amber : Theme.Mint;
            total.Text = result.FileCount.ToString("N0") + (result.FileCount == 1 ? " arquivo" : " arquivos") +
                "   ·   " + result.Alerts.Count.ToString("N0") + (result.Alerts.Count == 1 ? " alerta" : " alertas") +
                "   ·   " + result.Alerts.Count(a => a.IsCve).ToString("N0") + " com CVE" +
                (partial ? "   ·   " + result.Incomplete.ToString("N0") +
                (result.Incomplete == 1 ? " pendência de leitura" : " pendências de leitura") : "");
            action.ForeColor = result.QuarantineFailures > 0 ? Theme.Amber : Theme.Body;
            action.Text = !result.QuarantineEnabled ? "Quarentena automática desativada" :
                !result.OsvEnabled ? "OSV desligado. Nenhum pacote foi isolado." :
                result.Quarantined.ToString("N0") + " em quarentena   ·   " + result.QuarantineFailures.ToString("N0") +
                (result.QuarantineFailures == 1 ? " falha de isolamento" : " falhas de isolamento");
            pdf.ForeColor = result.PdfFailed ? Theme.Amber : Theme.Muted;
            pdf.Text = result.PdfFailed ? "Não foi possível salvar o PDF. Confira o espaço livre e as permissões da pasta de dados." :
                result.PdfPath == null ? "Relatório em PDF desativado" : "PDF salvo em " + result.PdfPath;
            tips.SetToolTip(pdf, pdf.Text);
            tips.SetToolTip(title, title.Text);
            rows.VirtualListSize = result.Alerts.Count;
            header.Visible = rows.Visible = result.Alerts.Count > 0;
            empty.Visible = result.Alerts.Count == 0;
            ShowDetail();
            if (rows.Visible) rows.Focus();
        }

        private void ShowDetail()
        {
            if (result == null) return;
            string text = String.Join("\r\n", result.Notes);
            if (rows.SelectedIndices.Count > 0)
            {
                var alert = result.Alerts[rows.SelectedIndices[0]];
                text = alert.Issue.Title + (alert.Issue.Package == "" ? "" : "   ·   " + alert.Issue.Package) +
                    "\r\n" + alert.RelativePath + "\r\n" + alert.Issue.Detail;
            }
            details.Text = text;
        }

        public void Clear()
        {
            rows.SelectedIndices.Clear();
            rows.VirtualListSize = 0;
            result = null;
            details.Clear();
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing) { spacing.Dispose(); tips.Dispose(); }
            base.Dispose(disposing);
        }
    }
}

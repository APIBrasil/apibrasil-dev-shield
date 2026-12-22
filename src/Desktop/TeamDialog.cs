using System;
using System.Drawing;
using System.IO;
using System.Windows.Forms;

namespace DevShield
{
    internal sealed class TeamDialog : Form
    {
        private readonly ScanResult result;
        private readonly TextBox policy, summary;
        public string Policy { get { return policy.Text; } }

        public TeamDialog(Settings options, ScanResult scan)
        {
            result = scan;
            SuspendLayout();
            var body = new DialogBody(this, "Painel da equipe", "\uE716", 608);
            body.Section("Política de pacotes");
            body.Paragraph("O arquivo TXT define as versões proibidas em todas as pastas monitoradas.");
            var path = body.Actions();
            policy = DialogFields.Input(path, "Arquivo de política", options.PolicyPath,
                0, 0, 406, true, "Nenhum arquivo selecionado");
            var choose = Theme.ButtonAt(path, "Escolher TXT", 0, 0, 152, glyph: "\uE838");
            choose.Click += (s,e) => Choose();
            var clear = Theme.ButtonAt(path, "Limpar", 0, 0, 96);
            path.SizeChanged += (s,e) => {
                int available = path.ClientSize.Width - policy.Parent.Margin.Horizontal;
                int remaining = available - choose.Width - choose.Margin.Horizontal - clear.Width - clear.Margin.Horizontal;
                policy.Parent.Width = remaining >= choose.Width ? remaining : available;
            };
            clear.AccessibleDescription = "Desvincula o arquivo da política ao salvar. O arquivo original é preservado.";
            clear.Enabled = policy.TextLength > 0;
            policy.TextChanged += (s,e) => clear.Enabled = policy.TextLength > 0;
            clear.Click += (s,e) => { policy.Clear(); choose.Focus(); };
            body.Paragraph("Use uma versão por linha, como npm/exemplo@1.0.0", 8);

            body.Section("Relatórios locais", true);
            body.Paragraph("O JSON reúne contagens por área e gravidade, sem caminhos nem nomes de pacotes.");
            var actions = body.Actions();
            var export = Theme.ButtonAt(actions, "Exportar leitura", 0, 0, 168, glyph: "\uE74E");
            export.Enabled = scan != null;
            export.Click += (s,e) => ExportReport();
            Theme.ButtonAt(actions, "Reunir relatórios", 0, 0, 184, glyph: "\uE8C8").Click += (s,e) => Summarize();
            summary = body.Output("Resumo dos relatórios", 100);
            ShowPreview();

            var footer = DialogFields.Footer(this);
            var close = DialogFields.FooterButton(footer, "Cancelar", 120, 176);
            close.DialogResult = DialogResult.Cancel;
            CancelButton = close;
            var save = DialogFields.FooterButton(footer, "Salvar política", 168, primary: true);
            save.DialogResult = DialogResult.OK;
            AcceptButton = save;
            ActiveControl = choose;
            ResumeLayout(true);
        }

        private void ShowPreview()
        {
            string current = result == null ? "Após a primeira leitura, reabra o painel para exportar o resultado." :
                String.Format("Leitura atual   ·   {0:N0} {1}   ·   {2:N0} {3}",
                    result.FileCount, result.FileCount == 1 ? "arquivo" : "arquivos",
                    result.Alerts.Count, result.Alerts.Count == 1 ? "alerta" : "alertas");
            summary.Text = current + "\r\n\r\nReúna até 100 relatórios JSON do Dev Shield para ver os totais da equipe.";
        }

        private void ShowResult(string text, Color color)
        {
            summary.Text = text;
            summary.ForeColor = color;
            summary.Select(0, 0);
            summary.ScrollToCaret();
        }

        private void Choose()
        {
            using (var file = new OpenFileDialog { Filter = "Política|*.txt", RestoreDirectory = true })
                if (file.ShowDialog(this) == DialogResult.OK) policy.Text = file.FileName;
        }

        private void ExportReport()
        {
            using (var file = new SaveFileDialog { Filter = "Relatório|*.json", RestoreDirectory = true,
                FileName = "DevShield-" + DateTime.Now.ToString("yyyyMMdd-HHmmss") + ".json" })
            {
                if (file.ShowDialog(this) != DialogResult.OK) return;
                try
                {
                    TeamReports.Export(file.FileName, result);
                    ShowResult("Relatório salvo neste computador.", Theme.Mint);
                }
                catch (InvalidDataException error) { ShowResult(error.Message, Theme.Amber); }
            }
        }

        private void Summarize()
        {
            using (var file = new OpenFileDialog { Filter = "Relatórios|*.json", Multiselect = true, RestoreDirectory = true })
            {
                if (file.ShowDialog(this) != DialogResult.OK) return;
                try { ShowResult(TeamReports.Summarize(file.FileNames), Theme.Ink); }
                catch (InvalidDataException error) { ShowResult(error.Message, Theme.Amber); }
            }
        }
    }
}

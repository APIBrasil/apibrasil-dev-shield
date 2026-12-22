using System;
using System.IO;
using System.Linq;
using System.Windows.Forms;

namespace DevShield
{
    internal static class LogViewTests
    {
        public static void Run()
        {
            using (var stream = typeof(Dashboard).Assembly.GetManifestResourceStream("DevShield.apibrasil.png"))
                Check.True(stream != null && stream.Length > 1000, "Marca da APIBrasil embutida no aplicativo portátil");
            using (var view = new Dashboard())
            {
                view.SetMonitor(@"D:\www\projetos", "Monitorando", false, false);
                view.OpenLogs();
                Check.True(view.LogsOpen, "Abrir a visão de logs");
                var log = view.Journal;
                log.Write("Monitor", "", "Varredura iniciada");
                log.Write("Leitura", @"api\package-lock.json", "28 versões identificadas");
                log.Write("Leitura", @"web\package.json", "5 versões identificadas");
                log.Write("Leitura", @"relatorios\requirements.txt", "13 versões identificadas");
                log.Write("Leitura", @"relatorios\.venv\Lib\site-packages\plugin.pth", "1 alerta para revisar");
                log.Write("URLhaus", "", "Lista local carregada");
                log.Write("OSV", "", "Consulta iniciada para 46 versões");
                log.Write("Alerta", @"relatorios\.venv\Lib\site-packages\plugin.pth", "Inicialização automática do Python");
                log.Write("Monitor", "", "Varredura concluída com 1 alerta");
                view.Logs.RefreshEntries();
                Check.Equal(9, view.Logs.Entries.Items.Count, "Leituras visíveis");
                var summary = new ScanResult { Packages = new Package[46], FileCount = 4, UrlCount = 8 };
                summary.Alerts.Add(new Alert(@"relatorios\.venv\Lib\site-packages\plugin.pth",
                    new Finding("Revisar", "Inicialização automática do Python", "Confira a origem do pacote.", "")));
                view.Display(summary, "OSV consultado", "URLhaus · 120 URLs locais", DateTime.Now);
                Check.True(view.LogsOpen, "Manter os logs visíveis quando a varredura terminar");
                DesktopTests.Capture(view, "activity");
                view.Logs.Search.Text = "relatorios";
                Check.Equal(3, view.Logs.Entries.Items.Count, "Busca por caminho");
                Check.True(view.Logs.Export.Enabled && !view.Logs.Copy.Enabled, "Exportar filtro antes de selecionar");
                Check.True(view.Logs.Controls.OfType<Label>().Any(label => label.Text.Contains("3 de 9")),
                    "Distinguir a quantidade filtrada do total disponível antes de exportar");
                view.Logs.Entries.SelectedIndex = 1;
                Check.True(view.Logs.Copy.Enabled, "Habilitar cópia ao selecionar");
                string copied = "";
                view.Logs.CopySelected(line => copied = line);
                Check.True(copied.Contains(@"relatorios\.venv\Lib\site-packages\plugin.pth") &&
                    copied.Contains("1 alerta") && !copied.Contains("requirements") && !copied.Contains("\n"),
                    "Copiar somente a linha selecionada com o caminho completo");
                Check.True(view.Logs.Entries.ContextMenuStrip != null, "Copiar pelo menu de contexto");
                var rows = view.Logs.VisibleEntries();
                Check.True(rows.Length == 3 && rows.All(item => item.Path.StartsWith("relatorios")),
                    "A exportação corresponde ao filtro aplicado");
                view.Logs.Search.Text = "ausente";
                Check.True(!view.Logs.Copy.Enabled && !view.Logs.Export.Enabled, "Sem ações em filtro vazio");
                CheckSearch(view);
                view.Logs.Search.Clear();
                Check.Equal(3, rows.Length, "Preservar o recorte de exportação ao alterar o filtro");
                view.Logs.Follow.Checked = false;
                log.Write("OSV", "", "Consulta concluída");
                view.Logs.RefreshEntries();
                Check.Equal(9, view.Logs.Entries.Items.Count, "Pausar a rolagem sem interromper o monitor");
                view.Logs.Follow.Checked = true;
                Check.Equal(10, view.Logs.Entries.Items.Count, "Recuperar o que chegou durante a pausa");
                var entry = ActivityEntry.FromAlert(new Alert(@"api\requirements.txt",
                    new Finding("Revisar", "Aviso público", "OSV · GHSA-0000-1111-2222", "PyPI/exemplo@1.0.2")));
                Check.True(entry.Detail.Contains("Revisar") && entry.Detail.Contains("PyPI/exemplo@1.0.2") &&
                    entry.Detail.Contains("GHSA-0000-1111-2222"), "Exportar contexto para a correção do alerta");
                view.OpenAlerts();
                Check.True(!view.LogsOpen && view.Rows.Items.Count == 1, "Alternar entre alertas e histórico");
                view.OpenLogs();
                view.Logs.ClearEntries();
                Check.Equal(0, view.Logs.Entries.Items.Count, "Limpar a exibição e o histórico");
                var handle = view.Logs.Entries.Handle;
                for (int i = 0; i < 49094; i++) log.Write("Leitura", @"app\package.json", i.ToString());
                view.Logs.RefreshEntries();
                Check.Equal(ActivityJournal.Capacity, view.Logs.Entries.Items.Count, "Limitar o custo visual em uma pasta grande");
                var visible = view.Logs.Entries.ClientSize.Height / view.Logs.Entries.ItemHeight;
                Check.True(view.Logs.Entries.TopIndex + visible >= view.Logs.Entries.Items.Count, "Seguir o último evento");
                view.Logs.Entries.SelectedIndex = 1980;
                string before = view.Logs.Entries.SelectedItem.ToString();
                log.Write("Monitor", "", "Nova varredura");
                view.Logs.RefreshEntries();
                Check.Equal(before, view.Logs.Entries.SelectedItem.ToString(), "Fixar o evento selecionado até a retomada");
                view.Logs.ResetFolder();
                Check.True(view.Logs.Follow.Checked && view.Logs.Entries.Items.Count == 0, "Isolar os eventos de cada pasta");
                view.Logs.Follow.Checked = false;
                Check.True(view.Logs.Controls.OfType<Panel>().SelectMany(p => p.Controls.OfType<Label>())
                    .Any(label => label.Visible && label.Text.Contains("Seguir ao vivo")),
                    "Ajudar a sair da pausa em vez de prometer atualizações automáticas");
                DesktopTests.Capture(view, "activity-paused");
            }
        }

        private static void CheckSearch(Dashboard view)
        {
            if (!view.Visible)
            {
                view.ShowInTaskbar = false;
                view.Opacity = 0;
                view.Show();
            }
            var original = view.Size;
            view.Size = view.MinimumSize;
            var logs = view.Logs;
            logs.Search.Focus();
            DesktopTests.Capture(view, "activity-no-match");
            var clear = logs.Search.Parent.Controls.OfType<Button>()
                .FirstOrDefault(button => button.AccessibleName == "Limpar busca");
            Check.True(clear != null && clear.Visible && clear.Width >= 24 && clear.Height >= 24 &&
                clear.Left >= logs.Search.Right && logs.Search.Parent.Right <= logs.Follow.Left,
                "Oferecer uma ação para limpar o filtro sem sobrepor a busca ou os controles ao vivo");
            clear.PerformClick();
            Check.True(logs.Search.Focused && !clear.Visible && logs.Entries.Items.Count == 9 &&
                !logs.Follow.Checked && logs.Export.Enabled, "Retirar o filtro sem apagar os eventos ou retomar a rolagem");
            logs.Search.Text = "package-lock";
            var enter = Message.Create(logs.Search.Handle, 0x100, (IntPtr)Keys.Enter, IntPtr.Zero);
            logs.Search.PreProcessMessage(ref enter);
            Check.True(logs.Entries.Focused && logs.Copy.Enabled && logs.Entries.SelectedIndex == 0 &&
                logs.Entries.SelectedItem.ToString().Contains("package-lock.json"),
                "Enter na busca coloca o foco no resultado para ler os detalhes ou copiar a linha");
            DesktopTests.Capture(view, "activity-selected");
            view.Size = original;
        }
    }
}

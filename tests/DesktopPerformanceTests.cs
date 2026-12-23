using System;
using System.Drawing;
using System.Linq;
using System.Reflection;
using System.Windows.Forms;

namespace DevShield
{
    internal static class DesktopPerformanceTests
    {
        public static void Run()
        {
            FilteredLog();
            UnchangedLog();
            RefreshAlerts();
            BackgroundAlerts();
        }

        private static void UnchangedLog()
        {
            using (var view = new Dashboard { Opacity = 0, ShowInTaskbar = false })
            {
                view.Show();
                view.OpenLogs();
                var log = view.Logs;
                log.Search.Text = "api";
                for (int i = 0; i < 100; i++) view.Journal.Write("Leitura", "api\\app-" + i + ".js", "");
                log.RefreshEntries();
                log.Entries.Refresh();
                int draws = 0;
                log.Entries.DrawItem += (s,e) => draws++;
                view.Journal.Write("Leitura", "web\\outro.js", "");
                log.RefreshEntries();
                log.Entries.Update();
                Check.Equal(0, draws, "Não repintar as linhas quando o evento chegou fora da busca");
                for (int i = 0; i < 4; i++)
                {
                    view.Journal.Write("Leitura", "api\\extra-" + i + ".js", "");
                    log.RefreshEntries();
                }
                log.Entries.Update();
                int visible = log.Entries.ClientSize.Height / log.Entries.ItemHeight;
                Check.True(log.Entries.TopIndex + visible >= log.Entries.Items.Count,
                    "Rolar até o último resultado recebido no lote");
                Check.True(draws > 0 && draws <= visible + 1,
                    "Pintar uma só vez após várias atualizações consecutivas. Linhas " + draws);
            }
        }

        private static void FilteredLog()
        {
            var journal = new ActivityJournal();
            using (var panel = new LogPanel(journal))
            {
                var handle = panel.Entries.Handle;
                for (int i = 0; i < ActivityJournal.Capacity; i++)
                    journal.Write("Leitura", (i % 2 == 0 ? "api" : "web") + "\\arquivo-" + i + ".js", "Lido");
                panel.RefreshEntries();
                panel.Search.Text = "API";
                journal.Write("Leitura", "web\\1.js", "");
                panel.RefreshEntries();
                journal.Write("Leitura", "api\\2.js", "");
                long start = GC.GetAllocatedBytesForCurrentThread();
                panel.RefreshEntries();
                long bytes = GC.GetAllocatedBytesForCurrentThread() - start;
                Check.True(panel.VisibleEntries().SequenceEqual(journal.Read().Where(e => e.Path.StartsWith("api"))),
                    "Atualizar a busca ao girar o diário de eventos");
                Check.True(bytes < 128 * 1024, "Não repetir a busca em todo o diário a cada evento");
                for (int i = 0; i < 40; i++) journal.Write("Leitura", "web\\extra.js", "");
                panel.RefreshEntries();
                Check.True(panel.VisibleEntries().SequenceEqual(journal.Read().Where(e => e.Path.StartsWith("api"))),
                    "Eliminar apenas as linhas que saíram do diário e estavam no filtro");
                panel.Search.Text = "NOVO";
                journal.Write("Leitura", "api\\novo.js", "");
                panel.RefreshEntries();
                Check.True(panel.Export.Enabled && panel.VisibleEntries().Single().Path == "api\\novo.js",
                    "Receber o primeiro evento de uma busca antes vazia");
                journal.Clear();
                journal.Write("Leitura", "web\\atual.js", "");
                panel.RefreshEntries();
                Check.True(!panel.Export.Enabled && panel.Entries.Items.Count == 0,
                    "Limpar o resultado da busca quando o diário for reiniciado");
            }
        }

        private static ScanResult Alerts()
        {
            var scan = new ScanResult { Packages = new Package[0], FileCount = 2100 };
            for (int i = 0; i < 2100; i++)
                scan.Alerts.Add(new Alert("app-" + i + "\\package-lock.json",
                    new Finding("Alto", "Aviso", "Revise a dependência.", "npm/exemplo@1.0.0")));
            return scan;
        }

        private static void RefreshAlerts()
        {
            using (var view = new Dashboard { Opacity = 0, ShowInTaskbar = false })
            {
                view.Show();
                var first = Alerts();
                long start = GC.GetAllocatedBytesForCurrentThread();
                view.Display(first, "", "", DateTime.Now);
                long firstBytes = GC.GetAllocatedBytesForCurrentThread() - start;
                Check.True(firstBytes < 1024 * 1024, "Preparar apenas os links e as linhas de alerta visíveis");
                var rows = view.Rows;
                rows.Items[600].Selected = true;
                rows.TopItem = rows.Items[599];
                var next = Alerts();
                next.Alerts.Insert(0, new Alert("novo.js", new Finding("Crítico", "Novo aviso", "", "")));
                int widths = 0;
                rows.ColumnWidthChanged += (s,e) => widths++;
                int hidden = 0;
                var locate = rows.Parent.Controls.OfType<Button>().Single(b => b.Text == "Mostrar no Explorador");
                locate.VisibleChanged += (s,e) => { if (!locate.Visible) hidden++; };
                start = GC.GetAllocatedBytesForCurrentThread();
                view.Display(next, "", "", DateTime.Now);
                long bytes = GC.GetAllocatedBytesForCurrentThread() - start;
                Check.Equal(2101, rows.Items.Count, "Todas as ocorrências devem ser acessíveis");
                Check.True(view.Selection == next.Alerts[601] && rows.TopItem.Tag == next.Alerts[600],
                    "Manter a seleção e o topo com os dados da leitura mais recente");
                Check.True(bytes < 512 * 1024, "Evitar recriar duas mil linhas a cada leitura");
                Check.Equal(0, widths, "Não recalcular colunas quando o tamanho da janela não mudou");
                Check.Equal(0, hidden, "Atualizar o alerta selecionado sem fazer as ações desaparecerem");
                string destination = null;
                view.Navigate = url => destination = url;
                const string package = "https://www.npmjs.com/package/exemplo/v/1.0.0";
                var cell = rows.Items[601].SubItems[2].Bounds;
                Check.Equal(package, view.PackageAt(new Point(cell.Left + 4, cell.Top + 4)),
                    "Resolver o link da linha visível após a rolagem");
                typeof(Control).GetMethod("OnKeyDown", BindingFlags.Instance | BindingFlags.NonPublic)
                    .Invoke(rows, new object[] { new KeyEventArgs(Keys.Control | Keys.Enter) });
                Check.Equal(package, destination, "Abrir pelo teclado o pacote selecionado");
                view.Level.SelectedIndex = 1;
                Check.True(rows.Items.Count == 1 && view.Selection == next.Alerts[0],
                    "Selecionar a única linha restante ao filtrar");
                view.Level.SelectedIndex = 0;
                Check.True(rows.Items.Count == 2101 && view.Selection == next.Alerts[0],
                    "Reabrir a lista extensa mantendo a seleção");
                var removed = Alerts();
                start = GC.GetAllocatedBytesForCurrentThread();
                view.Display(removed, "", "", DateTime.Now);
                bytes = GC.GetAllocatedBytesForCurrentThread() - start;
                Check.True(view.Selection == removed.Alerts[0] && bytes < 512 * 1024,
                    "Voltar à primeira linha sem recalcular todas as chaves quando o alerta saiu");
                view.BeginFolder();
                Check.True(rows.Items.Count == 0 && view.Selection == null, "Descartar a lista ao trocar de pasta");
            }
        }

        private static void BackgroundAlerts()
        {
            using (var view = new Dashboard { Opacity = 0, ShowInTaskbar = false })
            {
                var result = Alerts();
                view.Display(result, "", "", DateTime.Now);
                view.Show();
                Check.True(view.Selection == result.Alerts[0],
                    "Selecionar o primeiro alerta mesmo ao iniciar na bandeja");
                var match = view.Rows.FindItemWithText("alt", false, 50, true);
                Check.True(match != null && match.Tag == result.Alerts[50],
                    "Manter a navegação por texto na coluna de nível da lista extensa");
                var saved = new ScanResult { SavedPackageCount = 0 };
                var selected = result.Alerts[5];
                saved.Alerts.Add(Alert.FromHistory("[texto omitido]", selected.Issue, false, selected.NotificationKey));
                view.Display(saved, "", "", DateTime.Now);
                view.Display(result, "", "", DateTime.Now);
                Check.True(view.Selection == selected,
                    "Restaurar pela chave quando o histórico omitiu o caminho do alerta");
            }
        }
    }
}

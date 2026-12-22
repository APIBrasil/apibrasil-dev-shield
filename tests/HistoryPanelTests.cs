using System;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Threading;
using System.Windows.Forms;

namespace DevShield
{
    internal static class HistoryPanelTests
    {
        public static void Run()
        {
            string temp = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(),
                "shield-history-ui-" + Guid.NewGuid().ToString("N"))).FullName;
            try
            {
                using (var host = new Form { ClientSize = new Size(1144, 436), Opacity = 0,
                    ShowInTaskbar = false, FormBorderStyle = FormBorderStyle.None })
                using (var panel = new HistoryPanel { Dock = DockStyle.Fill })
                {
                    host.Controls.Add(panel);
                    host.Show();
                    panel.Open(null, "");
                    Check.True(!panel.Erase.Enabled && panel.Notice.Text.Contains("indisponível"),
                        "Sem banco não oferecer exclusão nem indicar histórico vazio");
                    var store = new HistoryStore(temp);
                    panel.Open(store, "");
                    WaitFor(() => panel.Reload.Enabled && panel.Runs.Items.Count == 0, "Banco vazio");
                    Check.True(!panel.Erase.Enabled && !panel.Details.Enabled, "Ações indisponíveis sem histórico");
                    Check.True(!panel.Search.Visible && !panel.Folders.Visible && panel.Notice.Visible,
                        "Evitar controles de filtro sem função antes da primeira leitura");
                    DesktopTests.Capture(host, "history-empty");
                    Seed(store);
                    CaptureDashboard(store);
                    Browse(host, panel, store);
                    RefreshSelection(panel, store);
                    LargeInventory(panel, store);
                    InterruptedHistory(panel, temp);
                }
            }
            finally { Directory.Delete(temp, true); }
        }

        private static void CaptureDashboard(HistoryStore store)
        {
            if (String.IsNullOrEmpty(Environment.GetEnvironmentVariable("DEVSHIELD_TEST_RENDER"))) return;
            using (var view = new Dashboard { Opacity = 0, ShowInTaskbar = false, HistoryStore = store })
            {
                view.SetMonitor(@"D:\Projetos\Atendimento", "Monitorando", false, false);
                view.Display(new ScanResult { Packages = new Package[48], FileCount = 3 },
                    "OSV desativado", "URLhaus sem lista", new DateTime(2026, 12, 22, 10, 30, 2));
                view.Show();
                view.OpenHistory();
                WaitFor(() => view.History.Rows.VirtualListSize == 6, "Exibir histórico no painel principal");
                DesktopTests.Capture(view, "history-dashboard");
            }
        }

        private static void Seed(HistoryStore store)
        {
            var day = new DateTime(2026, 12, 22, 9, 30, 0);
            store.Save(new HistoryRun { Folder = @"D:\Projetos\Loja", Started = day, Kind = "Completa",
                Status = "Concluída", FileCount = 1 }, new HistoryData {
                    Logs = new[] { new ActivityEntry(day, "Monitor", "", "Loja verificada") }
                });
            store.Save(new HistoryRun { Folder = @"D:\Projetos\Atendimento", Started = day.AddHours(1),
                Kind = "Completa", Status = "Concluída", FileCount = 3, AlertCount = 1, PackageCount = 48 },
                new HistoryData {
                    Logs = new[] {
                        new ActivityEntry(day.AddHours(1), "Monitor", "", "Varredura iniciada"),
                        new ActivityEntry(day.AddHours(1), "Leitura", @"api\package.json", "34 versões identificadas"),
                        new ActivityEntry(day.AddHours(1), "Leitura", @"web\requirements.txt", "14 versões identificadas"),
                        new ActivityEntry(day.AddHours(1).AddSeconds(1), "Leitura", @"web\plugin.pth", "Uma instrução de inicialização"),
                        new ActivityEntry(day.AddHours(1).AddSeconds(1), "Alerta", @"web\plugin.pth", "Inicialização automática do Python"),
                        new ActivityEntry(day.AddHours(1).AddSeconds(2), "Monitor", "", "Varredura concluída com 1 alerta")
                    },
                    Files = new[] {
                        new ActivityEntry("Arquivo", @"api\package.json", "Pacotes · express 4.18.0"),
                        new ActivityEntry("Arquivo", @"web\requirements.txt", "Pacotes · Django 4.2.1"),
                        new ActivityEntry("Arquivo", @"web\plugin.pth", "1 alerta")
                    },
                    Packages = new[] {
                        new ActivityEntry("npm", @"api\package.json", "express@4.18.0"),
                        new ActivityEntry("PyPI", @"web\requirements.txt", "Django@4.2.1")
                    },
                    Alerts = new[] { new ActivityEntry("Alerta", @"web\plugin.pth",
                        "Revisar · Inicialização automática do Python") }
                });
        }

        private static void Browse(Form host, HistoryPanel panel, HistoryStore store)
        {
            panel.Open(store, @"d:\projetos\atendimento\");
            WaitFor(() => panel.Rows.VirtualListSize == 6, "Carregar última execução da pasta selecionada");
            Check.Equal(1, panel.Runs.Items.Count, "Filtro inicial ignora caixa e barra final");
            Check.True(panel.Erase.Enabled && panel.Summary.Text.Contains("48"), "Exibir totais da execução");
            DesktopTests.Capture(host, "history");
            Check.True(!panel.Search.Parent.Controls.OfType<Label>().Any(label =>
                label.Visible && label.Bounds.IntersectsWith(panel.Search.Bounds)),
                "Preservar as dicas de busca sem campos nativos sobre o texto");
            panel.Files.PerformClick();
            Check.Equal(3, panel.Rows.VirtualListSize, "Mostrar o inventário salvo");
            Check.True(panel.Rows.VirtualMode, "Criar itens visuais apenas quando solicitados");
            panel.Search.Text = "DJANGO";
            WaitFor(() => panel.Rows.VirtualListSize == 1, "Busca por pacote sem distinguir caixa");
            Check.True(panel.Rows.Items[0].SubItems.Cast<ListViewItem.ListViewSubItem>()
                .Any(cell => cell.Text.Contains("requirements.txt")), "Exibir arquivo do pacote");
            panel.Rows.SelectedIndices.Add(0);
            Check.True(panel.Details.Enabled, "Habilitar detalhes ao selecionar um arquivo");
            panel.Search.Text = "sem correspondência";
            WaitFor(() => panel.Rows.VirtualListSize == 0 && !panel.Details.Enabled, "Não manter detalhes antigos");
            panel.Search.Focus();
            WaitFor(() => panel.Notice.Text.Contains("Nenhum resultado"), "Informar que o filtro não retornou linhas");
            DesktopTests.Capture(host, "history-no-match");
            Press(panel.Search, Keys.Escape);
            Check.True(panel.Search.Focused && panel.Search.TextLength == 0 && panel.Rows.VirtualListSize == 3 &&
                !panel.Details.Enabled, "Esc restaura os registros da seção e mantém o foco na busca");
            panel.Search.Clear();
            panel.Packages.PerformClick();
            Check.Equal(2, panel.Rows.VirtualListSize, "Exibir versões individuais de pacotes");
            panel.Search.Text = "express@4.18";
            WaitFor(() => panel.Rows.VirtualListSize == 1, "Buscar por nome e versão do pacote");
            panel.Search.Clear();
            panel.Alerts.PerformClick();
            Check.Equal(1, panel.Rows.VirtualListSize, "Alternar para os alertas da execução");
            host.ClientSize = new Size(975, 330);
            Application.DoEvents();
            DesktopTests.Capture(host, "history-compact");
            Check.True(panel.Rows.ClientSize.Height >= 120 && panel.Search.Parent.Left >= panel.Alerts.Right,
                "Manter a busca e a lista utilizáveis no tamanho mínimo");
            Check.Equal(panel.Rows.Height, panel.Rows.ClientSize.Height, "Não sobrepor a lista com rolagem horizontal");
            panel.Alerts.Focus();
            Press(panel.Alerts, Keys.Left);
            Check.True(panel.Packages.Focused && panel.Packages.Selected && panel.Rows.VirtualListSize == 2,
                "A seta para a esquerda seleciona a aba anterior e mostra os respectivos registros");
            panel.Search.Focus();
            panel.Search.Text = "Django";
            Press(panel.Search, Keys.Enter);
            WaitFor(() => panel.Rows.Focused && panel.Details.Enabled, "Enter abre a seleção quando a busca termina");
            Check.True(panel.Rows.Items[0].SubItems.Cast<ListViewItem.ListViewSubItem>()
                .Any(cell => cell.Text.Contains("Django")), "Selecionar o primeiro resultado do filtro mais recente");
            panel.Search.Clear();
            panel.Logs.PerformClick();
            panel.Folders.SelectedIndex = 0;
            WaitFor(() => panel.Runs.Items.Count == 2, "Incluir todas as pastas");
            panel.Runs.SelectedIndex = 1;
            WaitFor(() => panel.Rows.VirtualListSize == 1, "Ler a outra pasta");
        }

        private static void Press(Control control, Keys key)
        {
            const int keyDown = 0x100;
            var message = Message.Create(control.Handle, keyDown, (IntPtr)key, IntPtr.Zero);
            control.PreProcessMessage(ref message);
        }

        private static void RefreshSelection(HistoryPanel panel, HistoryStore store)
        {
            store.Save(new HistoryRun { Folder = @"D:\Projetos\Atendimento", Started = new DateTime(2026,12,22,12,30,0),
                Kind = "Incremental", Status = "Concluída" }, new HistoryData());
            var refresh = panel.Reload.RectangleToScreen(panel.Reload.ClientRectangle);
            panel.Reload.PerformClick();
            Check.Equal(refresh, panel.Reload.RectangleToScreen(panel.Reload.ClientRectangle),
                "Manter a posição de Atualizar durante a leitura do histórico");
            WaitFor(() => panel.Runs.Items.Count == 3 && panel.Rows.VirtualListSize == 1, "Atualizar sem perder a execução");
            Check.Equal(2, panel.Runs.SelectedIndex, "Manter seleção por identidade depois de inserir nova execução");
            store.Clear();
            panel.Open(store, "");
            WaitFor(() => panel.Reload.Enabled && panel.Runs.Items.Count == 0, "Banco apagado fora da tela");
            Check.True(!panel.Erase.Enabled && panel.Rows.VirtualListSize == 0, "Remover também os dados anteriores da tela");
        }

        private static void LargeInventory(HistoryPanel panel, HistoryStore store)
        {
            store.Save(new HistoryRun { Folder = "", Kind = "Monitor", Status = "Pausado" },
                new HistoryData { Logs = new[] { new ActivityEntry("Monitor", "", "Pausado") } });
            panel.Open(store, "");
            WaitFor(() => panel.Rows.VirtualListSize == 1, "Consultar monitor sem pasta");
            Check.Equal(1, panel.Folders.Items.Count, "Não listar caminho vazio no filtro");
            var sample = new ActivityEntry("Arquivo", "src/app.js", "Sem alertas");
            var files = Enumerable.Repeat(sample, 60000).ToArray();
            files[59999] = new ActivityEntry("Arquivo", "src/ultimo.ts", "Sem alertas");
            store.Save(new HistoryRun { Folder = @"D:\Projetos\Grande", Kind = "Completa", FileCount = files.Length },
                new HistoryData { Files = files });
            panel.Open(store, @"D:\Projetos\Grande");
            WaitFor(() => panel.Files.Enabled, "Carregar inventário grande");
            panel.Files.PerformClick();
            Check.Equal(60000, panel.Rows.VirtualListSize, "Inventário completo sem limitar a 2 mil eventos");
            panel.Search.Text = "ULTIMO";
            WaitFor(() => panel.Rows.VirtualListSize == 1, "Pesquisar até o fim do inventário");
        }

        private static void InterruptedHistory(HistoryPanel panel, string root)
        {
            string broken = Directory.CreateDirectory(Path.Combine(root, "banco-invalido")).FullName;
            File.WriteAllText(Path.Combine(broken, "history.sqlite3"), "privado");
            panel.Open(new HistoryStore(broken), "");
            WaitFor(() => panel.Reload.Enabled, "Permitir tentar novamente após erro de consulta");
            Check.True(!panel.Erase.Enabled && panel.Notice.Text.Contains("Não foi possível") &&
                !panel.Notice.Text.Contains("privado") && !panel.Notice.Text.Contains(root),
                "Explicar indisponibilidade sem informar caminhos nem dados internos");
        }

        private static void WaitFor(Func<bool> ready, string message)
        {
            var watch = System.Diagnostics.Stopwatch.StartNew();
            while (!ready() && watch.ElapsedMilliseconds < 8000)
            {
                Application.DoEvents();
                Thread.Sleep(10);
            }
            Check.True(ready(), message);
        }
    }
}

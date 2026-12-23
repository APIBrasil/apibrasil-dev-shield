using System;
using System.Linq;
using System.Windows.Forms;

namespace DevShield
{
    // Limpar o painel não pode alterar a leitura usada pelo monitor e pelo histórico.
    internal static class DashboardClearTests
    {
        public static void Run()
        {
            using (var view = new Dashboard { ShowInTaskbar = false, Opacity = 0 })
            {
                view.Show();
                var buttons = view.Rows.Parent.Controls.OfType<Button>();
                var clear = buttons.SingleOrDefault(b => b.Text == "Limpar");
                Check.True(clear != null && clear.TabStop, "Oferecer Limpar na barra de alertas do painel");
                Check.True(!clear.Visible, "Não oferecer limpeza antes da primeira leitura");
                view.SetMonitor(@"D:\Projetos", "Monitorando", false, false);
                CheckEachArea(view, clear);
                CheckLargeArea(view, clear);
                CheckOverview(view, clear);
                CheckPreview(view, clear);
            }
        }

        private static Alert Example(Protection area, string path)
        {
            return new Alert(path, new Finding("Alto", "Alerta de teste", "Revise o arquivo.", "", area));
        }

        private static void CheckEachArea(Dashboard view, Button clear)
        {
            var scan = new ScanResult { FileCount = 8, Packages = new Package[0] };
            for (int i = 1; i < view.Areas.Items.Count; i++)
                scan.Alerts.Add(Example(view.Areas.AreaAt(i), "projeto\\arquivo-" + i));
            view.Display(scan, "", "", DateTime.Now);
            for (int i = 1; i < view.Areas.Items.Count; i++)
            {
                view.Areas.SelectedIndex = i;
                string area = view.Areas.Text;
                Check.True(clear.Visible && clear.Enabled && clear.AccessibleName.Contains(area),
                    "Identificar o alcance da limpeza em " + area);
                view.Rows.SelectedIndices.Clear();
                clear.PerformClick();
                Check.True(view.Rows.Items.Count == 0 && view.Selection == null && !clear.Visible &&
                    view.Areas.CountFor(view.Areas.Active) == 0, "Limpar mesmo sem uma linha selecionada em " + area);
                Check.Equal(8 - i, view.Areas.CountFor(Protection.Overview), "Preservar as demais áreas ao limpar " + area);
            }
            Check.True(view.Current == scan && scan.Alerts.Count == 8 && view.Overview.Files == 8,
                "Preservar o resultado original e os totais de arquivos");
        }

        private static void CheckLargeArea(Dashboard view, Button clear)
        {
            var scan = new ScanResult { FileCount = 3521, Packages = new Package[0] };
            scan.Coverage[Protection.Dependencies] = 3518;
            scan.Coverage[Protection.Composer] = scan.Coverage[Protection.Ecosystems] = 1;
            for (int i = 0; i < 3518; i++)
                scan.Alerts.Add(Example(Protection.Dependencies, @"projeto\" + i + @"\package-lock.json"));
            scan.Alerts.Add(Example(Protection.Composer, "composer.lock"));
            scan.Alerts.Add(new Alert("Cargo.lock", new Finding("Revisar", "Versão", "", "", Protection.Ecosystems)));
            scan.Alerts.Add(Example(Protection.Docker, "Dockerfile"));
            view.Display(scan, "OSV desativado", "Sem listas de URLs", DateTime.Now);
            view.Areas.SelectedItem = "Dependências";
            view.Level.SelectedIndex = 2;
            Check.True(view.Rows.VirtualMode && view.Rows.Items.Count == 3519, "Acessar a lista virtual filtrada completa");
            view.Size = view.MinimumSize;
            var details = view.Rows.Parent.Controls.OfType<Button>().Single(b => b.Text == "Ver detalhes");
            var path = view.Rows.Parent.Controls.OfType<FolderPath>().Single();
            Check.True(path.Right < clear.Left && clear.Right < details.Left && clear.Top == details.Top &&
                clear.Height == details.Height, "Separar o caminho e os botões na janela mínima");
            DesktopTests.Capture(view, "limpar-area");
            Check.True(view.SelectNextControl(view.Rows, true, true, true, false) && view.ActiveControl == clear,
                "Alcançar Limpar com Tab a partir da lista");
            var enter = Message.Create(clear.Handle, 0x100, (IntPtr)Keys.Enter, IntPtr.Zero);
            clear.PreProcessMessage(ref enter);
            Check.True(view.ActiveControl == view.Areas, "Voltar o foco ao menu de áreas após limpar pelo teclado");
            Check.True(view.Rows.Items.Count == 0 && !details.Visible && !path.Visible && view.Level.SelectedIndex == 0,
                "Limpar também a seleção e o filtro da área");
            DesktopTests.Capture(view, "area-limpa");
            view.Areas.SelectedIndex = 0;
            Check.True(view.Rows.Items.Count == 1 && view.Selection.RelativePath == "Dockerfile" &&
                view.Overview.High == 1 && view.Overview.Review == 0,
                "Incluir todas as dependências além do limite de linhas e fora do filtro");
            view.Areas.SelectedItem = "Dependências";
            Check.Equal(0, view.Rows.Items.Count, "Manter a limpeza ao navegar entre áreas");
            var undo = view.Rows.Parent.Controls.OfType<DashboardNotice>().Single().Action;
            Check.True(undo.Visible && undo.Text.Contains("Desfazer"), "Oferecer a última limpeza para desfazer");
            undo.PerformClick();
            Check.True(view.Rows.Items.Count == 3520 && view.Rows.Items[3519].Tag == scan.Alerts[3519],
                "Recuperar toda a área, inclusive a última ocorrência");
            var query = view.Rows.Parent.Controls.OfType<Panel>().SelectMany(p => p.Controls.OfType<TextBox>())
                .Single(b => b.AccessibleName.StartsWith("Buscar alertas"));
            query.Text = "CARGO.LOCK";
            Check.True(view.Rows.Items.Count == 1 && view.Selection.RelativePath == "Cargo.lock",
                "Buscar além das duas mil primeiras linhas sem distinguir maiúsculas");
            query.Clear();
            clear.PerformClick();
            view.Display(scan, "", "", DateTime.Now);
            Check.True(view.Areas.CountFor(Protection.Dependencies) == 3520 && clear.Visible,
                "A próxima verificação volta a exibir os problemas presentes");
        }

        private static void CheckOverview(Dashboard view, Button clear)
        {
            var scan = new ScanResult { FileCount = 4, SavedPackageCount = 12 };
            scan.Alerts.Add(Example(Protection.Credentials, @".github\workflows\build.yml"));
            scan.Alerts.Add(Example(Protection.Credentials, "config.js"));
            scan.Alerts.Add(Example(Protection.Team, "policy.json"));
            scan.Alerts.Add(new Alert("package-lock.json", new Finding("Crítico", "CVE-2026-1234", "OSV · exemplo", "")));
            view.BeginFolder(new HistoryRun { Dashboard = scan });
            view.Areas.SelectedItem = "Git";
            clear.PerformClick();
            Check.True(view.Areas.CountFor(Protection.Credentials) == 1 && view.Areas.CountFor(Protection.Overview) == 3,
                "Retirar o mesmo alerta de workflow das duas contagens sem ocultar outra credencial");
            view.Areas.SelectedIndex = 0;
            view.ToggleCoverage();
            Check.True(!clear.Visible, "Não sobrepor a ação à cobertura");
            view.ToggleCoverage();
            var cves = view.Rows.Parent.Controls.OfType<Button>().Single(b =>
                (b.AccessibleName ?? "").StartsWith("Filtrar CVEs"));
            cves.PerformClick();
            Check.True(view.Rows.Items.Count == 1 && clear.AccessibleName.Contains("todas as áreas"),
                "Explicar que Limpar na visão geral inclui alertas fora do filtro de CVEs");
            clear.PerformClick();
            var notice = view.Rows.Parent.Controls.OfType<DashboardNotice>().Single();
            Check.True(view.Rows.Items.Count == 0 && view.Overview.Cves == 0 && !cves.Visible &&
                view.Areas.CountFor(Protection.Credentials) == 0 && view.Areas.CountFor(Protection.Overview) == 0,
                "Limpar todas as áreas e alertas sem seção própria");
            Check.True(notice.Visible && notice.Controls.OfType<Label>().Any(l => l.Text.Contains("próxima verificação")),
                "Distinguir a limpeza visual de uma verificação sem riscos");
            Check.True(scan.Alerts.Count == 4 && view.Overview.Versions == 12, "Preservar a leitura salva");
            DesktopTests.Capture(view, "painel-limpo");
            view.BeginFolder(new HistoryRun { Dashboard = scan });
            Check.True(view.Rows.Items.Count == 4 && clear.Visible, "Descartar a limpeza ao carregar uma pasta");
        }

        private static void CheckPreview(Dashboard view, Button clear)
        {
            var local = new ScanResult { FileCount = 2, Packages = new Package[0] };
            local.Alerts.Add(Example(Protection.Dependencies, "package.json"));
            view.StartingScan(true);
            view.Display(local, "Consultando OSV", "", DateTime.Now);
            clear.PerformClick();
            var final = new ScanResult(local);
            final.Alerts.Add(new Alert("package-lock.json", new Finding("Crítico", "CVE-2026-1234", "OSV · exemplo", "")));
            view.Display(final, "OSV consultado", "", DateTime.Now);
            Check.True(view.Rows.Items.Count == 1 && view.Selection.IsCve && final.Alerts.Count == 2,
                "Exibir as novas CVEs sem restaurar alertas limpos na prévia da mesma verificação");
            view.StartingScan(false);
            view.Display(final, "OSV consultado", "", DateTime.Now);
            Check.Equal(2, view.Rows.Items.Count, "A próxima verificação incremental restaura os alertas persistentes");
        }
    }
}

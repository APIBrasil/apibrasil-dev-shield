using System;
using System.Drawing;
using System.Linq;
using System.Windows.Forms;

namespace DevShield
{
    internal static class OverviewTests
    {
        public static void Run()
        {
            CheckMetricDescriptions();
            CheckCoverageNavigation();
            CheckWaitingActivity();
            CheckLiveLayout();
            using (var view = new Dashboard())
            {
                Check.True(view.Overview.Files == null, "Não mostrar uma leitura inexistente como zero");
                view.SetMonitor(@"D:\www", "Verificando…", false, true);
                view.BeginFolder();
                view.StartingScan(true);
                view.SetSources("OSV ativado", "URLhaus sem lista");
                view.Journal.Write("Leitura", @"vendas\package-lock.json", "139 versões exatas");
                view.Journal.Write("Leitura", @"web\Dockerfile", "Configuração analisada");
                view.Journal.Write("Leitura", @"web\src\index.ts", "3 URLs encontradas");
                view.Journal.Write("Leitura", @"web\package.json", "12 versões exatas");
                view.Journal.Write("Leitura", @"catalogo\requirements.txt", "4 versões exatas");
                view.ShowProgress(new ScanProgressSnapshot(2148, 49, 8510, 402, 0, @"catalogo\requirements.txt"));
                Check.True(view.Overview.Files == 2148 && view.Overview.Versions == 402,
                    "Atualizar a visão geral antes do resultado local");
                Check.True(view.Activity.Latest == @"catalogo\requirements.txt", "Arquivo mais recente na frente");
                DesktopTests.Capture(view, "scanning");
                var scan = new ScanResult { FileCount = 49094, Manifests = 8910, Packages = new Package[6682],
                    UrlCount = 154811, Unresolved = 21, Incomplete = 2 };
                scan.Coverage[Protection.Dependencies] = 4361;
                scan.Coverage[Protection.Composer] = 130;
                scan.Coverage[Protection.Ecosystems] = 88;
                scan.Coverage[Protection.Credentials] = 30172;
                scan.Coverage[Protection.Git] = 32;
                scan.Coverage[Protection.Docker] = 19;
                scan.Coverage[Protection.Agents] = 5;
                scan.Alerts.Add(new Alert(@"vendas\package-lock.json", new Finding("Crítico",
                    "Pacote reportado como malicioso", "OSV · MAL-2025-22760. Interrompa o uso e investigue a instalação.",
                    "npm/http@0.0.1-security")));
                var advisory = new AdvisoryGroup("GHSA-35jh-r3h4-6jhm");
                advisory.Include(new AdvisoryInfo { Ids = new[] { "CVE-2021-23337" }, Score = 7.2,
                    Category = "Injeção de comandos", Fixed = "4.17.21" }, true);
                scan.Alerts.Add(new Alert(@"integrador\package-lock.json",
                    advisory.Describe(new Package("npm", "lodash", "4.17.20"), Protection.Dependencies)));
                scan.Alerts.Add(new Alert(@"integrador\src\config.js", new Finding("Revisar",
                    "Possível credencial no projeto", "Confira o arquivo localmente.", "", Protection.Credentials)));
                scan.Alerts.Add(new Alert(@"web\Dockerfile", new Finding("Revisar",
                    "Execução com privilégios", "Confira as permissões.", "", Protection.Docker)));
                scan.Alerts.Add(new Alert(@"web\package.json", new Finding("Revisar",
                    "Nome de pacote parecido", "Confira a grafia antes de instalar.", "npm/express", Protection.Typos)));
                view.SetMonitor(@"D:\www", "Monitorando", false, false);
                view.Display(scan, "OSV · GitHub Advisory · CISA KEV", "URLhaus · 12.044 URLs locais", DateTime.Now);
                Check.True(view.Overview.Files == 49094 && view.Overview.Versions == 6682 &&
                    view.Overview.Manifests == 8910 && view.Overview.Urls == 154811, "Indicadores da pasta inteira");
                Check.True(view.Overview.Critical == 1 && view.Overview.High == 1 && view.Overview.Review == 3,
                    "Agrupar níveis sem duplicar avisos");
                Check.Equal(4579, AreaMenu.FileCount(Protection.Dependencies, scan), "Somar gerenciadores uma vez");
                Check.Equal(5, view.Rows.Items.Count, "Manter todos os alertas abaixo dos indicadores");
                view.Opacity = 0;
                view.ShowInTaskbar = false;
                view.Show();
                view.Rows.Items[1].Selected = true;
                DesktopTests.Capture(view, "overview");
                var cves = view.Level.Parent.Controls.OfType<Button>().Single(b =>
                    (b.AccessibleName ?? "").StartsWith("Filtrar CVEs"));
                cves.PerformClick();
                Check.True(view.Rows.Items.Count == 1 && view.Selection.IsCve && view.Overview.Critical == 1,
                    "O filtro reúne as CVEs sem esconder os totais da pasta");
                cves.PerformClick();
                Check.Equal(5, view.Rows.Items.Count, "Restaurar as ocorrências das outras fontes");
                var summary = view.Overview.Controls.OfType<SeveritySummary>().SingleOrDefault();
                Check.True(summary != null && summary.AccessibleDescription.Contains("5 alertas"),
                    "Gráfico de níveis com o total acessível na visão geral");
                var buttons = summary.Controls.OfType<Button>().ToArray();
                Check.True(buttons.Length == 3 && buttons.All(b => b.TabStop && b.AccessibleName.Length > 0),
                    "Cada nível tem um atalho por teclado");
                var high = buttons.Single(b => b.AccessibleName.Contains("Altos"));
                high.PerformClick();
                Check.True(view.Level.SelectedIndex == 2 && view.Rows.Items.Count == 1 &&
                    view.Overview.Critical == 1, "Atalho de nível atualiza o filtro e preserva a distribuição");
                high.PerformClick();
                Check.Equal(5, view.Rows.Items.Count, "Clicar no nível de novo mostra a lista completa");
                var previousSize = view.Size;
                view.Size = view.MinimumSize;
                DesktopTests.Capture(view, "overview-compact");
                Check.True(view.Rows.ClientSize.Height >= 100 && buttons.All(b => summary.ClientRectangle.Contains(b.Bounds)),
                    "Gráfico, legenda e alertas cabem na janela mínima");
                view.ClientSize = new Size(1540, 920);
                DesktopTests.Capture(view, "overview-wide");
                view.Size = previousSize;
                view.Level.SelectedIndex = 1;
                Check.Equal(1, view.Rows.Items.Count, "Filtrar os alertas críticos");
                Check.Equal(3, view.Overview.Review, "Filtro não altera os totais da verificação");
                view.ToggleCoverage();
                Check.True(view.ShowingCoverage, "Ver cobertura sem perder o resumo");
                var coverage = view.Overview.Parent.Controls.OfType<CoveragePanel>().Single();
                var areas = coverage.Controls.OfType<Button>().Select(b => b.AccessibleName.Split(',')[0]);
                Check.True(areas.SequenceEqual(view.Areas.Items.Cast<string>().Skip(1)),
                    "Oferecer na cobertura somente as oito áreas específicas do menu lateral");
                DesktopTests.Capture(view, "coverage");
                var normal = view.Size;
                view.Size = view.MinimumSize;
                DesktopTests.Capture(view, "coverage-compact");
                view.Size = normal;
                view.Areas.SelectedItem = "Credenciais";
                Check.True(!view.ShowingCoverage && view.Level.SelectedIndex == 0 && view.Rows.Items.Count == 1,
                    "Abrir todos os alertas de uma área pelo menu lateral");
                view.Areas.SelectedItem = "Nomes parecidos";
                Check.True(view.Areas.Active == Protection.Typos && view.Rows.Items.Count == 1 &&
                    ((Alert)view.Rows.Items[0].Tag).Issue.Area == Protection.Typos, "Filtrar nomes parecidos pelo menu lateral");
                DesktopTests.Capture(view, "nomes-parecidos");
                view.Areas.SelectedIndex = 0;
                scan.Alerts.Add(new Alert("composer.json", new Finding("Revisar", "Mudança detectada", "", "", Protection.Trust)));
                scan.Alerts.Add(new Alert("package.json", new Finding("Revisar", "Política existente", "", "", Protection.Team)));
                view.Display(scan, "OSV consultado", "URLhaus sem lista", DateTime.Now);
                Check.True(view.Rows.Items.Count == 7 && view.Areas.CountFor(Protection.Overview) == 7,
                    "Preservar os alertas de regras já configuradas mesmo sem menu próprio");
                view.Display(new ScanResult { Packages = new Package[0], FileCount = 12 }, "OSV desativado",
                    "URLhaus sem lista", DateTime.Now);
                Check.True(view.Overview.Files == 12 && view.Overview.Critical == 0 && view.Overview.Review == 0,
                    "Zerar os alertas sem apagar os indicadores");
                DesktopTests.Capture(view, "clean");
                view.BeginFolder();
                Check.True(!view.Overview.Files.HasValue && view.Rows.Items.Count == 0, "Não misturar projetos");
                Check.Equal("", view.Activity.Latest, "Descartar o último arquivo ao trocar de pasta");
            }
        }

        private static void CheckMetricDescriptions()
        {
            using (var overview = new OverviewPanel())
            {
                Check.True(overview.AccessibleName.Contains("indisponível") && !overview.AccessibleName.Contains("—"),
                    "Explicar totais ainda desconhecidos sem depender da leitura da pontuação");
                overview.DuringScan(new ScanProgressSnapshot(1, 1, 0, 1, 0, "package.json"));
                Check.True(overview.AccessibleName.Contains("1 arquivo, 1 manifesto, 1 versão de pacote, 0 URLs encontradas"),
                    "Distinguir contagens unitárias e zero durante a leitura");
            }
        }

        private static void CheckCoverageNavigation()
        {
            using (var areas = new AreaMenu())
            using (var coverage = new CoveragePanel(areas) { Size = new Size(728, 248) })
            {
                var scan = new ScanResult { Packages = new Package[0] };
                scan.Coverage[Protection.Git] = 1;
                scan.Alerts.Add(new Alert("package.json", new Finding("Alto", "Aviso", "", "")));
                areas.UpdateCounts(scan.Alerts);
                coverage.UpdateData(scan);
                var entries = coverage.Controls.OfType<Button>().OrderBy(b => b.TabIndex).ToArray();
                var git = entries.Single(b => b.AccessibleName.StartsWith("Git,"));
                Check.True(git.AccessibleName.Contains("1 arquivo") && git.AccessibleName.Contains("0 alertas"),
                    "Distinguir uma área sem alertas de uma área sem arquivos");
                Check.True(entries.All(b => !String.IsNullOrWhiteSpace(b.AccessibleDescription)),
                    "Oferecer a explicação de cada área também sem passar o mouse");
                Check.True(entries.All(b => b.TabStop && coverage.ClientRectangle.Contains(b.Bounds) &&
                    b.Height >= 2 * b.Font.Height && entries.All(other => b == other || !b.Bounds.IntersectsWith(other.Bounds))),
                    "Preservar a navegação e o espaço para as duas linhas na cobertura compacta");
                CheckAlertLabel(entries[0]);
                git.PerformClick();
                Check.True(areas.Active == Protection.Git, "Abrir pelo teclado a área anunciada");
            }
        }

        private static void CheckAlertLabel(Button entry)
        {
            // Medir com reticências e largura zero encurta até a unidade de uma contagem pequena.
            using (var image = new Bitmap(entry.Width, entry.Height))
            {
                entry.DrawToBitmap(image, entry.ClientRectangle);
                int first = image.Width, last = 0;
                for (int x = image.Width / 2; x < image.Width; x++)
                    for (int y = 0; y < image.Height; y++)
                    {
                        var pixel = image.GetPixel(x, y);
                        if (pixel.R - pixel.B < (Theme.Amber.R - Theme.Amber.B) / 2) continue;
                        first = Math.Min(first, x);
                        last = x;
                    }
                Check.True(last - first >= TextRenderer.MeasureText("alerta", entry.Font, Size.Empty,
                    TextFormatFlags.NoPadding).Width, "Exibir a unidade da contagem de alertas até na cobertura compacta");
            }
        }

        private static void CheckWaitingActivity()
        {
            using (var recent = new RecentActivity())
            {
                var log = new ActivityJournal();
                recent.Reset(log);
                log.Write("Monitor", "", "Iniciando");
                recent.RefreshFrom(log, "");
                Check.True(!String.IsNullOrWhiteSpace(recent.AccessibleDescription) && recent.Latest == "",
                    "Anunciar a busca antes do primeiro arquivo sem registrar um caminho fictício");
            }
        }

        private static void CheckLiveLayout()
        {
            using (var view = new Dashboard())
            {
                const string folder = @"D:\www\projetos\desenvolvimento\plataforma\aplicativos\clientes\loja";
                const string latest = @"painel\frontend\src\components\pedidos\detalhes\pagamento\CheckoutForm.vue";
                view.SetMonitor(@"D:\www", "Verificando…", false, true);
                view.BeginFolder();
                view.SetSources("OSV ativado", "URLhaus sem lista");
                view.Journal.Write("Leitura", "Dockerfile", "Configuração analisada");
                view.Journal.Write("Leitura", @"api\src\Services\Pedidos.cs", "Arquivo analisado");
                view.Journal.Write("Leitura", @"site\public\assets\vendor\app-83fe4d.js", "Arquivo analisado");
                view.Journal.Write("Leitura", @"api\composer.lock", "139 versões exatas");
                view.Journal.Write("Leitura", @"painel\package.json", "12 versões exatas");
                view.Journal.Write("Leitura", latest, "3 URLs encontradas");
                view.ShowProgress(new ScanProgressSnapshot(58649, 47, 11500, 2606, 12, latest));
                view.SetTransfer("Baixando a lista do URLhaus…", false);
                DesktopTests.Capture(view, "scanning-files");
                view.SetMonitor(folder, "Verificando…", false, true);
                view.ClientSize = new Size(1440, 900);
                DesktopTests.Capture(view, "scanning-wide");
                view.Size = view.MinimumSize;
                DesktopTests.Capture(view, "scanning-compact");

                string description = view.Activity.AccessibleDescription;
                Check.True(description.Contains(latest) && description.Contains("3 URLs encontradas") &&
                    description.Contains(@"painel\package.json"), "Anunciar caminho completo e resultado dos arquivos recentes");
                var bar = view.Choose.Parent;
                var state = bar.Controls.Cast<Control>().SingleOrDefault(c => c.AccessibleRole == AccessibleRole.StatusBar);
                Check.True(state != null && state.Text == "Verificando…", "Identificar o estado junto da pasta monitorada");
                view.SetMonitor(folder, "Pasta indisponível", true, false);
                var path = bar.Controls.Cast<Control>().Single(c => c.Text == folder);
                Check.True(!state.Bounds.IntersectsWith(path.Bounds) && state.Right <= view.Choose.Left &&
                    state.Width >= TextRenderer.MeasureText(state.Text, state.Font).Width,
                    "Manter o aviso completo entre o caminho longo e as ações na janela mínima");
                view.Notice("Confira o acesso à pasta e clique em Retomar, ou escolha outra pasta.");
                DesktopTests.Capture(view, "paused-compact");
                view.BeginFolder();
                Check.Equal("", view.Activity.AccessibleDescription, "Limpar também os caminhos anunciados ao trocar de pasta");
            }
        }
    }
}

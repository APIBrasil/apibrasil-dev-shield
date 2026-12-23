using System;
using System.Linq;
using System.Windows.Forms;

namespace DevShield
{
    internal static class AlertBrowserTests
    {
        public static void Run()
        {
            Check.Equal("Cache", AlertBrowser.Origin(@"Users\dev\go\pkg\mod\lib\test\package.json"), "Cache Go com testes");
            Check.Equal("Biblioteca", AlertBrowser.Origin(@"api\node_modules\lib\src\file.js"), "Código da biblioteca");
            Check.Equal("Projeto", AlertBrowser.Origin(@"api\contest\vendor-tools\a.js"), "Distinguir segmentos completos");
            Check.Equal("Teste", AlertBrowser.Origin(@"app\tests\auth.js"), "Pasta de testes");
            Check.Equal("Exemplo", AlertBrowser.Origin(@"app\examples\auth.js"), "Exemplo");
            var scan = new ScanResult { Packages = new Package[0] };
            var issue = new Finding("Alto", "CVE-2026-1234 · Falha", "OSV · exemplo", "npm/demo@1.0");
            scan.Alerts.Add(new Alert(@"apps\um\package.json", issue));
            scan.Alerts.Add(new Alert(@"apps\um\package-lock.json", issue));
            scan.Alerts.Add(new Alert(@"apps\dois\package-lock.json", issue));
            scan.Alerts.Add(new Alert(@"apps\um\package.json", new Finding("Alto", issue.Title, issue.Detail, "npm/demo@2.0")));
            var browser = new AlertBrowser();
            var packages = browser.Groups(scan, scan.Alerts, false);
            Check.True(packages.Count == 2 && packages.Values.Max() == 3, "Agrupar por CVE e versão entre projetos");
            var projects = browser.Groups(scan, scan.Alerts, true);
            Check.True(projects.Count == 2 && projects[@"apps\um"] == 3, "Separar projetos aninhados");
            browser.Group = @"apps\dois";
            browser.ByProject = true;
            Check.Equal(1, scan.Alerts.Count(a => browser.Matches(scan, a)), "Abrir o grupo até a ocorrência individual");
            browser.Reset();
            browser.Text = "cve-2026-1234";
            Check.Equal(4, scan.Alerts.Count(a => browser.Matches(scan, a)), "Buscar pelo identificador");
            browser.Text = "demo@2";
            Check.Equal(1, scan.Alerts.Count(a => browser.Matches(scan, a)), "Buscar pela versão");
            browser.Reset();
            browser.OnlyNew = true;
            browser.IsNew = a => a == scan.Alerts[2];
            browser.Source = "Projeto";
            browser.Text = "CVE-2026";
            Check.True(scan.Alerts.Single(a => browser.Matches(scan, a)) == scan.Alerts[2], "Combinar origem, CVE e novos");
            using (var view = new Dashboard { ShowInTaskbar = false, Opacity = 0 })
            {
                view.Show();
                scan.Alerts.Add(new Alert(@"apps\um\tests\package.json", issue));
                view.Display(scan, "OSV consultado", "", DateTime.Now);
                var origins = view.FilterOptions().Items.OfType<ToolStripMenuItem>().Single(i => i.Text == "Origem");
                origins.DropDownItems.OfType<ToolStripMenuItem>().Single(i => i.Text == "Teste").PerformClick();
                Check.True(view.Rows.Items.Count == 1 && view.Selection == scan.Alerts.Last(), "Abrir menu e filtrar origem");
                view.FilterOptions().Items.OfType<ToolStripMenuItem>().Single(i => i.Text == "Limpar filtros").PerformClick();
                view.SelectGroup(true, @"apps\dois");
                Check.True(view.Rows.Items.Count == 1 && view.Selection == scan.Alerts[2] &&
                    !view.FilterOptions().Items.OfType<ToolStripMenuItem>().Any(i => i.Text.StartsWith("Agrupar") && i.Enabled),
                    "Impedir que um segundo grupo inclua a mesma CVE de outro projeto");
                view.FilterOptions().Items.OfType<ToolStripMenuItem>().Single(i => i.Text == "Sair do grupo").PerformClick();
                Check.True(view.Rows.Items.Count == 5 && view.Selection == scan.Alerts[2], "Preservar seleção ao sair do grupo");
            }
        }
    }
}

using System;
using System.Drawing;
using System.Windows.Forms;

namespace DevShield
{
    internal static class PackageLinkTests
    {
        public static void Run()
        {
            const string npm = "https://www.npmjs.com/package/http/v/0.0.1-security";
            Check.Equal(npm, PackageLink.For("npm/http@0.0.1-security"), "Abrir a versão indicada no alerta do npm");
            Check.Equal("https://www.npmjs.com/package/@app/core/v/2.1.3",
                PackageLink.For("npm/@app/core@2.1.3"), "Escopo npm");
            Check.Equal("https://www.npmjs.com/package/@app/util/v/1.0.1",
                PackageLink.For("@app/util@1.0.1"), "Rótulo npm de script de instalação");
            Check.Equal("https://pypi.org/project/my-package/1.3.2rc2/",
                PackageLink.For("PyPI/my_package@1.3.2rc2"), "Projeto Python normalizado");
            Check.Equal("https://packagist.org/packages/monolog/monolog#3.8.1",
                PackageLink.For("Packagist/monolog/monolog@3.8.1"), "Pacote do Composer");
            Check.Equal("https://pkg.go.dev/golang.org/x/text@v0.22.0",
                PackageLink.For("Go/golang.org/x/text@0.22.0"), "Módulo Go");
            Check.Equal("https://www.nuget.org/packages/Newtonsoft.Json/13.0.3",
                PackageLink.For("NuGet/Newtonsoft.Json@13.0.3"), "Versão NuGet");
            Check.Equal("https://crates.io/crates/serde/1.0.219",
                PackageLink.For("crates.io/serde@1.0.219"), "Crate de Rust");
            Check.Equal("https://www.npmjs.com/package/@app/lib",
                PackageLink.For("npm/@app/lib"), "Nome npm identificado sem uma versão");
            Check.Equal("https://pypi.org/project/py-sample/",
                PackageLink.For("PyPI/py_sample"), "Nome do Python sem versão");
            foreach (string bad in new[] { "", null, "npm/", "npm/../x@0.0.1", "npm/@me/..@3.1.4",
                "https://host.invalid/a@1.1.1", "PyPI/projeto@1/../../arquivo", "npm/p@^1.1.1",
                "npm/pkg@1.2.3?key=abc", "foo@1.2.3\r\n", "npm/abc@1.2.3#dest", "PyPI/http@1%2f2",
                "Go/evil.invalid/..@1.2.3", "crates.io/../../hello@2.0.0", "NuGet/abc@1.2.3?c",
                "foo", "Packagist/mail@domain.invalid/x@1.0.0", "NuGet/../p", "Go/https://site",
                @"npm/file\\nome@1.0.0", "pypi/foo@1.2.3", "npm/a@npm:b@1.0.0", "npm/what@1.2.3 &" })
                Check.True(PackageLink.For(bad) == null, "Sem links para origens e versões inválidas");
            using (var view = new Dashboard())
            {
                string destination = null;
                view.Navigate = url => destination = url;
                var result = new ScanResult { Packages = new Package[1], FileCount = 1 };
                result.Alerts.Add(new Alert("package-lock.json",
                    new Finding("Crítico", "Pacote reportado como malicioso", "OSV · MAL-2025-22760", "npm/http@0.0.1-security")));
                result.Alerts.Add(new Alert("boot.pth", new Finding("Revisar", "Verificar", "Revisar inicialização", "")));
                var handle = view.Rows.Handle;
                view.Display(result, "", "", DateTime.Now);
                var cells = view.Rows.Items[0].SubItems;
                Check.True(destination == null, "Não navegar ao exibir um alerta");
                Check.True(view.PackageAt(Inside(cells[1])) == null && view.PackageAt(Inside(cells[3])) == null,
                    "Somente a coluna Pacote é um link");
                Check.Equal(npm, view.PackageAt(Inside(cells[2])), "Clique na coluna do pacote");
                Check.True(view.PackageAt(Inside(view.Rows.Items[1].SubItems[2])) == null,
                    "Sem link onde o pacote é desconhecido");
                Check.True(view.Rows.ContextMenuStrip != null, "Ações de copiar linha e link");
                view.OpenPackage(view.PackageAt(Inside(cells[2])));
                Check.Equal(npm, destination, "Abrir URL oficial no navegador padrão apenas sob ação do usuário");
            }
        }

        private static Point Inside(ListViewItem.ListViewSubItem cell)
        {
            return new Point(cell.Bounds.Left + 5, cell.Bounds.Top + 6);
        }
    }
}

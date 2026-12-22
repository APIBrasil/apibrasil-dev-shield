using System;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Windows.Forms;

namespace DevShield
{
    internal static class AlertLocationTests
    {
        public static void Run()
        {
            var root = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "shield-location-" + Guid.NewGuid()));
            try
            {
                LocateSelectedFile(root);
                DisableUnavailablePaths(root);
                RestrictExtensionPaths(root);
            }
            finally { root.Delete(true); }
        }

        private static Alert FileAlert(string path, Protection area = Protection.Credentials)
        {
            return new Alert(path, new Finding("Revisar", "Conferir arquivo", "Revisar localmente.", "", area));
        }

        // A ação deve acompanhar a linha selecionada, inclusive pelo botão direito.
        private static void LocateSelectedFile(DirectoryInfo root)
        {
            var scan = new ScanResult { Root = root.FullName, Packages = new Package[0], FileCount = 2 };
            File.WriteAllText(Path.Combine(root.FullName, ".env"), "");
            scan.Alerts.Add(FileAlert(".env"));
            string other = Path.Combine(root.CreateSubdirectory("São Paulo, 100% & CI").FullName, "build.cmd");
            File.WriteAllText(other, "");
            scan.Alerts.Add(FileAlert(@"São Paulo, 100% & CI\build.cmd"));
            using (var view = new Dashboard { Opacity = 0, ShowInTaskbar = false })
            {
                string selected = null;
                view.Explorer.Open = delegate(IntPtr item, uint count, IntPtr children, uint flags)
                {
                    var path = new StringBuilder(260);
                    Check.True(count == 0 && children == IntPtr.Zero && flags == 0 && SHGetPathFromIDListW(item, path),
                        "Selecionar o item completo no Explorador sem pedir execução ou edição");
                    selected = path.ToString();
                    return 0;
                };
                view.Show();
                view.Display(scan, "", "", DateTime.Now);
                var menu = view.Rows.ContextMenuStrip.Items.OfType<ToolStripMenuItem>()
                    .SingleOrDefault(item => item.ShortcutKeyDisplayString == "Ctrl+Shift+E");
                Check.True(menu != null && menu.Enabled, "Menu de contexto para localizar o arquivo do alerta");
                var button = view.Rows.Parent.Controls.OfType<Button>().SingleOrDefault(b => b.Text == menu.Text);
                Check.True(button != null && button.Visible && button.Enabled, "Botão de localização acessível na seleção");
                Check.True(selected == null, "Não abrir o Explorador ao exibir os alertas");
                string env = Path.Combine(root.FullName, ".env");
                using (File.Open(env, FileMode.Open, FileAccess.ReadWrite, FileShare.None)) button.PerformClick();
                Check.True(String.Equals(env, selected, StringComparison.OrdinalIgnoreCase), "Localizar .env mesmo sem permissão para abrir o conteúdo");
                var row = view.Rows.Items[1].Bounds;
                Raise(view.Rows, "OnMouseDown", new MouseEventArgs(MouseButtons.Right, 1, row.Left + 4, row.Top + 4, 0));
                Check.True(view.Selection == scan.Alerts[1], "O menu deve acompanhar o item clicado, mesmo sem clique esquerdo");
                Check.True(String.Equals(env, selected, StringComparison.OrdinalIgnoreCase), "O clique direito só seleciona a linha");
                menu.PerformClick();
                Check.True(String.Equals(other, selected, StringComparison.OrdinalIgnoreCase), "Preservar Unicode, porcentagem, vírgula e espaços no caminho do script");
                selected = null;
                Raise(view.Rows, "OnKeyDown", new KeyEventArgs(Keys.Control | Keys.Shift | Keys.E));
                Check.True(String.Equals(other, selected, StringComparison.OrdinalIgnoreCase), "Ctrl+Shift+E deve selecionar o arquivo da linha atual");
                selected = null;
                File.Delete(other);
                var key = new KeyEventArgs(Keys.Control | Keys.Shift | Keys.E);
                Raise(view.Rows, "OnKeyDown", key);
                Check.True(key.SuppressKeyPress && !button.Enabled && !menu.Enabled && selected == null,
                    "Ctrl+Shift+E deve conferir se o arquivo ainda existe entre a seleção e o comando");
            }
        }

        [DllImport("shell32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern bool SHGetPathFromIDListW(IntPtr item, StringBuilder path);

        private static void Raise(Control source, string method, EventArgs args)
        {
            typeof(Control).GetMethod(method, BindingFlags.Instance | BindingFlags.NonPublic)
                .Invoke(source, new object[] { args });
        }

        // O caminho do alerta pode vir de uma leitura anterior ou identificar uma mensagem sem arquivo.
        private static void DisableUnavailablePaths(DirectoryInfo root)
        {
            var project = root.CreateSubdirectory("app");
            project.CreateSubdirectory("src");
            File.WriteAllText(Path.Combine(project.FullName, "Dev Shield"), "");
            File.WriteAllText(Path.Combine(project.FullName, "package.json"), "{}");
            var scan = new ScanResult { Root = project.FullName + "\\", Packages = new Package[0] };
            foreach (var relative in new[] { "removed.json", "Dev Shield", "src", @"..\.env", "../.env",
                @"src\..\package.json", "package.json.", "package.json ", "package.json:stream", "NUL",
                "package.json\n", @"\\invalido\pasta\package.json", @"\\?\C:\arquivo", @"\package.json",
                "https://host.invalid", @"%USERPROFILE%\.vscode\extensions\invalido\package.json",
                Path.Combine(root.FullName, ".env"), "src//file.txt" })
                scan.Alerts.Add(FileAlert(relative));
            using (var view = new Dashboard { Opacity = 0, ShowInTaskbar = false })
            {
                view.Show();
                view.Display(scan, "", "", DateTime.Now);
                var menu = view.Rows.ContextMenuStrip.Items.OfType<ToolStripMenuItem>()
                    .Single(item => item.ShortcutKeyDisplayString == "Ctrl+Shift+E");
                var button = view.Rows.Parent.Controls.OfType<Button>().Single(b => b.Text == menu.Text);
                foreach (ListViewItem item in view.Rows.Items)
                {
                    item.Selected = true;
                    Check.True(!button.Enabled && !menu.Enabled, "Não apontar para um arquivo inválido ou removido");
                }
                view.Rows.SelectedItems.Clear();
                Check.True(!button.Visible, "Não mostrar uma ação sem alerta selecionado");
            }
        }

        // O atalho externo do VS Code é limitado ao manifesto autorizado pelo índice.
        private static void RestrictExtensionPaths(DirectoryInfo root)
        {
            var project = root.CreateSubdirectory("project");
            var extensions = root.CreateSubdirectory(@".vscode\extensions");
            var extension = extensions.CreateSubdirectory("publisher.sample-1.0");
            string manifest = Path.Combine(extension.FullName, "package.json");
            File.WriteAllText(manifest, "{}");
            File.WriteAllText(Path.Combine(extension.FullName, "other.json"), "{}");
            File.WriteAllText(Path.Combine(extensions.Parent.FullName, "package.json"), "{}");
            const string prefix = @"%USERPROFILE%\.vscode\extensions\";
            const string relative = prefix + @"publisher.sample-1.0\package.json";
            Check.Equal(manifest, AlertLocation.Resolve(project.FullName, FileAlert(relative, Protection.Extensions),
                extensions.FullName), "Localizar o manifesto do VS Code na pasta de extensões");
            Check.True(AlertLocation.Resolve(project.FullName, FileAlert(relative), extensions.FullName) == null,
                "Não redirecionar alertas comuns à pasta de extensões");
            foreach (var path in new[] { prefix + @"publisher.sample-1.0\other.json", prefix + @"..\package.json",
                prefix + @"publisher.sample-1.0\..\publisher.sample-1.0\package.json" })
                Check.True(AlertLocation.Resolve(project.FullName, FileAlert(path, Protection.Extensions), extensions.FullName) == null,
                    "Recusar referências externas fora do escopo do índice");
            foreach (var folder in new[] { null, "", "..", @"\\invalido\pasta", project.FullName + @"\.." })
                Check.True(AlertLocation.Resolve(folder, FileAlert(".env")) == null, "Não usar uma raiz ambígua ou remota");
        }
    }
}

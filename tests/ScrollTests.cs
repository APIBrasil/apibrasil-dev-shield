using System;
using System.Linq;
using System.Windows.Forms;
using System.Runtime.InteropServices;

namespace DevShield
{
    internal static class ScrollTests
    {
        [DllImport("user32.dll")]
        private static extern IntPtr SendMessage(IntPtr handle, int message, IntPtr wparam, IntPtr lparam);

        public static void Run()
        {
            Application.EnableVisualStyles();
            using (var view = new Dashboard { ShowInTaskbar = false, Opacity = 0 })
            {
                view.Show();
                var result = new ScanResult { FileCount = 60028, Packages = new Package[0], Manifests = 55 };
                for (int i = 0; i < 3265; i++)
                    result.Alerts.Add(new Alert("arquivo-" + i + ".js",
                        new Finding("Alto", "Possível credencial", "Confira o arquivo.", "", Protection.Credentials)));
                view.Display(result, "OSV desativado", "Listas locais", DateTime.Now);
                Check.Equal(result.Alerts.Count, view.Rows.Items.Count, "Exibir todas as linhas disponíveis");
                var list = view.Rows;
                const int getExtendedStyle = 0x1037, doubleBuffer = 0x10000;
                Check.True((SendMessage(list.Handle, getExtendedStyle, IntPtr.Zero, IntPtr.Zero).ToInt64() & doubleBuffer) != 0,
                    "Desenhar as linhas em buffer para evitar quadros em branco na rolagem");
                var menu = view.Areas;
                Check.True(menu.Visible && menu.Items.Cast<string>().SequenceEqual(new[] {
                    "Visão geral", "Dependências", "Nomes parecidos", "Scripts externos", "Credenciais",
                    "Agentes de IA e MCP", "Git", "Extensões VS Code", "Docker"
                }), "Manter apenas as nove áreas do menu lateral, de Visão geral a Docker");
                var normal = view.Size;
                view.Size = view.MinimumSize;
                Check.True(menu.ClientSize.Height >= menu.ItemHeight * menu.Items.Count &&
                    menu.RectangleToScreen(menu.ClientRectangle).Right < list.RectangleToScreen(list.ClientRectangle).Left,
                    "Exibir todas as áreas à esquerda da tabela até na janela mínima");
                var levels = view.Overview.Controls.OfType<SeveritySummary>().Single();
                Check.True(levels.Visible && levels.RectangleToScreen(levels.ClientRectangle).Bottom <=
                    view.Level.RectangleToScreen(view.Level.ClientRectangle).Top,
                    "Manter o gráfico e os totais acima do filtro na janela mínima");
                view.Size = normal;
                var first = list.TopItem.Index;
                const int wheel = 0x020A;
                for (int i = 0; i < 8; i++)
                    SendMessage(list.Handle, wheel, new IntPtr(-120 << 16), IntPtr.Zero);
                Check.True(list.TopItem.Index > first, "Rolar os alertas com o mouse");
                var top = list.TopItem.Tag;
                view.Display(result, "OSV desativado", "Listas locais", DateTime.Now);
                Check.True(list.TopItem.Tag == top, "Atualizar a leitura sem voltar ao início da lista");
                SendMessage(view.Areas.Handle, wheel, new IntPtr(-120 << 16), IntPtr.Zero);
                Check.Equal(0, view.Areas.SelectedIndex, "Rolar sobre o menu lateral mantém a área selecionada");
                DesktopTests.Capture(view, "scroll-alerts");
                list.Items[3264].Selected = true;
                list.EnsureVisible(3264);
                top = list.TopItem.Tag;
                view.Display(result, "OSV desativado", "Listas locais", DateTime.Now);
                Check.True(list.TopItem.Tag == top && view.Selection == result.Alerts.Last(),
                    "Manter a última ocorrência e a rolagem além de duas mil linhas");
                const int keyDown = 0x0100;
                menu.Focus();
                SendMessage(menu.Handle, keyDown, (IntPtr)Keys.Down, IntPtr.Zero);
                Check.True(view.Areas.Active == Protection.Dependencies && list.Items.Count == 0,
                    "Navegar com a seta para baixo também filtra os alertas");
            }
        }
    }
}

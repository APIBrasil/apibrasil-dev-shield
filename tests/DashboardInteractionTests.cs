using System;
using System.Drawing;
using System.Linq;
using System.Windows.Forms;

namespace DevShield
{
    internal static class DashboardInteractionTests
    {
        public static void Run()
        {
            CheckQuarantineNotice();
            CheckDetails();
            using (var view = new Dashboard { ShowInTaskbar = false, Opacity = 0 })
            {
                view.Show();
                view.Size = view.MinimumSize;
                var folder = view.Choose.Parent.Controls.OfType<FolderPath>().Single();
                var state = view.Choose.Parent.Controls.OfType<MonitorStatus>().Single();
                Check.True(folder.Right < view.Choose.Left && !folder.Bounds.IntersectsWith(state.Bounds) &&
                    TextRenderer.MeasureText(folder.Text, folder.Font).Width <= folder.Width,
                    "Mostrar a orientação inicial inteira na menor janela");
                DesktopTests.Capture(view, "start-compact");
                view.SetMonitor(@"D:\Projetos\Clientes\Aplicativo\Serviços\Loja", "Verificando…", false, true);
                Check.True(state.ForeColor != Theme.Mint && folder.Right < view.Choose.Left,
                    "Distinguir leitura em curso do monitoramento ocioso");
                view.SetMonitor(@"D:\Projetos", "Monitorando", false, false);
                var scan = new ScanResult { FileCount = 2, Packages = new Package[0] };
                scan.Alerts.Add(new Alert(@"api\sample.js",
                    new Finding("Alto", "Script externo", "Confira a origem.", "", Protection.Scripts)));
                view.Display(scan, "OSV desativado", "Sem listas de URLs", DateTime.Now);
                Check.Equal(0, view.Rows.Columns[2].Width, "Devolver o espaço da coluna de pacotes quando vazia");
                var details = view.Rows.Parent.Controls.OfType<Button>().SingleOrDefault(b => b.Text == "Ver detalhes");
                Check.True(details != null && details.Visible && details.TabStop,
                    "Oferecer acesso visível aos detalhes do alerta selecionado");
                view.Rows.SelectedItems.Clear();
                Check.True(!details.Visible && !view.Rows.Parent.Controls.OfType<Label>().Any(
                    label => label.Visible && label.Text == "Confira a origem."), "Não exibir informações da seleção anterior");
                view.Level.SelectedIndex = 1;
                DesktopTests.Capture(view, "filtered-empty");
                var notice = view.Rows.Parent.Controls.OfType<DashboardNotice>().Single();
                Check.True(notice.Action.Visible && notice.ClientRectangle.Contains(notice.Action.Bounds),
                    "Exibir Limpar filtros por inteiro quando o filtro estiver vazio na janela mínima");
                view.Level.Focus();
                Press(view.Level, Keys.Escape);
                Check.True(view.Level.SelectedIndex == 0 && view.Rows.Items.Count == 1 && details.Visible,
                    "Esc remove o filtro sem sair da área atual");
                view.ClientSize = new Size(1200, 760);
                for (int i = 0; i < 8; i++)
                    scan.Alerts.Add(new Alert(@"api\" + i + @"\package.json",
                        new Finding("Alto", "Dependência", "Confira a origem.", "npm/cliente@1.0.0")));
                view.Display(scan, "OSV desativado", "Sem listas de URLs", DateTime.Now);
                view.Size = view.MinimumSize;
                Check.True(view.Rows.Columns[2].Width > 0 && view.Rows.ClientSize.Height == view.Rows.Height,
                    "Mostrar pacotes sem criar uma barra horizontal ao reduzir a janela");
                view.Areas.SelectedItem = "Scripts externos";
                Check.True(view.Rows.Columns[2].Width == 0 && view.Rows.Items.Count == 1,
                    "Recalcular o espaço ao trocar de área sem redimensionar");
                view.Areas.SelectedIndex = 0;
                Check.True(view.Rows.Columns[2].Width > 0 && view.Rows.ClientSize.Height == view.Rows.Height,
                    "Restaurar a coluna e manter a rolagem vertical ao voltar ao painel");
                view.OpenLogs();
                view.Logs.Search.Text = "arquivo";
                view.Options.Focus();
                Press(view.Options, Keys.Control | Keys.F);
                Check.True(view.Logs.Search.Focused && view.Logs.Search.SelectedText == "arquivo",
                    "Ctrl+F permite substituir a busca mesmo com foco na barra superior");
            }
            CheckScanResults();
        }

        private static void CheckDetails()
        {
            using (var dialog = new DetailDialog("Detalhes do alerta", "Script externo", "Alto",
                "Confira a origem.\nRevise o arquivo antes de executar.", @"api\script.js", Theme.Amber)
                { ShowInTaskbar = false, Opacity = 0 })
            {
                dialog.Show();
                DesktopTests.Capture(dialog, "alert-details");
                dialog.Size = dialog.MinimumSize;
                var fields = dialog.Controls.OfType<Panel>().SelectMany(p => p.Controls.OfType<TextBox>()).ToList();
                Check.True(fields.Count == 2 && fields.All(f => f.ReadOnly && f.Visible && f.TabStop),
                    "Permitir selecionar e copiar a descrição e o arquivo sem editá-los");
                Check.True(fields[0].Lines.Length == 2 && fields[1].Text == @"api\script.js",
                    "Preservar as quebras de linha e o caminho completo");
                Check.True(dialog.CancelButton != null && fields[1].Parent.Bottom < ((Button)dialog.CancelButton).Parent.Top,
                    "Manter o caminho acima do rodapé ao reduzir os detalhes");
            }
        }

        private static void CheckQuarantineNotice()
        {
            var path = System.IO.Path.Combine(System.IO.Path.GetTempPath(), Guid.NewGuid().ToString("N"));
            using (var dialog = new QuarantineDialog(new PackageQuarantine(path)) { ShowInTaskbar = false, Opacity = 0 })
            {
                dialog.Show();
                var notice = dialog.Controls.OfType<DashboardNotice>().Single();
                Check.True(notice.Visible && notice.Bottom <= dialog.Restore.Parent.Top,
                    "A mensagem de quarentena vazia fica acima do rodapé");
            }
        }

        private static void CheckScanResults()
        {
            using (var form = new Form { ShowInTaskbar = false, Opacity = 0 })
            {
                var panel = Theme.Place(form, new ScanResultsPanel(), 0, 0, 744, 440);
                form.Show();
                var result = new ManualScanResult { FileCount = 1 };
                result.Alerts.Add(new Alert("app.js", new Finding("Alto", "Script", "Confira o arquivo.", "")));
                panel.Display(result);
                var list = panel.Controls.OfType<ListView>().Single();
                Check.True(list.OwnerDraw && list.AccessibleDescription.Contains("Enter"),
                    "Identificar o nível e oferecer detalhes também na varredura manual");
            }
        }

        private static void Press(Control control, Keys keys)
        {
            var message = Message.Create(control.Handle, 0x100, (IntPtr)(keys & Keys.KeyCode), IntPtr.Zero);
            var method = typeof(Control).GetMethod("ProcessCmdKey",
                System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
            method.Invoke(control, new object[] { message, keys });
        }
    }
}

using System;
using System.IO;
using System.Linq;
using System.Threading;
using System.Windows.Forms;

namespace DevShield
{
    internal static class ScanDialogTests
    {
        public static void Run()
        {
            var previous = SynchronizationContext.Current;
            var root = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "shield-options-" + Guid.NewGuid()));
            try
            {
                var store = new SettingsStore(root.CreateSubdirectory("data").FullName);
                var appFolder = root.CreateSubdirectory("app");
                File.WriteAllText(Path.Combine(appFolder.FullName, "startup.pth"), "import example");
                using (var app = new ShieldContext(store, false))
                {
                    app.View.Opacity = 0;
                    app.View.ShowInTaskbar = false;
                    app.View.Show();
                    app.View.Scan.PerformClick();
                    var dialog = app.View.OwnedForms.OfType<ScanDialog>().Single();
                    dialog.Opacity = 0;
                    int notices = 0;
                    dialog.BackgroundCompleted += result => notices++;
                    Check.True(dialog.Quarantine.Checked && dialog.Pdf.Checked && !dialog.Osv.Checked,
                        "Quarentena e PDF marcados sem ativar consultas externas");
                    Check.True(dialog.Folder.Checked && !dialog.StartScan.Enabled, "Exigir um destino antes de iniciar");
                    dialog.Computer.Checked = true;
                    WaitUntil(() => dialog.StartScan.Enabled);
                    Check.Equal(ScanScope.Computer, dialog.Selection().Scope, "PC completo sem exigir pasta monitorada");
                    Capture(dialog, "scan-pc");
                    dialog.Drive.Checked = true;
                    WaitUntil(() => dialog.StartScan.Enabled);
                    Check.True(dialog.Drives.Visible && dialog.Drives.Items.Count > 0, "Exibir as unidades disponíveis");
                    Check.Equal(ScanScope.Drive, dialog.Selection().Scope, "Respeitar a unidade selecionada");
                    Capture(dialog, "scan-drive");
                    dialog.Folder.Checked = true;
                    dialog.FolderPath.Text = appFolder.FullName;
                    Capture(dialog, "scan-folder");
                    dialog.Quarantine.Checked = dialog.Pdf.Checked = false;
                    dialog.StartScan.PerformClick();
                    WaitUntil(() => dialog.Result != null && dialog.StartScan.Enabled);
                    Check.True(dialog.Controls.OfType<ScanResultsPanel>().Single().Visible,
                        "A lista de resultados substitui a configuração ao finalizar");
                    Check.True(!dialog.Result.QuarantineEnabled && dialog.Result.PdfPath == null, "Respeitar as duas opções desligadas");
                    Check.Equal(1, dialog.Result.Alerts.Count, "Alertas disponíveis sem PDF");
                    Check.True(!app.Busy && app.View.Current == null && store.Load().Folder == null,
                        "Verificação avulsa não inicia monitoramento");
                    Capture(dialog, "scan-finished");
                    dialog.StartScan.PerformClick();
                    Check.True(dialog.Folder.Visible && dialog.Result == null, "Uma nova varredura permite mudar as opções");
                    dialog.Pdf.Checked = dialog.Quarantine.Checked = true;
                    dialog.StartScan.PerformClick();
                    WaitUntil(() => dialog.Result != null && dialog.StartScan.Enabled);
                    Check.True(File.Exists(dialog.Result.PdfPath), "Gerar o PDF ao concluir pela interface");
                    Check.Equal(0, notices, "O resultado visível não precisa de aviso na bandeja");
                    Capture(dialog, "scan-report");
                    dialog.Close();
                }
                CancelScan(store, appFolder);
                BackgroundScan(store, appFolder, false);
                BackgroundScan(store, appFolder, true);
                StopHiddenScan(store, appFolder);
                using (var dialog = new QuarantineDialog(new PackageQuarantine(store.DataDirectory)))
                {
                    Capture(dialog, "quarantine-empty");
                    Check.True(!dialog.Restore.Enabled, "Quarentena vazia não oferece restauração");
                    var message = dialog.Controls.OfType<DashboardNotice>().Single();
                    Check.True(message.Bottom <= dialog.ClientSize.Height - 80, "Mostrar o aviso de quarentena vazia acima do rodapé");
                }
                ShowQuarantine(store, appFolder);
            }
            finally
            {
                SynchronizationContext.SetSynchronizationContext(previous);
                root.Delete(true);
            }
        }

        private static void ShowQuarantine(SettingsStore store, DirectoryInfo folder)
        {
            var package = folder.CreateSubdirectory(@"node_modules\example");
            File.WriteAllText(Path.Combine(package.FullName, "package.json"), @"{""name"":""example"",""version"":""1.0.0""}");
            var manual = new ManualScan(new Settings { Osv = true }, store,
                (items, token) => items.ToDictionary(p => p.Key, p => new[] { "MAL-2026-11" }));
            manual.Run(new ManualScanOptions { Target = folder.FullName, Pdf = false }, CancellationToken.None);
            var vault = new PackageQuarantine(store.DataDirectory);
            using (var dialog = new QuarantineDialog(vault))
            {
                Capture(dialog, "quarantine-package");
                var list = dialog.Controls.OfType<ListBox>().Single();
                var selected = list.SelectedItem as QuarantineEntry;
                Check.True(dialog.Restore.Enabled && selected != null && selected.OriginalPath == package.FullName,
                    "Oferecer a restauração do pacote instalado e mostrar sua pasta de origem");
                vault.Restore(selected);
            }
        }

        private static void CancelScan(SettingsStore store, DirectoryInfo folder)
        {
            File.WriteAllText(Path.Combine(folder.FullName, "requirements.txt"), "sample==1.0.0");
            using (var waiting = new ManualResetEventSlim())
            using (var dialog = new ScanDialog(new Settings { Folder = folder.FullName }, store,
                options => new ManualScan(options, store, (items, token) => {
                    waiting.Set();
                    token.WaitHandle.WaitOne(8000);
                    token.ThrowIfCancellationRequested();
                    throw new InvalidOperationException("A leitura deveria ter sido cancelada.");
                })))
            {
                dialog.Opacity = 0;
                dialog.Show();
                dialog.Osv.Checked = true;
                dialog.StartScan.PerformClick();
                WaitUntil(() => waiting.IsSet);
                Capture(dialog, "scan-reading");
                ((Button)dialog.CancelButton).PerformClick();
                WaitUntil(() => dialog.StartScan.Enabled);
                Check.True(dialog.Visible && dialog.Result == null && !store.Load().Osv,
                    "Cancelar interrompe a leitura sem alterar a autorização de consultas do monitor");
                Check.Equal(1, Directory.GetFiles(Path.Combine(store.DataDirectory, "Relatorios"), "*.pdf").Length,
                    "Leitura interrompida não emite relatório");
            }
        }

        private static void BackgroundScan(SettingsStore store, DirectoryInfo folder, bool openNotice)
        {
            // Controlar a resposta do OSV para fechar e reabrir antes e depois de concluir a mesma leitura.
            using (var reading = new ManualResetEventSlim())
            using (var resume = new ManualResetEventSlim())
            using (var app = new ShieldContext(store, false, (items, token) => {
                reading.Set();
                if (!resume.Wait(8000, token)) throw new TimeoutException();
                return items.ToDictionary(p => p.Key, p => new string[0]);
            }))
            {
                app.View.Opacity = 0;
                app.View.ShowInTaskbar = false;
                app.View.Show();
                app.View.Scan.PerformClick();
                var dialog = app.View.OwnedForms.OfType<ScanDialog>().Single();
                dialog.Opacity = 0;
                int notices = 0;
                dialog.BackgroundCompleted += result => notices++;
                dialog.FolderPath.Text = folder.FullName;
                dialog.Osv.Checked = true;
                dialog.StartScan.PerformClick();
                WaitUntil(() => reading.IsSet);
                try
                {
                    dialog.Close();
                    Check.True(!dialog.Visible && !dialog.IsDisposed && !dialog.StartScan.Enabled,
                        "O X deve ocultar a janela sem interromper a varredura");
                    app.View.Scan.PerformClick();
                    Check.True(dialog.Visible && !dialog.StartScan.Enabled &&
                        app.View.OwnedForms.OfType<ScanDialog>().Single() == dialog,
                        "Escanear reabre a mesma leitura ainda em andamento");
                    dialog.Close();
                }
                finally { resume.Set(); }
                WaitUntil(() => dialog.StartScan.Enabled);
                Check.True(!dialog.Visible && dialog.Result != null && File.Exists(dialog.Result.PdfPath),
                    "Terminar em segundo plano mantém o resultado e o PDF sem roubar foco");
                Check.Equal(1, notices, "Avisar uma única vez quando o resultado estiver disponível");
                var completed = dialog.Result;
                if (openNotice) app.OpenTrayNotice();
                else app.View.Scan.PerformClick();
                Check.True(dialog.Visible && dialog.Result == completed &&
                    dialog.Controls.OfType<ScanResultsPanel>().Single().Visible,
                    "Reabrir depois da conclusão mostra o resultado preservado");
                dialog.Close();
                Check.True(dialog.IsDisposed, "O X volta a fechar a janela depois da varredura");
            }
        }

        private static void StopHiddenScan(SettingsStore store, DirectoryInfo folder)
        {
            using (var reading = new ManualResetEventSlim())
            using (var dialog = new ScanDialog(new Settings { Folder = folder.FullName, Osv = true }, store,
                options => new ManualScan(options, store, (items, token) => {
                    reading.Set();
                    token.WaitHandle.WaitOne(8000);
                    token.ThrowIfCancellationRequested();
                    throw new TimeoutException();
                })))
            {
                int notices = 0;
                dialog.BackgroundCompleted += result => notices++;
                dialog.Opacity = 0;
                dialog.Show();
                dialog.StartScan.PerformClick();
                WaitUntil(() => reading.IsSet);
                dialog.Close();
                var stopping = dialog.StopAsync();
                WaitUntil(() => stopping.IsCompleted);
                stopping.GetAwaiter().GetResult();
                Check.True(dialog.Result == null && notices == 0 && !dialog.Visible,
                    "Sair pelo menu da bandeja encerra a leitura oculta sem aviso de conclusão");
            }
        }

        private static void Capture(Form dialog, string name)
        {
            // Fora de Application.Run, DoEvents pode remover o contexto da janela.
            var ui = SynchronizationContext.Current;
            DesktopTests.Capture(dialog, name);
            SynchronizationContext.SetSynchronizationContext(ui);
        }

        private static void WaitUntil(Func<bool> ready)
        {
            var ui = SynchronizationContext.Current;
            var clock = System.Diagnostics.Stopwatch.StartNew();
            while (!ready() && clock.ElapsedMilliseconds < 8000)
            {
                Application.DoEvents();
                SynchronizationContext.SetSynchronizationContext(ui);
                Thread.Sleep(20);
            }
            Check.True(ready(), "Concluir verificação na janela");
        }
    }
}

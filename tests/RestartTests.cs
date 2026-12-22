using System;
using System.IO;
using System.Linq;
using System.Threading;
using System.Windows.Forms;

namespace DevShield
{
    internal static class RestartTests
    {
        public static void Run()
        {
            var temp = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "shield-resume-" + Guid.NewGuid().ToString("N")));
            var previous = SynchronizationContext.Current;
            try
            {
                var project = temp.CreateSubdirectory("projeto").FullName;
                var data = temp.CreateSubdirectory("dados").FullName;
                var store = new SettingsStore(data);
                store.Save(new Settings { AutoUpdateLists = false });
                const string url = "https://example.invalid/project?token=valor_privado";
                File.WriteAllText(store.PathFor(FeedSource.Phishunt), url);
                File.WriteAllText(Path.Combine(project, "package.json"), "{\"homepage\":\"" + url + "\"}");
                var manifest = Path.Combine(project, "requirements.txt");
                File.WriteAllText(manifest, "example==1.2.3");
                int notifications = 0;
                using (var first = new ShieldContext(store, false))
                {
                    first.NewAlerts += n => notifications += n;
                    first.Monitor(project);
                    Wait(first);
                    Check.Equal(1, notifications, "Avisar na primeira identificação");
                }
                var second = new SettingsStore(data);
                using (var app = new ShieldContext(second, false))
                {
                    app.NewAlerts += n => notifications += n;
                    app.Start(true, null);
                    var view = app.View;
                    Check.True(app.Busy && view.Overview.Files == 2 && view.Overview.Versions == 1,
                        "Restaurar a leitura anterior antes da primeira resposta do novo monitor");
                    Check.True(view.Overview.Manifests == 2 && view.Overview.Urls == 1 && view.Overview.Review == 1,
                        "Preservar indicadores e níveis");
                    Check.True(view.Rows.Items.Count == 1 && view.Rows.Items[0].SubItems[1].Text.Contains("Phishunt"),
                        "Restaurar o alerta da lista local");
                    Check.True(view.Current.Fingerprints.Count == 0, "A prévia nunca autoriza uma referência");
                    view.ShowProgress(new ScanProgressSnapshot(1, 0, 0, 0, 0, "package.json"));
                    Check.True(view.Overview.Files == 2 && view.Overview.Versions == 1, "O progresso não zera os totais anteriores");
                    Wait(app);
                    Check.Equal(1, notifications, "Reiniciar não gera aviso duplicado");
                    app.TogglePause();
                    app.TogglePause();
                    Check.True(view.Overview.Files == 2 && view.Rows.Items.Count == 1, "Retomar preserva os resultados");
                    Wait(app);
                }
                File.Delete(manifest);
                File.WriteAllText(Path.Combine(project, "init.pth"), "import sample");
                using (var app = new ShieldContext(new SettingsStore(data), false))
                {
                    app.NewAlerts += n => notifications += n;
                    app.Start(true, null);
                    Check.Equal(1, app.View.Rows.Items.Count, "Exibir a última leitura antes de conferir alterações externas");
                    Wait(app);
                    Check.True(app.View.Overview.Versions == 0 && app.View.Rows.Items.Count == 2 && notifications == 2,
                        "Remover do índice o arquivo excluído e avisar apenas sobre o alerta novo");
                    app.Monitor(temp.CreateSubdirectory("outra").FullName);
                    Check.True(!app.View.Overview.Files.HasValue && app.View.Rows.Items.Count == 0, "Não misturar pastas");
                    Wait(app);
                    app.Monitor(project);
                    Check.Equal(2, app.View.Rows.Items.Count, "Voltar à pasta restaura a leitura daquela pasta");
                    Wait(app);
                }
                Check.True(store.History.Clear(), "Limpar o histórico de teste");
                using (var app = new ShieldContext(new SettingsStore(data), false))
                {
                    app.Start(true, null);
                    Check.True(app.View.Current == null, "Respeitar a remoção do histórico");
                    Wait(app);
                    Check.Equal(2, app.View.Rows.Items.Count, "Sem histórico, verificar a pasta normalmente");
                }
                var history = store.History;
                using (var db = new LocalSqlite(Path.Combine(data, "history.sqlite3")))
                    db.Execute("UPDATE dashboards SET body = ?", new byte[] { 1, 2, 3 });
                var previousScan = history.LatestDashboard(project);
                Check.True(previousScan != null && previousScan.FileCount == 2 && previousScan.Dashboard == null,
                    "Um bloco inválido mantém só os totais do histórico");
                history.Save(new HistoryRun { Folder = project, Status = "Parcial", Kind = "Completa",
                    FileCount = 60028, AlertCount = 3265, PackageCount = 902 }, new HistoryData());
                history.Save(new HistoryRun { Folder = project, Status = "Interrompida", Kind = "Completa" }, new HistoryData());
                history.Save(new HistoryRun { Folder = project, Status = "Concluída", Kind = "Pré-instalação" }, new HistoryData());
                using (var view = new Dashboard())
                {
                    view.BeginFolder(history.LatestDashboard(project));
                    view.StartingScan(true);
                    view.ShowProgress(new ScanProgressSnapshot(3, 0, 0, 0, 0, "app.js"));
                    Check.True(view.Overview.Files == 60028 && view.Overview.Versions == 902 && !view.Overview.Urls.HasValue,
                        "Reaproveitar os totais da versão anterior, ignorando pré-instalação e leituras interrompidas");
                }
            }
            finally
            {
                SynchronizationContext.SetSynchronizationContext(previous);
                temp.Delete(true);
            }
        }

        private static void Wait(ShieldContext app)
        {
            var context = SynchronizationContext.Current;
            var until = DateTime.UtcNow.AddSeconds(8);
            while (app.Busy && DateTime.UtcNow < until)
            {
                Application.DoEvents();
                SynchronizationContext.SetSynchronizationContext(context);
                Thread.Sleep(10);
            }
            Check.True(!app.Busy && !app.Paused, "Concluir a conferência em segundo plano");
        }
    }
}

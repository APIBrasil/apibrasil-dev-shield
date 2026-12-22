using System;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace DevShield
{
    internal static class HistoryTests
    {
        public static void Run()
        {
            var temp = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "shield-hist-" + Guid.NewGuid().ToString("N")));
            try
            {
                var root = temp.CreateSubdirectory("Aplicação").FullName;
                var data = temp.CreateSubdirectory("Dados").FullName;
                File.WriteAllText(Path.Combine(root, "requirements.txt"), "exemplo==2.4.1");
                var store = new SettingsStore(data);
                Check.Equal(0, Preflight.Run(root, store), "Pré-verificação de teste local");
                Check.True(File.Exists(Path.Combine(data, "history.sqlite3")), "Pré-verificação gravada no banco local");
                var history = new HistoryStore(data);
                var run = history.Runs().Single();
                Check.Equal(root, run.Folder, "Identificar pasta original com acentos");
                Check.Equal("Pré-instalação", run.Kind, "Distinguir comando de varredura do monitor");
                Check.Equal(1, run.FileCount, "Contar arquivos mesmo sem alertas");
                var stored = history.Read(run.Id);
                Check.True(stored.Files.Single().Detail.Contains("exemplo@2.4.1"), "Consultar versão que foi lida");
                Check.True(stored.Logs.Any(row => row.Path == "requirements.txt"), "Log de leitura anterior");
                VerifyPersistence(data, root);
                VerifyConcurrency(data);
                VerifyRetention(temp.FullName);
                VerifyIncremental(temp.FullName);
                VerifySensitiveFile(temp.FullName);
                VerifyFailure(root, temp.FullName);
                VerifyMonitor(temp.FullName);
            }
            finally { temp.Delete(true); }
        }

        private static void VerifyPersistence(string data, string root)
        {
            var history = new HistoryStore(data);
            var started = new DateTime(2026, 5, 1, 12, 24, 16, DateTimeKind.Local);
            var logs = Enumerable.Range(0, 5001).Select(i => new ActivityEntry(started.AddMilliseconds(i),
                "Leitura", @"privado\módulo-" + i + ".py", "Arquivo analisado")).ToArray();
            logs[4000] = new ActivityEntry("Atenção", @"C:\secreto\config", "https://example.invalid/path?token=oculto");
            var summary = new HistoryRun { Folder = root + " 2", Started = started, Status = "Parcial",
                Kind = "Completa", FileCount = 5000, Incomplete = 1, AlertCount = 1 };
            var report = new HistoryData { Logs = logs, Files = logs.Take(5000).ToArray(),
                Alerts = new[] { new ActivityEntry("Alerta", "a.js", "Alto · Revisar leitura") } };
            history.Save(summary, report);
            var reopened = new HistoryStore(data);
            var runs = reopened.Runs();
            Check.Equal(2, runs.Length, "Histórico preserva pastas distintas após reabrir");
            var run = runs.Single(r => r.Folder == summary.Folder);
            var rows = reopened.Read(run.Id);
            Check.Equal(5001, rows.Logs.Length, "O histórico não herda o limite visual de 2000 eventos");
            Check.Equal(5000, rows.Files.Length, "Inventário separado dos eventos");
            Check.Equal(started, run.Started, "Preservar horário da verificação");
            Check.Equal(started.AddSeconds(5), rows.Logs.Last().Time, "Preservar horário e ordem dos eventos");
            Check.True(!rows.Logs[4000].ToString().Contains("oculto"), "Filtrar dados sensíveis antes de persistir");
            Check.Equal("a.js", rows.Alerts.Single().Path, "Alerta associado à verificação");
            string raw = System.Text.Encoding.UTF8.GetString(File.ReadAllBytes(Path.Combine(data, "history.sqlite3")));
            Check.True(raw.StartsWith("SQLite format 3") && !raw.Contains(root) && !raw.Contains("módulo-") &&
                !raw.Contains("oculto"), "SQLite protege os caminhos e detalhes no disco");
            Check.True(reopened.Clear() && history.Runs().Length == 0 && history.Read(run.Id) == null,
                "Limpeza explícita remove consultas, itens e eventos");
            history.Save(summary, report);
            Check.Equal(1, history.Runs().Length, "Limpeza não interrompe a próxima coleta");
        }

        private static void VerifyConcurrency(string data)
        {
            var monitor = new HistoryStore(data);
            var preflight = new HistoryStore(data);
            long id = monitor.Runs().Single().Id;
            var read = Task.Run(() => monitor.Read(id));
            var a = monitor.Enqueue(new HistoryRun { Folder = "A" }, new HistoryData());
            var b = preflight.Enqueue(new HistoryRun { Folder = "B" }, new HistoryData());
            Check.True(a.Result && b.Result, "Gravar verificações simultâneas do monitor e da pré-instalação");
            Check.Equal(5001, read.Result.Logs.Length, "Consultar verificação durante novas gravações");
            Check.Equal(3, monitor.Runs().Length, "Nenhuma gravação perdida entre duas conexões");
        }

        private static void VerifyRetention(string temp)
        {
            var folder = Path.Combine(temp, "retention");
            var history = new HistoryStore(folder);
            var entry = new HistoryData { Logs = new[] { new ActivityEntry("Monitor", "", "Registro") } };
            var first = new HistoryRun { Folder = "A" };
            history.Save(first, entry);
            var latest = new HistoryRun { Folder = "B" };
            history.Save(latest, entry);
            var path = Path.Combine(folder, "history.sqlite3");
            using (var db = new LocalSqlite(path))
            {
                db.Execute("WITH RECURSIVE extra(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM extra WHERE n<998) " +
                    "INSERT INTO runs(folder, started, kind, status, files, alerts, packages, incomplete, bytes) " +
                    "SELECT folder, started, kind, status, 0, 0, 0, 0, 0 FROM runs, extra WHERE id=?", latest.Id);
            }
            history.Save(latest, entry);
            Check.Equal(1000, history.Runs().Length, "Manter os mil registros mais recentes");
            Check.True(history.Read(first.Id) == null, "Descartar primeiro a verificação mais antiga");
            using (var db = new LocalSqlite(path))
            {
                Check.Equal(1, db.Query("SELECT id FROM folders").Count, "Excluir pasta sem registros");
                Check.Equal(0, db.Query("SELECT 1 FROM entries WHERE run=?", first.Id).Count, "Excluir lotes órfãos");
                db.Execute("UPDATE runs SET bytes=? WHERE id=?", 128 * 1024 * 1024, latest.Id);
            }
            history.Save(latest, entry);
            Check.Equal(1, history.Runs().Length, "Aplicar o limite de tamanho mesmo antes dos mil registros");
            Check.Equal("Registro", history.Read(latest.Id).Logs.Single().Detail, "Preservar o último registro");
        }

        private static void VerifyIncremental(string temp)
        {
            var root = Directory.CreateDirectory(Path.Combine(temp, "incremental")).FullName;
            var store = new SettingsStore(Path.Combine(temp, "incremental-data"));
            string manifest = Path.Combine(root, "requirements.txt");
            File.WriteAllText(manifest, "sample==1.0.0");
            File.WriteAllText(Path.Combine(root, "app.py"), "pass");
            var worker = new Inspection(new Settings { Folder = root }, store, null);
            var original = worker.RunTracked(null, CancellationToken.None).History;
            File.WriteAllText(manifest, "sample==1.0.1");
            var updated = worker.RunTracked(new[] { manifest }, CancellationToken.None).History;
            Check.Equal(2, updated.Files.Length, "Conservar o inventário dos arquivos não alterados");
            Check.Equal(original.Files.Single(f => f.Path == "app.py").Time,
                updated.Files.Single(f => f.Path == "app.py").Time, "Preservar a hora da leitura original");
            Check.Equal("sample@1.0.0", original.Packages.Single().Detail, "Manter a versão da primeira inspeção");
            Check.Equal("sample@1.0.1", updated.Packages.Single().Detail, "Atualizar a versão após alteração");
            File.Delete(manifest);
            var removed = worker.RunTracked(new[] { manifest }, CancellationToken.None).History;
            Check.Equal("app.py", removed.Files.Single().Path, "Excluir somente o arquivo removido do inventário atual");
            Check.Equal(0, removed.Packages.Length, "Não manter no inventário atual a versão removida");
        }

        private static void VerifySensitiveFile(string temp)
        {
            var root = Directory.CreateDirectory(Path.Combine(temp, "secret-project")).FullName;
            var store = new SettingsStore(Path.Combine(temp, "secret-data"));
            const string marker = "sinal_privado_7mH39";
            File.WriteAllText(Path.Combine(root, "app.py"), "password = '" + marker + "'");
            Check.Equal(1, Preflight.Run(root, store), "Detectar uma credencial no projeto de teste");
            var saved = store.History.Read(store.History.Runs().Single().Id);
            Check.True(saved.Alerts.Any(a => a.Path == "app.py"), "Identificar em qual arquivo houve um alerta");
            Check.True(!saved.Files.Single().Detail.Contains("SHA-256"), "Omitir resumo do conteúdo examinado só por credenciais");
            Check.True(!saved.Logs.Concat(saved.Files).Concat(saved.Packages).Concat(saved.Alerts)
                .Any(entry => entry.ToString().Contains(marker)), "Não reter o segredo depois de decifrar o histórico");
        }

        private static void VerifyFailure(string root, string temp)
        {
            string bad = Directory.CreateDirectory(Path.Combine(temp, "corrupt")).FullName;
            string path = Path.Combine(bad, "history.sqlite3");
            File.WriteAllText(path, "dados inválidos");
            var history = new HistoryStore(bad);
            Check.True(history.Runs() == null && !history.Clear(), "Sinalizar histórico ilegível");
            Check.Equal(0, Preflight.Run(root, new SettingsStore(bad)), "Falha de gravação não interfere no veredito");
            Check.Equal("dados inválidos", File.ReadAllText(path), "Nunca sobrescrever um banco ilegível");
        }

        private static void VerifyMonitor(string temp)
        {
            string root = Directory.CreateDirectory(Path.Combine(temp, "watch")).FullName;
            string path = Path.Combine(root, "init.pth");
            File.WriteAllText(path, "import sample");
            var store = new SettingsStore(Path.Combine(temp, "monitor-data"));
            using (var app = new ShieldContext(store, false))
            {
                app.Monitor(root);
                Wait(app);
                app.View.Logs.ClearEntries();
                app.TogglePause();
                File.Delete(path);
                app.TogglePause();
                Wait(app);
            }
            var history = new HistoryStore(store.DataDirectory);
            var scans = history.Runs().Where(r => r.Kind == "Completa").ToArray();
            Check.Equal(2, scans.Length, "Duas verificações concluídas sem duplicar prévias");
            Check.Equal(1, history.Read(scans.Last().Id).Alerts.Length, "Manter alerta resolvido na primeira verificação");
            Check.Equal(0, history.Read(scans.First().Id).Files.Length, "Registrar a pasta vazia sem usar o estado anterior");
            Check.True(history.Runs().Any(r => history.Read(r.Id).Logs.Any(x => x.Detail.Contains("pausado"))),
                "Persistir eventos do monitor fora de uma varredura");
        }

        private static void Wait(ShieldContext app)
        {
            var until = DateTime.UtcNow.AddSeconds(8);
            while (app.Busy && DateTime.UtcNow < until) { Application.DoEvents(); Thread.Sleep(10); }
            Check.True(!app.Busy, "Finalizar leitura do monitor");
        }
    }
}

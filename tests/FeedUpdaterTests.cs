using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;

namespace DevShield
{
    internal static class FeedUpdaterTests
    {
        private const string Key = "test_only_private_key";
        private const string Previous = "https://previous.invalid/file";
        private const string Export = "42,2026-12-22,https://sample.invalid/new,online,,,,,";

        public static void Run()
        {
            string root = Path.Combine(Path.GetTempPath(), "shield-update-" + Guid.NewGuid().ToString("N"));
            var previousContext = SynchronizationContext.Current;
            using (var context = new UiContext())
            {
                SynchronizationContext.SetSynchronizationContext(context);
                try
                {
                    Directory.CreateDirectory(root);
                    ImportsOnlyValidLists(root);
                    RejectsPublicListWithInvalidRows(root);
                    RejectsInvalidManifests(root);
                    CancelledImportDiscardsStaging(root);
                    ReaderAllowsAtomicReplacement(root);
                    DailyRenewal(root);
                    SlowFailuresLeaveTimeForManualWork(root);
                    FreshListExpiresBeforeRetry(root);
                    BlockedImportKeepsRenewal(root);
                    KeepLocalCopies(root);
                    ProtectFileCreatedDuringDownload(root);
                    DisableDuringDownload(root);
                    CancelDailyDownloads(root);
                    DownloadSurvivesDialogClosing(root);
                    FailedDownloadKeepsLocalList(root);
                    ExitCancelsPendingRequest(root);
                }
                finally
                {
                    SynchronizationContext.SetSynchronizationContext(previousContext);
                    Directory.Delete(root, true);
                }
            }
        }

        // As datas de cada publicação continuam valendo depois de reiniciar, mesmo com falha de outra fonte.
        private static void DailyRenewal(string root)
        {
            var store = new SettingsStore(Path.Combine(root, "daily"));
            var options = new Settings();
            DateTime now = DateTime.UtcNow;
            var server = new DailyServer();
            using (var http = new HttpClient(server))
            {
                using (var feed = new FeedUpdater(store, http, () => now))
                {
                    feed.CheckForUpdates(new Settings { AutoUpdateLists = false });
                    Check.True(!feed.Busy && server.Requests.Count == 0, "Não consultar fontes quando desativado");
                    Refresh(feed, options);
                    Check.True(server.Requests.Count == 5 && !File.Exists(store.ListPath) &&
                        FeedCatalog.All.Skip(1).All(s => File.Exists(store.PathFor(s))),
                        "Baixar as cinco fontes públicas sem chave");
                    Check.True(!File.Exists(Path.Combine(store.DataDirectory, "settings.json")),
                        "Baixar listas sem tornar permanentes preferências não salvas");
                }
                now = now.AddMinutes(1439);
                using (var feed = new FeedUpdater(store, http, () => now))
                {
                    options.Key = Key;
                    var messages = new List<string>();
                    feed.Changed += (status, updated) => messages.Add(status);
                    Refresh(feed, options);
                    Check.True(server.Requests.Count == 6 && File.Exists(store.ListPath) &&
                        server.Requests.Last().Contains(Key), "Após 23h59 baixar apenas o URLhaus recém-configurado");
                    server.FailPhishunt = true;
                    now = now.AddMinutes(1);
                    Refresh(feed, options);
                    Check.True(server.Requests.Count == 11 && File.ReadAllText(store.PathFor(FeedSource.Phishunt)) == Previous &&
                        messages.Any(s => s.Contains("Phishunt") && s.Contains("Falha")),
                        "Às 24h preservar o arquivo após falha e seguir com as demais fontes");
                    Check.True(feed.Source == FeedSource.None && feed.Updated && feed.Status.Contains("falha"),
                        "O resumo do lote deve sinalizar falhas sem atribuí-las à última fonte");
                    Check.True(messages.All(s => !s.Contains(Key)) && server.Requests.Count(s => s.Contains(Key)) == 1,
                        "Reservar a chave ao URLhaus e omiti-la dos logs");
                    server.FailPhishunt = false;
                    Refresh(feed, options);
                    Check.Equal(11, server.Requests.Count, "Evitar tentativas contínuas");
                    now = now.AddMinutes(5);
                    Refresh(feed, options);
                    Check.True(server.Requests.Count == 12 && server.Requests.Last().Contains("phishunt.io"),
                        "Retomar somente a fonte com falha");
                }
            }
        }

        // Cinco timeouts levam mais que o intervalo mínimo entre requisições da primeira fonte.
        private static void SlowFailuresLeaveTimeForManualWork(string root)
        {
            var store = new SettingsStore(Path.Combine(root, "timeouts"));
            DateTime now = DateTime.UtcNow;
            var server = new DailyServer { Timeout = () => now = now.AddSeconds(90) };
            using (var http = new HttpClient(server))
            using (var feed = new FeedUpdater(store, http, () => now))
            {
                Refresh(feed, new Settings());
                Check.Equal(5, server.Requests.Count, "Tentar as cinco listas públicas");
                server.Timeout = null;
                now = now.AddMinutes(4);
                Refresh(feed, new Settings());
                Check.Equal(5, server.Requests.Count, "Manter a janela manual após um lote lento");
                now = now.AddMinutes(1);
                Refresh(feed, new Settings());
                Check.Equal(10, server.Requests.Count, "Repetir cinco minutos após terminar o lote");
            }
        }

        private static void FreshListExpiresBeforeRetry(string root)
        {
            var store = new SettingsStore(Path.Combine(root, "mixed"));
            DateTime now = DateTime.UtcNow;
            var server = new DailyServer();
            using (var http = new HttpClient(server))
            using (var feed = new FeedUpdater(store, http, () => now))
            {
                feed.StartDownload(FeedSource.Phishunt);
                Await(() => !feed.Busy, "Salvar uma lista válida antes de ficar offline");
                now = now.AddMinutes(1433);
                server.Timeout = () => now = now.AddSeconds(90);
                Refresh(feed, new Settings());
                server.Timeout = null;
                now = now.AddMinutes(1);
                Refresh(feed, new Settings());
                Check.True(server.Requests.Count == 6 && server.Requests.Last().Contains("phishunt.io"),
                    "Às 24h renovar a lista válida sem antecipar novas tentativas das que falharam");
                now = now.AddMinutes(4);
                Refresh(feed, new Settings());
                Check.Equal(10, server.Requests.Count, "Manter o horário de repetição das outras quatro fontes");
            }
        }

        // Um leitor sem FileShare.Delete impede a troca, mas não revoga a origem da lista anterior.
        private static void BlockedImportKeepsRenewal(string root)
        {
            var store = new SettingsStore(Path.Combine(root, "blocked"));
            DateTime now = DateTime.UtcNow;
            var server = new DailyServer();
            using (var http = new HttpClient(server))
            using (var feed = new FeedUpdater(store, http, () => now))
            {
                Refresh(feed, new Settings());
                string input = Path.Combine(root, "replacement.txt");
                File.WriteAllText(input, "https://replacement.invalid/item");
                string path = store.PathFor(FeedSource.Phishunt);
                using (File.OpenRead(path))
                {
                    feed.StartImport(input, FeedSource.Phishunt);
                    Check.True(feed.ManualTransfer, "Sinalizar importação ativa antes de reiniciar o aplicativo");
                    Await(() => !feed.Busy, "Concluir tentativa de importação bloqueada");
                    Check.True(!feed.Updated && File.ReadAllText(path) == Previous,
                        "Manter os dados válidos quando não puder trocar a lista");
                }
                now = now.AddDays(1);
                Refresh(feed, new Settings());
                Check.Equal(2, server.Requests.Count(s => s.Contains("phishunt.io")),
                    "Continuar renovando a lista depois de uma importação bloqueada");
            }
        }

        // Uma alteração externa de mesmo tamanho e data também torna a origem incerta.
        private static void KeepLocalCopies(string root)
        {
            var store = new SettingsStore(Directory.CreateDirectory(Path.Combine(root, "origins")).FullName);
            var path = store.PathFor(FeedSource.Phishunt);
            const string local = "https://personal.invalid/file";
            File.WriteAllText(path, local);
            File.SetLastWriteTimeUtc(path, DateTime.UtcNow.AddDays(-10));
            var server = new DailyServer();
            DateTime now = DateTime.UtcNow;
            using (var http = new HttpClient(server))
            using (var feed = new FeedUpdater(store, http, () => now))
            {
                Refresh(feed, new Settings());
                Check.True(server.Requests.Count == 4 && File.ReadAllText(path) == local,
                    "Não sobrescrever listas de versões sem identificação de origem");
                Check.Equal(FeedSource.Phishunt, feed.PreferredSource(),
                    "Manter a seleção de versões antigas sem marcador após o primeiro lote automático");
                feed.StartDownload(FeedSource.Phishunt);
                Await(() => !feed.Busy, "Concluir o download manual da lista antiga");
                now = now.AddDays(1);
                Refresh(feed, new Settings());
                Check.True(server.Requests.Count == 10 && feed.PreferredSource() == FeedSource.Phishunt,
                    "Renovar downloads manuais e preservar a última escolha do usuário");
                string input = Path.Combine(root, "private.txt");
                File.WriteAllText(input, Previous);
                File.SetLastWriteTimeUtc(input, now.AddDays(-8));
                feed.StartImport(input, FeedSource.TweetFeed);
                Await(() => !feed.Busy, "Importar arquivo antigo idêntico ao remoto");
                var previousDate = File.GetLastWriteTimeUtc(path);
                File.WriteAllText(path, local);
                File.SetLastWriteTimeUtc(path, previousDate);
                now = now.AddDays(1);
                Refresh(feed, new Settings());
                Check.True(server.Requests.Count == 13 && File.ReadAllText(path) == local &&
                    feed.PreferredSource() == FeedSource.TweetFeed,
                    "Preservar a importação explícita e o arquivo editado por fora");
            }
        }

        private static void CancelDailyDownloads(string root)
        {
            var store = new SettingsStore(Path.Combine(root, "cancel-daily"));
            var server = new BlockingServer();
            using (var http = new HttpClient(server))
            using (var feed = new FeedUpdater(store, http))
            {
                feed.CheckForUpdates(new Settings());
                Await(() => server.Started, "Começar a primeira lista pública");
                Check.True(!feed.ManualTransfer, "Distinguir o lote diário de uma operação manual");
                Check.True(!feed.StartDownload(FeedSource.TweetFeed), "Serializar os downloads manuais e diários");
                feed.Dispose();
                Await(() => server.Cancelled && !feed.Busy, "Cancelar todo o lote na saída");
                Check.True(server.Requests == 1 && !File.Exists(store.PathFor(FeedSource.Phishunt)),
                    "Sair sem iniciar outra lista nem publicar resposta incompleta");
            }
        }

        private static void ProtectFileCreatedDuringDownload(string root)
        {
            var store = new SettingsStore(Path.Combine(root, "changed"));
            var server = new BlockingServer { Reply = Previous };
            using (var http = new HttpClient(server))
            using (var feed = new FeedUpdater(store, http))
            {
                feed.CheckForUpdates(new Settings());
                Await(() => server.Started, "Aguardar a primeira requisição");
                string path = store.PathFor(FeedSource.Phishunt);
                const string local = "https://private.invalid/list";
                File.WriteAllText(path, local);
                server.Release.Set();
                Await(() => !feed.Busy, "Encerrar o primeiro lote");
                Check.Equal(local, File.ReadAllText(path), "Não apagar uma lista criada enquanto a rede respondia");
            }
        }

        private static void DisableDuringDownload(string root)
        {
            var store = new SettingsStore(Path.Combine(root, "withdraw"));
            var server = new BlockingServer();
            using (var http = new HttpClient(server))
            using (var feed = new FeedUpdater(store, http))
            {
                feed.CheckForUpdates(new Settings());
                Await(() => server.Started, "Aguardar o primeiro download");
                feed.ResetSchedule();
                Await(() => server.Cancelled && !feed.Busy, "Cancelar ao desativar o agendamento");
                Check.True(feed.Status.Contains("interrompida") && !feed.Updated && server.Requests == 1,
                    "Remover o progresso do download interrompido sem iniciar outra fonte");
            }
        }

        private static void Refresh(FeedUpdater feed, Settings options)
        {
            feed.CheckForUpdates(options);
            Await(() => !feed.Busy, "Concluir atualização diária");
        }

        private sealed class DailyServer : HttpMessageHandler
        {
            public readonly List<string> Requests = new List<string>();
            public bool FailPhishunt;
            public Action Timeout;

            protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
            {
                var url = request.RequestUri.AbsoluteUri;
                Requests.Add(url);
                if (Timeout != null) { Timeout(); throw new TimeoutException(); }
                if (FailPhishunt && url.Contains("phishunt.io")) throw new HttpRequestException();
                var body = url.Contains("urlhaus") ? Export : url.EndsWith(".json") ? @"{""sample"":null}" : Previous;
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(body) });
            }
        }

        private static void ImportsOnlyValidLists(string root)
        {
            var store = new SettingsStore(Path.Combine(root, "import"));
            var path = Path.Combine(root, "private-name.csv");
            File.WriteAllText(path, Previous + "\n" + Previous + "\n" + Export);
            using (var feed = new FeedUpdater(store))
            {
                int successes = 0;
                var statuses = new List<string>();
                feed.Changed += (message, updated) => {
                    statuses.Add(message);
                    if (updated) successes++;
                };
                Check.True(feed.StartImport(path) && feed.Busy, "Aceitar importação sem bloquear o clique");
                Await(() => !feed.Busy, "Concluir a importação");
                Check.True(feed.Status.Contains("2") && statuses.Any(IsValidation), "Mostrar validação e total sem duplicatas");
                Check.Equal(2, FeedList.Load(store.ListPath).Count, "Publicar lista verificada");
                string original = File.ReadAllText(store.ListPath);
                File.WriteAllText(path, "inválida");
                Check.True(feed.StartImport(path), "Permitir nova tentativa");
                Await(() => !feed.Busy, "Recusar conteúdo inválido");
                Check.Equal(original, File.ReadAllText(store.ListPath), "Preservar lista depois de erro de formato");
                File.Delete(path);
                Check.True(feed.StartImport(path), "Verificar o arquivo em segundo plano");
                Await(() => !feed.Busy, "Tratar arquivo ausente");
                Check.True(!String.IsNullOrEmpty(feed.Status) && statuses.All(x => !x.Contains("private-name")),
                    "Explicar falhas sem expor o caminho");
                Check.Equal(1, successes, "Só a importação válida deve disparar uma atualização");
            }
        }

        private static void RejectsPublicListWithInvalidRows(string root)
        {
            var store = new SettingsStore(Path.Combine(root, "public"));
            var input = Path.Combine(root, "input.txt");
            var server = new BlockingServer { Reply = Previous + "\n<html>erro</html>" };
            using (var http = new HttpClient(server))
            using (var feed = new FeedUpdater(store, http))
            {
                File.WriteAllText(input, "# lista local\n" + Previous);
                Check.True(feed.StartImport(input, FeedSource.TweetFeed), "Importar TweetFeed sem rede");
                Await(() => !feed.Busy, "Validar TXT de URLs");
                string path = Path.Combine(store.DataDirectory, "tweetfeed.txt");
                Check.True(feed.Updated && File.Exists(path) && !File.Exists(store.ListPath), "Importar só para a fonte escolhida");
                string before = File.ReadAllText(path);
                foreach (string invalid in new[] { "# sem URLs", Export, Previous + "\nsem protocolo", "https://host.invalid/a b",
                    Previous + "</html>", Previous + "\"", Previous + "\\invalido" })
                {
                    File.WriteAllText(input, invalid);
                    feed.StartImport(input, FeedSource.TweetFeed);
                    Await(() => !feed.Busy, "Recusar TXT inválido");
                    Check.True(!feed.Updated && File.ReadAllText(path) == before, "Descartar toda a lista se houver linha inválida");
                }
                server.Release.Set();
                feed.StartDownload(FeedSource.TweetFeed);
                Await(() => !feed.Busy, "Recusar download incompleto");
                Check.True(!feed.Updated && feed.Status.Contains("TweetFeed") && !feed.Status.Contains(Previous) &&
                    File.ReadAllText(path) == before, "Falha de rede ou formato preserva só a última versão válida");
                feed.StartDownload(FeedSource.TweetFeed);
                Await(() => !feed.Busy, "Limitar downloads repetidos");
                Check.True(server.Requests == 1 && feed.Status.Contains("minuto"), "Respeitar o intervalo por fonte");
            }
        }

        private static void RejectsInvalidManifests(string root)
        {
            var store = new SettingsStore(Path.Combine(root, "datadog"));
            var input = Path.Combine(root, "manifest.json");
            const string valid = @"{""example"":[""1.0""],""demo"":null}";
            File.WriteAllText(input, valid);
            var server = new BlockingServer { Reply = @"{""example"":[""1.0""]" };
            using (var http = new HttpClient(server))
            using (var feed = new FeedUpdater(store, http))
            {
                feed.StartImport(input, FeedSource.DatadogPyPI);
                Await(() => !feed.Busy, "Importar catálogo local do PyPI");
                Check.True(feed.Updated && feed.Status.Contains("2 pacotes") && server.Requests == 0,
                    "A importação local do JSON não deve consultar a rede");
                File.WriteAllText(input, Previous);
                feed.StartImport(input, FeedSource.DatadogPyPI);
                Await(() => !feed.Busy, "Recusar URL na lista de pacotes");
                Check.True(!feed.Updated, "Validar o formato da fonte selecionada");
                server.Release.Set();
                feed.StartDownload(FeedSource.DatadogPyPI);
                Await(() => !feed.Busy, "Recusar download de JSON truncado");
                Check.True(!feed.Updated && feed.PreferredSource() == FeedSource.DatadogPyPI &&
                    File.ReadAllText(store.PathFor(FeedSource.DatadogPyPI)) == valid,
                    "Preservar o catálogo anterior e a seleção após erro");
            }
        }

        private static void CancelledImportDiscardsStaging(string root)
        {
            var directory = Directory.CreateDirectory(Path.Combine(root, "cancel-import"));
            var store = new SettingsStore(directory.FullName);
            var path = Path.Combine(root, "new.csv");
            File.WriteAllText(store.ListPath, Previous);
            File.WriteAllText(path, Export);
            using (var cancel = new CancellationTokenSource())
            {
                bool interrupted = false;
                try { store.Import(path, cancel.Token, cancel.Cancel); }
                catch (OperationCanceledException) { interrupted = true; }
                Check.True(interrupted, "Respeitar o cancelamento antes de validar a importação");
            }
            Check.Equal(Previous, File.ReadAllText(store.ListPath), "Cancelar antes de substituir a lista");
            Check.Equal(1, directory.GetFiles().Length, "Descartar cópia temporária após cancelamento");
        }

        private static void ReaderAllowsAtomicReplacement(string root)
        {
            var path = Path.Combine(root, "reading.csv");
            File.WriteAllText(path, Previous);
            // O Windows recusa um segundo leitor sem FileShare.Delete quando já há um identificador de exclusão.
            using (var old = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete,
                                            4096, FileOptions.DeleteOnClose))
                Check.True(FeedList.Load(path).Contains(Previous), "Permitir leitura durante a troca da lista");
        }

        private static void DownloadSurvivesDialogClosing(string root)
        {
            var store = new SettingsStore(Path.Combine(root, "download"));
            int thread = Thread.CurrentThread.ManagedThreadId;
            var server = new BlockingServer();
            using (var http = new HttpClient(server))
            using (var feed = new FeedUpdater(store, http))
            {
                var statuses = new List<string>();
                bool uiThread = true, completed = false;
                int windowEvents = 0;
                feed.Changed += (message, updated) => {
                    uiThread &= thread == Thread.CurrentThread.ManagedThreadId;
                    statuses.Add(message);
                    completed = updated && !feed.Busy && File.Exists(store.ListPath);
                };
                Action<string, bool> window = (message, updated) => windowEvents++;
                feed.Changed += window;
                Check.True(!feed.StartDownload(FeedSource.URLhaus, "../" + Key) && !feed.Busy, "Recusar chave inválida antes de reservar o intervalo");
                Check.True(feed.StartDownload(FeedSource.URLhaus, Key), "Iniciar o download");
                Await(() => server.Started, "Iniciar a requisição sem bloquear a interface");
                Check.True(feed.Busy && server.ThreadId != thread && !File.Exists(store.ListPath),
                    "A interface fica disponível enquanto aguarda a rede");
                Check.True(!feed.StartImport("outro.csv") && !feed.StartDownload(FeedSource.URLhaus, Key), "Recusar operações concorrentes");
                feed.Changed -= window;
                int beforeClose = windowEvents;
                server.Release.Set();
                Await(() => !feed.Busy, "Finalizar a validação mesmo sem a janela de ajustes");
                Check.Equal(beforeClose, windowEvents, "A janela fechada não recebe atualizações");
                Check.True(uiThread, "Entregar o progresso na thread de interface");
                Check.True(completed, "Avisar a interface após gravar a lista");
                Check.True(feed.Status.Contains("1"), "Informar o total baixado");
                int download = statuses.FindIndex(x => x.IndexOf("baixando", StringComparison.OrdinalIgnoreCase) >= 0);
                Check.True(download >= 0 && statuses.FindIndex(IsValidation) > download, "Distinguir download e validação");
                Check.True(FeedList.Load(store.ListPath).Contains("https://sample.invalid/new"), "Lista baixada disponível");
                Check.True(feed.StartDownload(FeedSource.URLhaus, Key), "Enfileirar nova tentativa");
                Await(() => !feed.Busy, "Verificar o intervalo mínimo em segundo plano");
                Check.True(!completed && feed.Status.Contains("minuto") && server.Requests == 1, "Evitar novo acesso antes do intervalo");
                Check.True(statuses.All(x => !x.Contains(Key)), "Não exibir a chave nos avisos");
            }
        }

        private static void FailedDownloadKeepsLocalList(string root)
        {
            var directory = Directory.CreateDirectory(Path.Combine(root, "failed"));
            var store = new SettingsStore(directory.FullName);
            File.WriteAllText(store.ListPath, Previous);
            var server = new BlockingServer { Reply = "# " + Key + "\n" + Export };
            using (var http = new HttpClient(server))
            using (var feed = new FeedUpdater(store, http))
            {
                var statuses = new List<string>();
                int successes = 0;
                feed.Changed += (message, updated) => {
                    statuses.Add(message);
                    if (updated) successes++;
                };
                server.Release.Set();
                Check.True(feed.StartDownload(FeedSource.URLhaus, Key), "Aceitar solicitação");
                Await(() => !feed.Busy, "Rejeitar resposta inválida");
                Check.True(successes == 0 && statuses.Any(IsValidation) && statuses.All(x => !x.Contains(Key)),
                    "Falha de validação deve ser comunicada sem a chave");
                Check.Equal(Previous, File.ReadAllText(store.ListPath), "Conteúdo inválido não substitui a lista");
            }
        }

        private static void ExitCancelsPendingRequest(string root)
        {
            var store = new SettingsStore(Path.Combine(root, "cancel"));
            var server = new BlockingServer();
            using (var http = new HttpClient(server))
            using (var feed = new FeedUpdater(store, http))
            {
                int events = 0;
                feed.Changed += (message, updated) => events++;
                Check.True(feed.StartDownload(FeedSource.URLhaus, Key), "Iniciar antes de encerrar o aplicativo");
                Await(() => server.Started, "Esperar início da transferência");
                int beforeExit = events;
                feed.Dispose();
                Await(() => server.Cancelled && !feed.Busy, "Cancelar o trabalho ao encerrar o aplicativo");
                Check.True(!feed.StartDownload(FeedSource.URLhaus, Key) && !feed.StartImport("local.csv"), "Recusar trabalho depois de encerrar");
                Check.True(beforeExit == events && !File.Exists(store.ListPath), "Suprimir eventos e gravações após sair");
            }
        }

        private static bool IsValidation(string status)
        {
            return status.IndexOf("validando", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        private static void Await(Func<bool> done, string label)
        {
            var ui = (UiContext)SynchronizationContext.Current;
            var clock = System.Diagnostics.Stopwatch.StartNew();
            while (!done() && clock.ElapsedMilliseconds < 8000)
                ui.Pump();
            Check.True(done(), label);
        }

        // Reproduz a fila da interface sem depender da duração de uma janela ou de outro teste.
        private sealed class UiContext : SynchronizationContext, IDisposable
        {
            private readonly BlockingCollection<Action> callbacks = new BlockingCollection<Action>();

            public override void Post(SendOrPostCallback callback, object state)
            {
                callbacks.Add(() => callback(state));
            }

            public void Pump()
            {
                Action next;
                if (callbacks.TryTake(out next, 20)) next();
            }

            public void Dispose() { callbacks.Dispose(); }
        }

        private sealed class BlockingServer : HttpMessageHandler
        {
            public readonly ManualResetEventSlim Release = new ManualResetEventSlim(false);
            public volatile bool Started, Cancelled;
            public int ThreadId, Requests;
            public string Reply = Export;

            protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
            {
                Requests++;
                ThreadId = Thread.CurrentThread.ManagedThreadId;
                Started = true;
                try
                {
                    if (!Release.Wait(8000, token)) throw new TimeoutException();
                    return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(Reply) });
                }
                catch (OperationCanceledException) { Cancelled = true; throw; }
            }

            protected override void Dispose(bool disposing)
            {
                if (disposing) Release.Dispose();
                base.Dispose(disposing);
            }
        }
    }
}

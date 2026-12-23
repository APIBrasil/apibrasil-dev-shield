using System;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace DevShield
{
    internal static class BackgroundTests
    {
        private const string Key = "test_private_urlhaus_key";
        private const string Address = "https://fixture.invalid/sample";

        public static void Run()
        {
            DailyListsRefreshTheMonitor();
            ReopenSavedLists();
            PublicListsDoNotUseTheUrlhausKey();
            var root = Path.Combine(Path.GetTempPath(), "shield-background-" + Guid.NewGuid().ToString("N"));
            var folder = Directory.CreateDirectory(Path.Combine(root, "app"));
            var store = new SettingsStore(Path.Combine(root, "data"));
            var previous = SynchronizationContext.Current;
            try
            {
                File.WriteAllText(Path.Combine(folder.FullName, "package.json"), "{\"homepage\":\"" + Address + "\"}");
                var server = new PendingExport();
                using (var http = new HttpClient(server))
                using (var feed = new FeedUpdater(store, http))
                using (var app = new ShieldContext(store, false, null, feed))
                {
                    app.Monitor(folder.FullName);
                    Await(() => !app.Busy, "Concluir a verificação inicial");
                    Check.True(!app.Paused && app.View.Rows.Items.Count == 0, "Começar sem alerta na pasta monitorada");
                    using (var dialog = new Preferences(feed, new Settings { Key = Key }, false))
                    using (var controls = new HiddenControls())
                    {
                        var handle = dialog.Handle;
                        controls.ClickButton(dialog.Download);
                        Await(() => server.Started, "O clique deve iniciar a transferência");
                        Check.True(feed.Busy && !dialog.Download.Enabled, "Não permitir outro download em paralelo");
                        Check.True(((Control)dialog.AcceptButton).Enabled, "Permitir salvar ajustes durante o download");
                        dialog.Close();
                        Check.True(dialog.IsDisposed && feed.Busy, "Fechar ajustes sem encerrar a transferência");
                    }
                    server.Release.Set();
                    Await(() => !feed.Busy && !app.Busy && app.View.Rows.Items.Count == 1,
                        "Reavaliar o projeto com a nova lista sem edição do arquivo ou espera pela leitura periódica");
                    var alert = (Alert)app.View.Rows.Items[0].Tag;
                    Check.True(alert.RelativePath == "package.json" && alert.Issue.Title.Contains("URLhaus"),
                        "A nova lista deve identificar a URL do manifesto");
                    var entries = app.View.Journal.Read();
                    Check.True(feed.Updated && entries.Any(e => e.Kind == "URLhaus" && e.Detail == feed.Status),
                        "O log deve registrar a atualização concluída mesmo com os ajustes fechados");
                    Check.True(entries.All(e => !e.ToString().Contains(Key)), "O log não pode conter a chave");
                }
            }
            finally
            {
                SynchronizationContext.SetSynchronizationContext(previous);
                Directory.Delete(root, true);
            }
        }

        // O primeiro lote precisa reavaliar o projeto na bandeja sem reler a pasta a cada resposta.
        private static void DailyListsRefreshTheMonitor()
        {
            var root = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "shield-daily-" + Guid.NewGuid().ToString("N")));
            var previous = SynchronizationContext.Current;
            try
            {
                var folder = root.CreateSubdirectory("app").FullName;
                var store = new SettingsStore(root.CreateSubdirectory("data").FullName);
                store.Save(new Settings { Folder = folder });
                File.WriteAllText(Path.Combine(folder, "package.json"), "{\"homepage\":\"" + Address + "\"}");
                var server = new PendingExport { Reply = Address };
                using (var http = new HttpClient(server))
                using (var feed = new FeedUpdater(store, http))
                using (var app = new ShieldContext(store, false, null, feed))
                {
                    app.Start(true, null);
                    Await(() => !app.Busy, "Concluir a leitura local sem aguardar as listas");
                    Check.True(feed.Busy && !app.View.Visible, "Iniciar as listas públicas em segundo plano na bandeja");
                    server.Release.Set();
                    Await(() => !feed.Busy && !app.Busy && app.View.Rows.Items.Count == 1,
                        "Aplicar as novas listas sem alteração no projeto");
                    Check.True(!File.Exists(store.ListPath) && File.Exists(store.PathFor(FeedSource.Phishunt)),
                        "Deixar o URLhaus desligado sem chave salva");
                    Check.Equal(1, app.View.Journal.Read().Count(e => e.Detail.Contains("Conferindo as listas locais")),
                        "Agrupar a reavaliação das listas baixadas");
                }
            }
            finally
            {
                SynchronizationContext.SetSynchronizationContext(previous);
                root.Delete(true);
            }
        }

        // Uma importação recente pode trazer uma data de arquivo mais antiga que a das demais listas.
        private static void ReopenSavedLists()
        {
            var root = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "shield-reopen-" + Guid.NewGuid().ToString("N")));
            var store = new SettingsStore(root.FullName);
            var previous = SynchronizationContext.Current;
            try
            {
                File.WriteAllText(store.ListPath, Address);
                File.SetLastWriteTimeUtc(store.ListPath, DateTime.UtcNow.AddDays(-2));
                File.WriteAllText(store.PathFor(FeedSource.Phishunt), Address);
                string input = Path.Combine(root.FullName, "import.txt");
                File.WriteAllText(input, Address);
                var modified = DateTime.UtcNow.AddDays(-8);
                File.SetLastWriteTimeUtc(input, modified);
                var server = new PendingExport();
                using (var http = new HttpClient(server))
                {
                    using (var feed = new FeedUpdater(store, http))
                    using (var dialog = new Preferences(feed, new Settings { Key = Key }, false))
                    {
                        var handle = dialog.Handle;
                        Check.True(dialog.Controls.OfType<Panel>().SelectMany(p => p.Controls.OfType<RadioButton>())
                            .Any(r => r.Checked && r.Text == "Phishunt"), "Retomar pela data dos arquivos de versões anteriores");
                        feed.StartImport(input, FeedSource.TweetFeed);
                        Await(() => !feed.Busy && feed.Updated, "Importar uma lista antiga do TweetFeed");
                        File.WriteAllText(input, "inválida");
                        feed.StartImport(input, FeedSource.URLhaus);
                        Await(() => !feed.Busy && !feed.Updated, "Recusar uma nova lista inválida");
                    }
                    using (var feed = new FeedUpdater(new SettingsStore(root.FullName), http))
                    using (var dialog = new Preferences(feed, new Settings(), false))
                    {
                        var controls = dialog.Controls.OfType<Panel>().SelectMany(p => p.Controls.Cast<Control>()).ToArray();
                        Check.True(controls.OfType<RadioButton>().Any(r => r.Checked && r.Text == "TweetFeed"),
                            "Uma falha não substitui a última fonte importada com sucesso ao reiniciar");
                        Check.True(controls.OfType<Label>().Any(l => l.Text.Contains("URLhaus") &&
                            l.Text.Contains("Phishunt") && l.Text.Contains("TweetFeed")), "Mostrar as três listas salvas");
                        Check.True(controls.OfType<Label>().Any(l => l.Text.Contains(modified.ToLocalTime().ToString("dd/MM/yyyy"))),
                            "Exibir a data do arquivo importado");
                        Check.True(!server.Started && !File.Exists(Path.Combine(root.FullName, "settings.json")),
                            "Reabrir sem rede e sem salvar ajustes ou chave automaticamente");
                        DesktopTests.Capture(dialog, "settings-reopened");
                    }
                }
            }
            finally
            {
                SynchronizationContext.SetSynchronizationContext(previous);
                root.Delete(true);
            }
        }

        // Mesmo com a chave salva, só o URLhaus pode recebê-la. Trocar de fonte não apaga a primeira.
        private static void PublicListsDoNotUseTheUrlhausKey()
        {
            var root = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "shield-public-" + Guid.NewGuid().ToString("N")));
            var store = new SettingsStore(root.FullName);
            var previous = SynchronizationContext.Current;
            try
            {
                File.WriteAllText(store.ListPath, "https://old.invalid/");
                var server = new PendingExport { Reply = "# public\n" + Address + "\n" + Address };
                using (var http = new HttpClient(server))
                using (var feed = new FeedUpdater(store, http))
                using (var dialog = new Preferences(feed, new Settings { Key = Key }, false))
                using (var controls = new HiddenControls())
                {
                    // Em telas baixas o corpo da janela rola e o rodapé permanece fixo.
                    dialog.ShowInTaskbar = false;
                    dialog.Opacity = 0;
                    dialog.Height = 640;
                    dialog.Show();
                    var choices = dialog.Controls.OfType<Panel>().SelectMany(p => p.Controls.OfType<RadioButton>()).ToArray();
                    Check.True(choices.Any(r => r.Text == "Phishunt") && choices.Any(r => r.Text == "TweetFeed"),
                        "Oferecer as duas fontes públicas sem exigir cadastro");
                    Check.True(!server.Started, "Abrir ajustes não faz consultas externas");
                    choices.Single(r => r.Text == "Phishunt").Checked = true;
                    // A captura chama DoEvents fora de Application.Run e pode remover o contexto do WinForms.
                    var ui = SynchronizationContext.Current;
                    DesktopTests.Capture(dialog, "settings-phishunt");
                    SynchronizationContext.SetSynchronizationContext(ui);
                    controls.ClickButton(dialog.Download);
                    Await(() => server.Started, "Baixar a lista pública em segundo plano");
                    Check.True(!dialog.Download.Enabled && choices.All(r => !r.Enabled), "Não trocar a origem durante o download");
                    server.Release.Set();
                    Await(() => !feed.Busy, "Aguardar Phishunt");
                    Check.Equal("https://phishunt.io/feed.txt", server.Endpoint, "Solicitar somente o TXT do Phishunt");
                    Check.True(server.AnonymousGet && feed.Updated && feed.Status.Contains("Phishunt") && feed.Status.Contains("1 URL"),
                        "Uma única URL distinta no Phishunt, sem chave ou corpo de requisição");
                    server.Reply = "# tweetfeed\r\nhttps://another.invalid/file\r\n";
                    choices.Single(r => r.Text == "TweetFeed").Checked = true;
                    controls.ClickButton(dialog.Download);
                    Await(() => !feed.Busy, "Aguardar TweetFeed");
                    Check.Equal("https://api.tweetfeed.live/v1/blocklist/urls.txt", server.Endpoint, "Baixar o TweetFeed completo");
                    Check.True(server.AnonymousGet && feed.Updated && feed.Status.Contains("TweetFeed"),
                        "Não enviar credenciais para o TweetFeed e não compartilhar o intervalo do Phishunt");
                    Check.True(dialog.Controls.OfType<Panel>().SelectMany(p => p.Controls.OfType<Label>())
                        .Any(label => label.Text == feed.Status), "Mostrar a conclusão do TweetFeed na tela selecionada");
                    CheckNewSources(dialog, controls, choices, feed, server, store);
                    DesktopTests.Capture(dialog, "settings-tweetfeed");
                    Check.True(File.ReadAllText(Path.Combine(root.FullName, "phishunt.txt")).Contains(Address) &&
                        File.ReadAllText(Path.Combine(root.FullName, "tweetfeed.txt")).Contains("another.invalid"),
                        "Uma lista disponível para cada fonte pública");
                    Check.Equal("https://old.invalid/", File.ReadAllText(store.ListPath), "Preservar URLhaus");
                    Check.Equal(Key, dialog.AuthKey, "Selecionar uma lista pública não apaga a chave");
                    Check.True(store.ReserveDownload(), "As fontes públicas não consomem o intervalo do URLhaus");
                }
            }
            finally
            {
                SynchronizationContext.SetSynchronizationContext(previous);
                root.Delete(true);
            }
        }

        // Cada lista deve usar seu próprio destino e intervalo, inclusive os dois manifestos da Datadog.
        private static void CheckNewSources(Preferences dialog, HiddenControls controls, RadioButton[] choices,
                                            FeedUpdater feed, PendingExport server, SettingsStore store)
        {
            var body = dialog.Controls.OfType<DialogBody>().Single();
            Check.True(body.VerticalScroll.Visible && body.DisplayRectangle.Height > body.ClientSize.Height,
                "Exercitar a seleção de fontes com rolagem vertical");
            const string manifests = "https://raw.githubusercontent.com/DataDog/malicious-software-packages-dataset/main/samples/";
            foreach (var entry in new[] {
                new { Label = "Phishing.Database", Url = "https://phish.co.za/latest/phishing-links-ACTIVE.txt",
                      File = "phishing-database.txt", Body = Address, Count = "1 URL" },
                new { Label = "Datadog npm", Url = manifests + "npm/manifest.json",
                      File = "datadog-npm.json", Body = @"{""@demo/test"":null}", Count = "1 pacote" },
                new { Label = "Datadog PyPI", Url = manifests + "pypi/manifest.json",
                      File = "datadog-pypi.json", Body = @"{""example"":[""1.0""]}", Count = "1 pacote" }
            })
            {
                var choice = choices.SingleOrDefault(r => r.Text == entry.Label);
                Check.True(choice != null && choice.Parent == body, "Oferecer a opção " + entry.Label);
                body.ScrollControlIntoView(choice);
                Check.True(body.ClientRectangle.Contains(choice.Bounds) &&
                    choices.All(r => choice == r || !choice.Bounds.IntersectsWith(r.Bounds)), "Exibir a opção " + entry.Label);
                choice.Checked = true;
                body.ScrollControlIntoView(dialog.Download.Parent);
                Check.True(body.ClientRectangle.Contains(dialog.Download.Parent.Bounds) &&
                    dialog.Download.Parent.ClientRectangle.Contains(dialog.Download.Bounds),
                    "Alcançar o download com a janela compacta em " + entry.Label);
                Check.True(dialog.Download.AccessibleName.Contains(entry.Label) && dialog.Download.Text == "Baixar sem chave",
                    "Identificar a fonte sem usar a chave salva");
                server.Reply = entry.Body;
                controls.ClickButton(dialog.Download);
                Await(() => !feed.Busy, "Concluir download de " + entry.Label);
                Check.Equal(entry.Url, server.Endpoint, "Usar apenas o endpoint público");
                Check.True(server.AnonymousGet && feed.Updated && feed.Status.Contains(entry.Count),
                    "Baixar sem chave ou corpo e indicar a unidade correta");
                Check.Equal(entry.Body, File.ReadAllText(Path.Combine(store.DataDirectory, entry.File)), "Manter arquivo por fonte");
            }
            choices.Single(r => r.Text == "Datadog npm").Checked = true;
            var ui = SynchronizationContext.Current;
            DesktopTests.Capture(dialog, "settings-datadog");
            SynchronizationContext.SetSynchronizationContext(ui);
            choices.Single(r => r.Text == "TweetFeed").Checked = true;
        }

        private static void Await(Func<bool> done, string label)
        {
            var ui = SynchronizationContext.Current;
            var clock = System.Diagnostics.Stopwatch.StartNew();
            while (!done() && clock.ElapsedMilliseconds < 8000)
            {
                Application.DoEvents();
                // Fora de Application.Run, DoEvents pode remover o contexto ao final de cada ciclo.
                SynchronizationContext.SetSynchronizationContext(ui);
                Thread.Sleep(10);
            }
            Check.True(done(), label);
        }

        // PerformClick ignora botões invisíveis. InvokeOnClick aciona o mesmo evento sem exibir a janela.
        private sealed class HiddenControls : Control
        {
            public void ClickButton(Button button)
            {
                Check.True(button.Enabled, "Habilitar download para uma chave preenchida");
                InvokeOnClick(button, EventArgs.Empty);
            }
        }

        private sealed class PendingExport : HttpMessageHandler
        {
            public string Endpoint, Reply = "42,2026-12-22," + Address + ",online,,,,,";
            public bool AnonymousGet;
            public volatile bool Started;
            public readonly ManualResetEventSlim Release = new ManualResetEventSlim(false);

            protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
            {
                Endpoint = request.RequestUri.AbsoluteUri;
                AnonymousGet = request.Method == HttpMethod.Get && request.Content == null &&
                    !request.Headers.ToString().Contains(Key) && request.Headers.Authorization == null;
                Started = true;
                if (!Release.Wait(8000, token)) throw new TimeoutException();
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) {
                    Content = new StringContent(Reply)
                });
            }

            protected override void Dispose(bool disposing)
            {
                if (disposing) Release.Dispose();
                base.Dispose(disposing);
            }
        }
    }
}

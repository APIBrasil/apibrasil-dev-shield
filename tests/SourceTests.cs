using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;

namespace DevShield
{
    internal static class SourceTests
    {
        private const string Row = "\"42\",\"2026-12-22 01:02:03\",\"https://site.invalid/Ab,c?i=2\",\"online\",\"\",\"malware_download\",\"one,two\",\"https://report.invalid/url/42/\",\"bot\"";

        // Somente sob demanda, sem abrir os endereços nem substituir as listas do monitor.
        public static void CheckPublicDownloads(bool packages = false)
        {
            foreach (var source in FeedCatalog.All)
            {
                if (source == FeedSource.URLhaus || (source.Ecosystem() != null) != packages) continue;
                string path = Path.GetTempFileName();
                try
                {
                    int count = FeedList.Download(source, null, path, CancellationToken.None, SourceHttp.Client);
                    var list = FeedList.Load(path, CancellationToken.None, source);
                    Check.Equal(count, list.Count, "Reabrir a lista completa de " + source.Label());
                    Console.WriteLine("{0} · {1} {2} · {3} linhas ignoradas", source.Label(), count, source.Unit(count), list.Skipped);
                }
                finally { File.Delete(path); }
            }
        }

        public static void Run()
        {
            string path = Path.GetTempFileName();
            try
            {
                MatchesOnlyListedUrls(path);
                RejectsInvalidLists(path);
                KeepsOldListUntilDownloadIsValid(path);
            }
            finally { File.Delete(path); }
            PreservesPackageOrderThroughPagination();
            SplitsBatchWithoutDroppingPackages();
            RejectsIncompleteOsvResults();
        }

        // Uma resposta parcial ou uma página de erro não deve apagar a última lista válida.
        private static void KeepsOldListUntilDownloadIsValid(string path)
        {
            const string old = "https://previous.invalid/file";
            File.WriteAllText(path, old);
            var stub = new FakeServer();
            using (var client = new HttpClient(stub))
            {
                Action download = () => FeedList.Download(FeedSource.URLhaus, "key-secret", path, CancellationToken.None, client);
                int calls = 0;
                stub.Reply = request => { calls++; return Ok(Row); };
                ExpectFailure(() => FeedList.Download(FeedSource.URLhaus, "../key-secret?x=y", path, CancellationToken.None, client),
                    "Chave não pode alterar o caminho");
                Check.Equal(0, calls, "Rejeitar chave inválida antes da rede");
                using (var cancel = new CancellationTokenSource())
                {
                    bool cancelled = false;
                    stub.Reply = request => { cancel.Cancel(); return Ok(Row); };
                    try { FeedList.Download(FeedSource.URLhaus, "key-secret", path, cancel.Token, client); }
                    catch (OperationCanceledException) { cancelled = true; }
                    Check.True(cancelled, "Cancelar atualização antes da gravação");
                }
                stub.Reply = request => { throw new HttpRequestException(request.RequestUri.AbsolutePath); };
                ExpectFailure(download, "Erro de transporte deve ser tratado");
                stub.Reply = request => new HttpResponseMessage(HttpStatusCode.Redirect)
                {
                    Headers = { Location = new Uri("https://other.invalid/") },
                    Content = new StringContent(Row)
                };
                ExpectFailure(download, "Redirecionamento recusado");
                stub.Reply = request => Ok("<p>invalid key-secret</p>");
                ExpectFailure(download, "Resposta HTML não é uma lista");
                stub.Reply = request => Ok("# key-secret\n" + Row);
                ExpectFailure(download, "Credencial refletida não pode ficar no disco");
                stub.Reply = request => Ok(Row + "\n\"43\",\"2026-12-22\",\"https://partial.invalid/a");
                ExpectFailure(download, "CSV cortado não substitui dados completos");
                stub.Reply = request => Ok(Row + "\n\"43\",\"2026-12-22\",\"https://partial.invalid/a\"");
                ExpectFailure(download, "Exportação sem as colunas finais é incompleta");
                stub.Reply = request => {
                    var response = Ok(Row);
                    response.Content.Headers.ContentLength = Encoding.UTF8.GetByteCount(Row) + 2;
                    return response;
                };
                ExpectFailure(download, "A transferência precisa conter todos os bytes anunciados");
                stub.Reply = request => {
                    var response = Ok(Row);
                    response.Content.Headers.ContentLength = 500000000;
                    return response;
                };
                ExpectFailure(download, "Volume declarado acima do limite");
                Check.Equal(old, File.ReadAllText(path), "Preservar lista anterior em caso de erro");
                stub.Reply = request => Ok(Row);
                download();
                Check.Equal("https://urlhaus-api.abuse.ch/v2/files/exports/key-secret/recent.csv",
                    stub.LastUrl, "O segredo só é usado no endereço oficial");
                Check.True(FeedList.Load(path).Contains("https://site.invalid/Ab,c?i=2"), "Atualização verificada");
                File.Delete(path);
                download();
                Check.Equal(1, FeedList.Load(path).Count, "Primeira atualização não exige lista anterior");
            }
        }

        // Uma página extra precisa conservar os IDs anteriores e só consultar quem tem continuação.
        private static void PreservesPackageOrderThroughPagination()
        {
            var npm = new Package("npm", "@scope/demo", "1.0.0");
            var python = new Package("PyPI", "demo", "1.0.0");
            var clean = new Package("npm", "demo", "2.0.0");
            var requests = new List<string>();
            var stub = new FakeServer();
            stub.Reply = request => {
                requests.Add(request.Method + " " + request.Content.ReadAsStringAsync().Result);
                return requests.Count == 1
                    ? Ok(@"{""results"":[{""vulns"":[{""id"":""GHSA-aaaa-bbbb-cccc""}]},{""vulns"":[{""id"":""MAL-2026-1""}],""next_page_token"":""more""},{}]}")
                    : Ok(@"{""results"":[{""vulns"":[{""id"":""MAL-2026-1""},{""id"":""PYSEC-2026-2""}]}]}");
            };
            using (var http = new HttpClient(stub))
            {
                var client = new OsvClient(http);
                var results = client.Query(new[] { npm, python, clean, npm }, CancellationToken.None);
                Check.Equal("https://api.osv.dev/v1/querybatch", stub.LastUrl, "Endpoint OSV fixo");
                Check.Equal(2, requests.Count, "Só repetir lotes com continuação");
                Check.True(requests[0].StartsWith("POST ") && requests[0].Contains("\"name\":\"@scope/demo\"")
                    && requests[0].Contains("\"version\":\"1.0.0\"") && !requests[0].Contains("page_token"),
                    "Enviar pacote e versão sem token de página inicial");
                Check.True(requests[1].Contains("\"page_token\":\"more\"")
                    && requests[1].Contains("\"ecosystem\":\"PyPI\"") && !requests[1].Contains("npm"),
                    "Repetir só a consulta paginada");
                Check.Equal(3, results.Count, "Deduplicar por ecossistema, nome e versão");
                Check.Equal("GHSA-aaaa-bbbb-cccc", results[npm.Key].Single(), "Vulnerabilidade npm");
                Check.Equal("MAL-2026-1,PYSEC-2026-2", String.Join(",", results[python.Key]), "MAL e vulnerabilidade em páginas diferentes");
                Check.Equal(0, results[clean.Key].Length, "Pacote conferido sem registros");
                results[npm.Key][0] = "changed";
                var cached = client.Query(new[] { npm, clean }, CancellationToken.None);
                Check.Equal("GHSA-aaaa-bbbb-cccc", cached[npm.Key].Single(), "Alterar resultado não modifica cache");
                Check.Equal(2, requests.Count, "Reaproveitar verificações recentes");
            }
        }

        private static void SplitsBatchWithoutDroppingPackages()
        {
            var packages = Enumerable.Range(0, 201).Select(i => new Package("npm", "demo-" + i, "1.0.0")).ToArray();
            var stub = new FakeServer();
            var counts = new List<int>();
            stub.Reply = request => {
                var body = new JavaScriptSerializer().DeserializeObject(request.Content.ReadAsStringAsync().Result);
                var queries = (object[])((Dictionary<string, object>)body)["queries"];
                counts.Add(queries.Length);
                return Ok("{\"results\":[" + String.Join(",", Enumerable.Repeat("{}", queries.Length)) + "]}");
            };
            using (var http = new HttpClient(stub))
            {
                var result = new OsvClient(http).Query(packages, CancellationToken.None);
                Check.Equal(201, result.Count, "Incluir último lote incompleto");
                Check.True(counts.Max() <= 100 && counts.Sum() == 201, "Limite de tamanho dos lotes");
            }
        }

        private static void RejectsIncompleteOsvResults()
        {
            var packages = new[] { new Package("npm", "example", "1.0.0") };
            var stub = new FakeServer();
            using (var http = new HttpClient(stub))
            {
                var client = new OsvClient(http);
                Action query = () => client.Query(packages, CancellationToken.None);
                stub.Reply = request => { throw new HttpRequestException("key-secret"); };
                ExpectFailure(query, "Anonimizar falhas de rede");
                stub.Reply = request => new HttpResponseMessage((HttpStatusCode)429);
                ExpectFailure(query, "Resposta HTTP 429 exige nova tentativa");
                foreach (string json in new[] {
                    "{}", "{\"results\": [", "{\"results\":[]}", "{\"results\":[null]}",
                    "{\"results\":[{\"error\":\"key-secret\"}]}",
                    "{\"results\":[{\"vulns\":[{}]}]}", "{\"results\":[{\"next_page_token\":\"repeat\"}]}",
                    "{\"results\":[{\"vulns\":[{\"id\":\"MAL-123\\nsecret\"}]}]}",
                    "{\"results\":[{},{}]}"
                })
                {
                    stub.Reply = request => Ok(json);
                    ExpectFailure(query, "Resultado truncado, inválido ou paginação circular");
                }
                stub.Reply = request => Ok("{\"results\":[{}]}");
                Check.Equal(1, client.Query(packages, CancellationToken.None).Count, "Falha permite nova tentativa");
                bool cancelled = false;
                try { client.Query(packages, new CancellationToken(true)); }
                catch (OperationCanceledException) { cancelled = true; }
                Check.True(cancelled, "Cancelamento vence até os dados em cache");
            }
        }

        private static HttpResponseMessage Ok(string text)
        {
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(text) };
        }

        private sealed class FakeServer : HttpMessageHandler
        {
            public Func<HttpRequestMessage, HttpResponseMessage> Reply;
            public string LastUrl { get; private set; }

            protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
            {
                LastUrl = request.RequestUri.AbsoluteUri;
                return Task.FromResult(Reply(request));
            }
        }

        // Os links de consulta do próprio URLhaus também aparecem no CSV.
        private static void MatchesOnlyListedUrls(string path)
        {
            File.WriteAllText(path, "# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter\r\n" +
                "  # https://comment.invalid/\r\n\n" + Row + "\n" + Row + "\n" +
                "43,2026-12-22 01:02:04,http://host.invalid/test,offline,,,,,\n" +
                "https://example.invalid/a,b?c=d\n", Encoding.UTF8);
            var list = FeedList.Load(path);
            Check.Equal(3, list.Count, "Mistura de TXT e CSV, sem duplicatas");
            Check.True(list.Contains("https://site.invalid/Ab,c?i=2"), "CSV mantém vírgula entre aspas");
            Check.True(list.Contains("http://host.invalid/test"), "CSV sem aspas");
            Check.True(list.Contains("https://example.invalid/a,b?c=d"), "Lista simples mantém a vírgula");
            Check.True(!list.Contains("https://report.invalid/url/42/"), "Ignorar coluna de referência");
            Check.True(!list.Contains("https://site.invalid/ab,c?i=2"), "Respeitar capitalização do caminho");
            Check.True(!list.Contains("https://site.invalid/Ab,c?i=3"), "Respeitar parâmetros");
            Check.True(!list.Contains("http://host.invalid/test2"), "Não aceitar só o prefixo");
        }

        private static void RejectsInvalidLists(string path)
        {
            foreach (string text in new[] { "", "# nenhum dado", "<html>invalid key</html>", "\"1\",\"data\",\"https://bad.invalid/path" })
            {
                File.WriteAllText(path, text);
                ExpectFailure(() => FeedList.Load(path), "Lista vazia ou inválida não confirma cobertura");
            }
        }

        private static void ExpectFailure(Action action, string reason)
        {
            try { action(); }
            catch (InvalidDataException error)
            {
                Check.True(!error.ToString().Contains("key-secret"), "Falha não revela segredos");
                return;
            }
            throw new InvalidOperationException(reason);
        }
    }
}

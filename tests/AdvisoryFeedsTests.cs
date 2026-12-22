using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace DevShield
{
    internal static class AdvisoryFeedsTests
    {
        private const string Id = "GHSA-abcd-1234-efgh";
        private const string Osv = @"{""id"":""GHSA-abcd-1234-efgh"",""summary"":""OSV sample""}";
        private const string GitHub = @"{""ghsa_id"":""GHSA-abcd-1234-efgh"",""severity"":""high""}";
        private const string Kev = @"{""catalogVersion"":""2026.11.02"",""dateReleased"":""2026-11-02T15:30:00.12Z"",
            ""count"":2,""vulnerabilities"":[{""cveID"":""CVE-2024-1234""},{""cveID"":""CVE-2026-16553""}]}";

        public static void Run()
        {
            var root = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "adv-" + Path.GetRandomFileName()));
            try
            {
                SeparatesSources(root.CreateSubdirectory("cache").FullName);
                ReadsFullCatalog(root.CreateSubdirectory("catalog").FullName);
                RejectsUnexpectedData(root.CreateSubdirectory("invalid").FullName);
                KeepsLastGoodResponse(root.CreateSubdirectory("refresh").FullName);
                BacksOffGitHub(root.CreateSubdirectory("limits").FullName);
                ObservesHourlyQuota(root.CreateSubdirectory("quota").FullName);
                SharesPendingRequest(root.CreateSubdirectory("shared").FullName, false);
                SharesPendingRequest(root.CreateSubdirectory("shared-gh").FullName, true);
                SupportsConcurrentIds(root.CreateSubdirectory("workers").FullName);
            }
            finally { root.Delete(true); }
        }

        private static void SeparatesSources(string directory)
        {
            var server = new Server();
            using (var http = new HttpClient(server))
            {
                var calls = new List<string>();
                server.Reply = request => {
                    calls.Add(request.RequestUri.AbsoluteUri);
                    if (request.Method != HttpMethod.Get || request.Content != null ||
                        request.Headers.Authorization != null || request.Headers.UserAgent.Count == 0) return Ok("erro");
                    if (request.RequestUri.Host == "api.osv.dev") return Ok(Osv);
                    if (request.RequestUri.Host == "api.github.com" &&
                        request.Headers.Contains("X-GitHub-Api-Version") &&
                        request.Headers.Accept.Any(a => a.MediaType == "application/vnd.github+json")) return Ok(GitHub);
                    return Ok(Kev);
                };
                var feed = new AdvisoryFeeds(directory, http);
                bool stale;
                Check.Equal(Osv, feed.Osv(Id, CancellationToken.None, out stale), "Consultar o código público no OSV");
                Check.Equal(GitHub, feed.GitHub(Id, CancellationToken.None, out stale), "Não misturar fontes para o mesmo GHSA");
                Check.True(feed.Kev(CancellationToken.None, out stale).SetEquals(new[] {"CVE-2024-1234", "CVE-2026-16553"}),
                    "Ler o catálogo completo da CISA");
                Check.True(!stale && calls.SequenceEqual(new[] {
                    "https://api.osv.dev/v1/vulns/" + Id,
                    "https://api.github.com/advisories/" + Id,
                    "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
                }), "Usar só os endpoints públicos previstos e o ID");
                foreach (string path in Directory.GetFiles(directory, "*", SearchOption.AllDirectories))
                {
                    string raw = Encoding.UTF8.GetString(File.ReadAllBytes(path));
                    Check.True(!path.Contains(Id) && !raw.Contains(Id) && !raw.Contains("CVE-2024-1234"),
                        "Resguardar o conteúdo e os identificadores em disco");
                }
                server.Reply = request => { throw new HttpRequestException("private-data"); };
                feed = new AdvisoryFeeds(directory, http);
                Check.True(feed.Osv(Id, CancellationToken.None, out stale, false) == Osv && !stale &&
                    feed.GitHub(Id, CancellationToken.None, out stale) == GitHub && !stale &&
                    feed.Kev(CancellationToken.None, out stale).Count == 2 && !stale,
                    "Reabrir o cache local sem depender da rede");
                ExpectFailure(() => feed.Osv("CVE-2024-1234", CancellationToken.None, out stale, false));
                Check.Equal(3, server.Calls, "Não consultar a rede fora do orçamento");
                try
                {
                    feed.Kev(new CancellationToken(true), out stale);
                    throw new InvalidOperationException("O cancelamento deve prevalecer sobre o cache");
                }
                catch (OperationCanceledException) { }
            }
        }

        private static void ReadsFullCatalog(string directory)
        {
            var server = new Server();
            using (var http = new HttpClient(server))
            {
                var json = new StringBuilder(@"{""catalogVersion"":""2026.12.18"",""dateReleased"":""2026-12-18T19:46:51.5617Z"",
                    ""count"":2000,""vulnerabilities"":[");
                for (int n = 0; n < 2000; n++)
                {
                    if (n != 0) json.Append(',');
                    json.Append(@"{""cveID"":""CVE-2026-").Append(10000 + n).Append(@""",""notes"":""");
                    json.Append('x', 1080).Append(@"""}");
                }
                json.Append("]}");
                server.Reply = request => Ok(json.ToString());
                bool stale;
                var data = new AdvisoryFeeds(directory, http).Kev(CancellationToken.None, out stale);
                Check.True(data.Count == 2000 && data.Contains("CVE-2026-11999"), "Ler todo o catálogo acima de 2 MiB");
                data.Clear();
                var next = new AdvisoryFeeds(directory, http).Kev(CancellationToken.None, out stale);
                Check.True(next.Count == 2000 && server.Calls == 1 && !stale, "Reabrir o catálogo completo do disco");
            }
        }

        private static void RejectsUnexpectedData(string directory)
        {
            var server = new Server();
            using (var http = new HttpClient(server))
            {
                bool stale;
                var feed = new AdvisoryFeeds(directory, http);
                foreach (string id in new[] {null, "", "../CVE-2025-1234", "GHSA-abc", "CVE-2026-1234?name=private-data",
                    "MAL-2026-1/other", "pkg-secret", "npm/private-package@1.0.0", "CVE-1234-1234\n"})
                    ExpectFailure(() => feed.Osv(id, CancellationToken.None, out stale));
                ExpectFailure(() => feed.GitHub("CVE-2024-1234", CancellationToken.None, out stale));
                Check.Equal(0, server.Calls, "Recusar IDs inesperados antes da rede");
                foreach (string invalid in new[] { "<html>private-data</html>", "{}", "[]", GitHub, Osv + "!",
                    Osv.Replace("1234", "1111"), Osv.Replace('"', '\''), Osv.Replace("\"id\"", "id") })
                {
                    server.Reply = request => Ok(invalid);
                    ExpectFailure(() => feed.Osv(Id, CancellationToken.None, out stale));
                }
                foreach (string invalid in new[] { "{}", Kev.Replace(":2,", ":1,"), Kev.Replace("CVE-2024-1234", "CVE-2026-16553"),
                    Kev.Replace("CVE-2026-16553", "CVE-2026-1"), Kev.Replace("dateReleased", "unavailable") })
                {
                    server.Reply = request => Ok(invalid);
                    ExpectFailure(() => feed.Kev(CancellationToken.None, out stale));
                }
                server.Reply = request => {
                    var response = Ok(Osv);
                    response.Content.Headers.ContentLength = 512 * 1024 * 1024;
                    return response;
                };
                ExpectFailure(() => feed.Osv(Id, CancellationToken.None, out stale));
                Check.Equal(0, Directory.GetFiles(directory, "*", SearchOption.AllDirectories).Length,
                    "Não guardar erros, registros trocados ou catálogos parciais");
            }
        }

        private static void KeepsLastGoodResponse(string directory)
        {
            var server = new Server();
            using (var http = new HttpClient(server))
            {
                bool stale;
                var now = DateTime.UtcNow;
                server.Reply = request => Ok(Osv);
                var feed = new AdvisoryFeeds(directory, http, () => now);
                feed.Osv(Id, CancellationToken.None, out stale);
                now = now.AddHours(25);
                server.Reply = request => Ok(Osv.Replace("1234", "1111"));
                Check.True(feed.Osv(Id, CancellationToken.None, out stale) == Osv && stale,
                    "Sinalizar o uso da cópia vencida depois de falha de validação");
                server.Reply = request => { throw new HttpRequestException("private-data"); };
                Check.True(feed.Osv(Id, CancellationToken.None, out stale) == Osv && stale,
                    "Não perder a última resposta depois de falha de rede");
                using (var cancellation = new CancellationTokenSource())
                {
                    server.Reply = request => { cancellation.Cancel(); return Ok(Osv); };
                    try
                    {
                        feed.Osv(Id, cancellation.Token, out stale);
                        throw new InvalidOperationException("Não converter cancelamento em resposta anterior");
                    }
                    catch (OperationCanceledException) { }
                }
                string updated = Osv.Replace("sample", "updated");
                server.Reply = request => Ok(updated);
                Check.True(feed.Osv(Id, CancellationToken.None, out stale) == updated && !stale,
                    "Substituir a cópia local após validação");
                string file = Directory.GetFiles(directory, "*", SearchOption.AllDirectories).Single();
                File.WriteAllText(file, "corrompido");
                Check.Equal(updated, feed.Osv(Id, CancellationToken.None, out stale, false),
                    "Uma leitura repetida deve aproveitar a cópia em memória");
                feed = new AdvisoryFeeds(directory, http, () => now);
                ExpectFailure(() => feed.Osv(Id, CancellationToken.None, out stale, false));
            }
        }

        private static void ObservesHourlyQuota(string directory)
        {
            var server = new Server();
            using (var http = new HttpClient(server))
            {
                bool stale;
                var now = DateTime.UtcNow;
                var feed = new AdvisoryFeeds(directory, http, () => now);
                server.Reply = request => new HttpResponseMessage(HttpStatusCode.NotFound);
                for (int i = 0; i < 60; i++)
                    ExpectFailure(() => feed.GitHub(Id, CancellationToken.None, out stale));
                Check.Equal(60, server.Calls, "Um 404 não representa um limite de taxa");
                feed = new AdvisoryFeeds(directory, http, () => now);
                ExpectFailure(() => feed.GitHub(Id, CancellationToken.None, out stale));
                Check.Equal(60, server.Calls, "A cota horária acompanha o cliente compartilhado");
                server.Reply = request => Ok(Osv);
                Check.Equal(Osv, feed.Osv(Id, CancellationToken.None, out stale), "O limite do GitHub não afeta o OSV");
                now = now.AddHours(1);
                server.Reply = request => {
                    var response = Ok(GitHub);
                    response.Headers.Add("X-RateLimit-Remaining", "0");
                    response.Headers.Add("X-RateLimit-Reset", new DateTimeOffset(now.AddMinutes(20)).ToUnixTimeSeconds().ToString());
                    return response;
                };
                Check.Equal(GitHub, feed.GitHub(Id, CancellationToken.None, out stale), "Disponibilizar nova cota após uma hora");
                now = now.AddMinutes(2);
                ExpectFailure(() => feed.GitHub("GHSA-1111-2222-3333", CancellationToken.None, out stale));
                Check.Equal(62, server.Calls, "Evitar novas consultas quando o GitHub informa cota esgotada em uma resposta válida");
            }
        }

        private static void BacksOffGitHub(string directory)
        {
            var server = new Server();
            using (var http = new HttpClient(server))
            {
                bool stale;
                var now = DateTime.UtcNow;
                var feed = new AdvisoryFeeds(directory, http, () => now);
                foreach (var code in new[] {HttpStatusCode.Forbidden, (HttpStatusCode)429})
                {
                    int before = server.Calls;
                    server.Reply = request => new HttpResponseMessage(code) {
                        Headers = { RetryAfter = new RetryConditionHeaderValue(TimeSpan.FromMinutes(5)) }
                    };
                    ExpectFailure(() => feed.GitHub(Id, CancellationToken.None, out stale));
                    now = now.AddMinutes(2);
                    ExpectFailure(() => feed.GitHub("GHSA-1111-2222-3333", CancellationToken.None, out stale));
                    Check.Equal(before + 1, server.Calls, "Respeitar o intervalo do GitHub também entre IDs diferentes");
                    now = now.AddMinutes(4);
                }
                server.Reply = request => Ok(GitHub);
                Check.Equal(GitHub, feed.GitHub(Id, CancellationToken.None, out stale), "Retomar após o prazo do GitHub");
            }
        }

        private static void SharesPendingRequest(string directory, bool github)
        {
            var server = new Server();
            using (var http = new HttpClient(server))
            using (var started = new ManualResetEventSlim())
            using (var release = new ManualResetEventSlim())
            using (var ready = new CountdownEvent(3))
            using (var cancel = new CancellationTokenSource())
            {
                string expected = github ? GitHub : Osv;
                server.Reply = request => {
                    started.Set();
                    if (!release.Wait(5000)) throw new TimeoutException();
                    return Ok(expected);
                };
                var feed = new AdvisoryFeeds(directory, http);
                Func<CancellationToken, string> read = token => {
                    bool stale;
                    string body = github ? feed.GitHub(Id, token, out stale) : feed.Osv(Id, token, out stale);
                    return stale ? "" : body;
                };
                var first = Worker(() => read(CancellationToken.None));
                Check.True(started.Wait(5000), "Iniciar a transferência antes das demais versões");
                var others = Enumerable.Range(0, 3).Select(n => Worker(() => {
                    ready.Signal();
                    return read(CancellationToken.None);
                })).ToArray();
                var cancelled = Worker(() => {
                    if (!ready.Wait(5000)) throw new TimeoutException();
                    cancel.CancelAfter(100);
                    try { return read(cancel.Token); }
                    catch (OperationCanceledException) { return "cancelada"; }
                });
                bool stopped;
                try { stopped = cancelled.Wait(2000); }
                finally { release.Set(); }
                Check.True(first.Result == expected && others.All(task => task.Result == expected),
                    "Quatro versões precisam receber a mesma resposta válida");
                Check.Equal(1, server.Calls, "O mesmo ID em paralelo exige uma única transferência por fonte");
                Check.True(stopped && cancelled.Result == "cancelada", "Cancelar só a espera sem abortar a transferência compartilhada");
            }
        }

        private static Task<string> Worker(Func<string> action)
        {
            return Task.Factory.StartNew(action, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
        }

        private static void SupportsConcurrentIds(string directory)
        {
            var server = new Server();
            using (var http = new HttpClient(server))
            using (var concurrent = new CountdownEvent(4))
            {
                server.Reply = request => {
                    concurrent.Signal();
                    if (!concurrent.Wait(5000)) throw new TimeoutException();
                    return Ok(@"{""id"":""" + request.RequestUri.Segments.Last() + @"""}");
                };
                var feed = new AdvisoryFeeds(directory, http);
                var ids = new[] {"CVE-2026-1234", "MAL-2026-1", "PYSEC-2026-7", "GO-2025-1234"};
                var readers = ids.Select(id => Worker(() => {
                    bool stale;
                    return feed.Osv(id, CancellationToken.None, out stale);
                })).ToArray();
                Task.WaitAll(readers);
                foreach (string id in ids)
                {
                    bool stale;
                    Check.True(feed.Osv(id, CancellationToken.None, out stale, false).Contains(id) && !stale,
                        "Não trocar nem perder entradas gravadas em paralelo");
                }
                Check.Equal(ids.Length, server.Calls, "Uma consulta por ID sem repetir a transferência");
            }
        }

        private static void ExpectFailure(Action action)
        {
            try { action(); }
            catch (InvalidDataException error)
            {
                Check.True(!error.ToString().Contains("private-data"), "A falha não pode revelar a resposta ou caminho");
                return;
            }
            throw new InvalidOperationException("A consulta deveria indicar indisponibilidade");
        }

        private static HttpResponseMessage Ok(string text)
        {
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(text, Encoding.UTF8, "application/json") };
        }

        private sealed class Server : HttpMessageHandler
        {
            public Func<HttpRequestMessage, HttpResponseMessage> Reply;
            public int Calls = 0;

            protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
            {
                Interlocked.Increment(ref Calls);
                return Task.FromResult(Reply(request));
            }
        }
    }
}

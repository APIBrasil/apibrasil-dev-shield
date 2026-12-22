using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Runtime.CompilerServices;
using System.Runtime.Serialization.Json;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Xml;
using JsonMap = System.Collections.Generic.Dictionary<string, object>;

namespace DevShield
{
    internal sealed class AdvisoryFeeds
    {
        private const string OsvUrl = "https://api.osv.dev/v1/vulns/";
        private const string GitHubUrl = "https://api.github.com/advisories/";
        private const string KevUrl = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json";
        private const int MaxAdvisory = 2 * 1024 * 1024;
        private const int MaxCatalog = 16 * 1024 * 1024;
        private static readonly TimeSpan Lifetime = TimeSpan.FromDays(1);
        private static readonly TimeSpan DownloadTimeout = TimeSpan.FromSeconds(12);
        private static readonly Regex Ghsa = new Regex(@"\AGHSA(?:-[A-Za-z0-9]{4}){3}\z");
        private static readonly Regex Cve = new Regex(@"\ACVE-[0-9]{4}-[0-9]{4,19}\z");
        private static readonly Regex OtherPublicId = new Regex(
            @"\A(?:PKSA(?:-[A-Za-z0-9]{4}){3}|(?:MAL|PYSEC|GO|OSV|RUSTSEC|GMS|GSD)-[0-9]{4}-[0-9]{1,19})\z");
        private static readonly ConditionalWeakTable<HttpClient, GitHubQuota> Limits =
            new ConditionalWeakTable<HttpClient, GitHubQuota>();
        private readonly GitHubQuota quota;
        private readonly HttpClient http;
        private readonly AdvisoryCache cache;
        private readonly Func<DateTime> utcNow;
        private readonly ConcurrentDictionary<string, TaskCompletionSource<bool>> pending =
            new ConcurrentDictionary<string, TaskCompletionSource<bool>>();

        public AdvisoryFeeds(string directory, HttpClient http = null)
            : this(directory, http, () => DateTime.UtcNow) { }

        internal AdvisoryFeeds(string directory, HttpClient http, Func<DateTime> utcNow)
        {
            this.http = http ?? SourceHttp.Client;
            this.utcNow = utcNow;
            cache = new AdvisoryCache(directory);
            quota = Limits.GetValue(this.http, _ => new GitHubQuota());
        }

        public string Osv(string id, CancellationToken token, out bool stale)
        {
            return Osv(id, token, out stale, true);
        }

        public string Osv(string id, CancellationToken token, out bool stale, bool allowNetwork)
        {
            token.ThrowIfCancellationRequested();
            if (id == null || !(Ghsa.IsMatch(id) || Cve.IsMatch(id) || OtherPublicId.IsMatch(id))) throw Unavailable();
            return Read(OsvUrl + id, MaxAdvisory, token, out stale, allowNetwork,
                json => Advisory(json, "id", id));
        }

        public string GitHub(string id, CancellationToken token, out bool stale)
        {
            return GitHub(id, token, out stale, true);
        }

        public string GitHub(string id, CancellationToken token, out bool stale, bool allowNetwork)
        {
            token.ThrowIfCancellationRequested();
            if (id == null || !Ghsa.IsMatch(id)) throw Unavailable();
            return Read(GitHubUrl + id, MaxAdvisory, token, out stale, allowNetwork,
                json => Advisory(json, "ghsa_id", id));
        }

        public HashSet<string> Kev(CancellationToken token, out bool stale)
        {
            return Read(KevUrl, MaxCatalog, token, out stale, true, json => Catalog(json, token));
        }

        private T Read<T>(string url, int limit, CancellationToken token, out bool stale, bool allowNetwork,
                          Func<string,T> validate) where T : class
        {
            if (!allowNetwork) return Resolve(url, limit, token, out stale, false, validate);

            // Versões diferentes podem ter o mesmo aviso. Só uma delas consome a cota e atualiza o cache.
            var transfer = new TaskCompletionSource<bool>();
            while (true)
            {
                token.ThrowIfCancellationRequested();
                var active = pending.GetOrAdd(url, transfer);
                if (active == transfer) break;
                active.Task.Wait(token);
                // Se o primeiro leitor cancelou, outra versão ainda pode fazer a consulta.
                if (active.Task.Result) return Resolve(url, limit, token, out stale, false, validate);
            }
            try { return Resolve(url, limit, token, out stale, true, validate); }
            finally
            {
                TaskCompletionSource<bool> removed;
                pending.TryRemove(url, out removed);
                transfer.SetResult(!token.IsCancellationRequested);
            }
        }

        private T Resolve<T>(string url, int limit, CancellationToken token, out bool stale, bool allowNetwork,
                             Func<string,T> validate) where T : class
        {
            token.ThrowIfCancellationRequested();
            stale = false;
            DateTime saved;
            byte[] data = cache.Read(url, limit, out saved);
            T previous = null;
            if (data != null)
            {
                try { previous = Parse(data, validate); }
                catch (InvalidDataException) { /* Uma nova consulta ainda pode recuperar a entrada. */ }
            }
            token.ThrowIfCancellationRequested();
            var age = utcNow() - saved;
            if (previous != null && age >= TimeSpan.Zero && age < Lifetime) return previous;

            bool github = url.StartsWith(GitHubUrl, StringComparison.Ordinal);
            if (allowNetwork && (!github || quota.Reserve(utcNow())))
            {
                try
                {
                    data = Download(url, github, limit, token);
                    T current = Parse(data, validate);
                    cache.Save(url, data, utcNow(), token);
                    token.ThrowIfCancellationRequested();
                    return current;
                }
                catch (InvalidDataException) { /* Manter a última resposta válida, marcada como desatualizada. */ }
            }
            token.ThrowIfCancellationRequested();
            if (previous == null) throw Unavailable();
            stale = true;
            return previous;
        }

        private byte[] Download(string url, bool github, int limit, CancellationToken token)
        {
            try
            {
                using (var timeout = CancellationTokenSource.CreateLinkedTokenSource(token))
                using (var request = new HttpRequestMessage(HttpMethod.Get, url))
                using (var reply = new MemoryStream())
                {
                    timeout.CancelAfter(DownloadTimeout);
                    request.Headers.UserAgent.ParseAdd("APIBrasil-Dev-Shield");
                    request.Headers.Accept.ParseAdd(github ? "application/vnd.github+json" : "application/json");
                    if (github) request.Headers.Add("X-GitHub-Api-Version", "2026-03-10");
                    SourceHttp.Fetch(http, request, reply, limit, timeout.Token, response => {
                        if (github) quota.Observe(response, utcNow());
                    });
                    var bytes = reply.ToArray();
                    // JavaScriptSerializer sozinho também aceita chaves sem aspas e literais de JavaScript.
                    var quotas = new XmlDictionaryReaderQuotas { MaxDepth = 48, MaxStringContentLength = limit };
                    using (var json = JsonReaderWriterFactory.CreateJsonReader(bytes, quotas))
                        while (json.Read()) timeout.Token.ThrowIfCancellationRequested();
                    return bytes;
                }
            }
            catch (Exception)
            {
                // O servidor ou a pilha HTTP podem incluir dados privados nas exceções.
                token.ThrowIfCancellationRequested();
                throw Unavailable();
            }
        }

        private static T Parse<T>(byte[] data, Func<string,T> validate)
        {
            try { return validate(new UTF8Encoding(false, true).GetString(data)); }
            catch (ArgumentException) { throw Unavailable(); }
            catch (InvalidOperationException) { throw Unavailable(); }
            catch (FormatException) { throw Unavailable(); }
            catch (OverflowException) { throw Unavailable(); }
        }

        private static JsonMap Document(string json)
        {
            var parser = new JavaScriptSerializer { MaxJsonLength = MaxCatalog, RecursionLimit = 48 };
            var root = parser.DeserializeObject(json) as JsonMap;
            if (root == null || root.ContainsKey("error")) throw Unavailable();
            return root;
        }

        private static string Advisory(string json, string key, string id)
        {
            object value;
            if (!Document(json).TryGetValue(key, out value) || (value as string) != id) throw Unavailable();
            return json;
        }

        private static HashSet<string> Catalog(string json, CancellationToken token)
        {
            var root = Document(json);
            object value;
            DateTimeOffset released;
            if (!root.TryGetValue("catalogVersion", out value) || String.IsNullOrWhiteSpace(value as string) ||
                !root.TryGetValue("dateReleased", out value) ||
                !DateTimeOffset.TryParse(value as string, CultureInfo.InvariantCulture, DateTimeStyles.None, out released) ||
                !root.TryGetValue("count", out value) || !(value is int) || (int)value <= 0) throw Unavailable();
            int count = (int)value;
            if (!root.TryGetValue("vulnerabilities", out value)) throw Unavailable();
            var rows = value as object[];
            if (rows == null || rows.Length != count) throw Unavailable();
            var ids = new HashSet<string>(StringComparer.Ordinal);
            foreach (object item in rows)
            {
                token.ThrowIfCancellationRequested();
                var row = item as JsonMap;
                if (row == null || !row.TryGetValue("cveID", out value)) throw Unavailable();
                var id = value as string;
                if (id == null || !Cve.IsMatch(id) || !ids.Add(id)) throw Unavailable();
            }
            return ids;
        }

        private static InvalidDataException Unavailable()
        {
            return new InvalidDataException("Aviso de segurança indisponível ou incompleto.");
        }

        // A cota anônima vale para todas as consultas ao GitHub pelo mesmo cliente.
        private sealed class GitHubQuota
        {
            private const int MaxPerHour = 60;
            private readonly Queue<DateTime> requests = new Queue<DateTime>();
            private DateTime next;

            public bool Reserve(DateTime now)
            {
                lock (requests)
                {
                    while (requests.Count != 0 && requests.Peek() <= now.AddHours(-1)) requests.Dequeue();
                    if (now < next || requests.Count >= MaxPerHour) return false;
                    requests.Enqueue(now);
                    return true;
                }
            }

            public void Observe(HttpResponseMessage response, DateTime now)
            {
                var headers = response.Headers;
                IEnumerable<string> values;
                bool exhausted = headers.TryGetValues("X-RateLimit-Remaining", out values) && values.Contains("0");
                if (response.StatusCode != HttpStatusCode.Forbidden && (int)response.StatusCode != 429 && !exhausted) return;
                var retry = now.AddMinutes(1);
                var after = headers.RetryAfter;
                if (after != null && after.Delta.HasValue && after.Delta.Value > TimeSpan.FromMinutes(1))
                    retry = now.Add(after.Delta.Value > Lifetime ? Lifetime : after.Delta.Value);
                if (after != null && after.Date.HasValue && after.Date.Value.UtcDateTime > retry)
                    retry = after.Date.Value.UtcDateTime;
                if (retry > now.Add(Lifetime)) retry = now.Add(Lifetime);
                if (exhausted && headers.TryGetValues("X-RateLimit-Reset", out values))
                    foreach (var value in values)
                    {
                        long seconds;
                        if (!Int64.TryParse(value, out seconds) || seconds < 0 ||
                            seconds > new DateTimeOffset(now.AddDays(1)).ToUnixTimeSeconds()) continue;
                        var reset = DateTimeOffset.FromUnixTimeSeconds(seconds).UtcDateTime;
                        if (reset > retry) retry = reset;
                    }
                lock (requests) if (retry > next) next = retry;
            }
        }
    }
}

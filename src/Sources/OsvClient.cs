using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;

namespace DevShield
{
    // Cada item da resposta do OSV corresponde à posição do pacote no lote enviado.
    internal sealed class OsvClient
    {
        private const string Endpoint = "https://api.osv.dev/v1/querybatch";
        private const int MaxBatch = 100;
        private const int MaxBytes = 2 * 1024 * 1024;
        private const int MaxCache = 20000;
        private static readonly TimeSpan CacheLifetime = TimeSpan.FromMinutes(5);
        private readonly HttpClient http;
        private readonly Dictionary<string, string[]> cache = new Dictionary<string, string[]>();
        private DateTime expires;

        public OsvClient() : this(SourceHttp.Client) { }

        internal OsvClient(HttpClient http) { this.http = http; }

        public Dictionary<string, string[]> Query(IEnumerable<Package> packages, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            try
            {
                using (var timeout = CancellationTokenSource.CreateLinkedTokenSource(token))
                {
                    timeout.CancelAfter(TimeSpan.FromSeconds(90));
                    return CheckPackages(packages, timeout.Token);
                }
            }
            catch (Exception)
            {
                // Erros de rede ou de JSON podem repetir dados privados enviados ao OSV.
                token.ThrowIfCancellationRequested();
                throw new InvalidDataException("Consulta ao OSV indisponível ou incompleta. Tente novamente mais tarde.");
            }
        }

        private Dictionary<string, string[]> CheckPackages(IEnumerable<Package> packages, CancellationToken token)
        {
            var results = new Dictionary<string, string[]>();
            var pending = new List<Package>();
            lock (cache)
            {
                if (DateTime.UtcNow >= expires)
                {
                    cache.Clear();
                    expires = DateTime.UtcNow.Add(CacheLifetime);
                }
                var seen = new HashSet<string>();
                foreach (var package in packages)
                {
                    token.ThrowIfCancellationRequested();
                    if (!seen.Add(package.Key)) continue;
                    string[] ids;
                    if (cache.TryGetValue(package.Key, out ids)) results.Add(package.Key, ids.ToArray());
                    else pending.Add(package);
                }
            }

            for (int start = 0; start < pending.Count; start += MaxBatch)
            {
                int count = Math.Min(MaxBatch, pending.Count - start);
                var batch = pending.GetRange(start, count).Select(p => new OsvQuery(p)).ToList();
                FetchAllPages(batch, token);
                lock (cache)
                {
                    foreach (var item in batch)
                    {
                        results.Add(item.Package.Key, item.Ids.ToArray());
                        if (cache.Count < MaxCache) cache[item.Package.Key] = item.Ids.ToArray();
                    }
                }
            }
            token.ThrowIfCancellationRequested();
            return results;
        }

        private void FetchAllPages(List<OsvQuery> pending, CancellationToken token)
        {
            var json = new JavaScriptSerializer { MaxJsonLength = MaxBytes, RecursionLimit = 12 };
            while (pending.Count != 0)
            {
                token.ThrowIfCancellationRequested();
                string body = json.Serialize(new { queries = pending.Select(q => q.Payload()).ToArray() });
                if (Encoding.UTF8.GetByteCount(body) > MaxBytes) throw new InvalidDataException();

                var envelope = json.DeserializeObject(Post(body, token)) as Dictionary<string, object>;
                if (envelope == null || !envelope.ContainsKey("results")) throw new InvalidDataException();
                var rows = envelope["results"] as object[];
                if (rows == null || rows.Length != pending.Count) throw new InvalidDataException();
                var next = new List<OsvQuery>();
                for (int i = 0; i < rows.Length; i++)
                {
                    if (pending[i].ReadPage(rows[i] as Dictionary<string, object>)) next.Add(pending[i]);
                }
                pending = next;
            }
        }

        private string Post(string body, CancellationToken token)
        {
            using (var request = new HttpRequestMessage(HttpMethod.Post, Endpoint))
            using (var reply = new MemoryStream())
            {
                request.Content = new StringContent(body, Encoding.UTF8, "application/json");
                SourceHttp.Fetch(http, request, reply, MaxBytes, token);
                return new UTF8Encoding(false, true).GetString(reply.GetBuffer(), 0, (int)reply.Length);
            }
        }
    }
}

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;

namespace DevShield
{
    internal sealed class PackageMaintenance
    {
        private const int MaxBytes = 4 * 1024 * 1024;
        private const int MaxRecord = 512 * 1024;
        private static readonly TimeSpan Lifetime = TimeSpan.FromHours(24);
        private readonly AdvisoryCache cache;
        private readonly HttpClient http;
        private readonly Func<DateTime> utcNow;

        internal PackageMaintenance(string data, HttpClient http, Func<DateTime> clock = null)
        {
            cache = new AdvisoryCache(Path.Combine(data, "maintenance"));
            this.http = http ?? SourceHttp.Client;
            utcNow = clock ?? (() => DateTime.UtcNow);
        }

        internal static bool Supports(Package package)
        {
            if (package == null || package.Key.Length > 530 || package.Key.Any(c => c > 127) ||
                ActivityEntry.SafeText(package.Key, 530) != package.Key) return false;
            try
            {
                Package valid = package.Ecosystem == "npm" ? NodeManifest.Resolve(package.Name, package.Version) :
                    package.Ecosystem == "PyPI" ? PythonPackages.Resolve(package.Name, package.Version) : null;
                return valid != null && valid.Key == package.Key;
            }
            catch (RegexMatchTimeoutException) { return false; }
        }

        private static string Address(Package package)
        {
            return package.Ecosystem == "npm" ? "https://registry.npmjs.org/" + package.Name.Replace("/", "%2F") :
                "https://pypi.org/pypi/" + package.Name + "/json";
        }

        internal string Local(Package package)
        {
            if (!Supports(package)) return "Sem dados de manutenção";
            DateTime saved;
            var previous = Load(Address(package), out saved);
            return Describe(package, previous, saved);
        }

        // O clique autoriza apenas a seleção exibida. Revalidar na mesma thread da tela antes de usar a resposta.
        internal async Task<string> QueryAsync(Package package, Func<bool> allowed, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            if (!Supports(package) || !allowed()) return Local(package);
            string url = Address(package);
            DateTime saved;
            var previous = Load(url, out saved);
            if (previous != null && utcNow() - saved < Lifetime) return Describe(package, previous, saved);
            try
            {
                using (var deadline = CancellationTokenSource.CreateLinkedTokenSource(token))
                using (var request = new HttpRequestMessage(HttpMethod.Get, url))
                {
                    deadline.CancelAfter(TimeSpan.FromSeconds(10));
                    if (!allowed()) return Describe(package, previous, saved);
                    using (var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token))
                    {
                        if (response.RequestMessage != null && response.RequestMessage.RequestUri != request.RequestUri)
                            throw new InvalidDataException();
                        var now = utcNow();
                        var record = await Task.Run(() => ReadResponse(response, package, now, deadline.Token));
                        deadline.Token.ThrowIfCancellationRequested();
                        if (!allowed()) return Describe(package, previous, saved);
                        record.Compare(previous);
                        byte[] bytes = Encoding.UTF8.GetBytes(new JavaScriptSerializer().Serialize(record));
                        if (bytes.Length > MaxRecord) throw new InvalidDataException();
                        cache.Save(url, bytes, now, deadline.Token);
                        return Describe(package, record, now);
                    }
                }
            }
            catch (Exception)
            {
                // Exceções do registro podem repetir identificadores privados e trechos da resposta.
                token.ThrowIfCancellationRequested();
                return "A atualização falhou. Tente de novo mais tarde.\r\n" + Describe(package, previous, saved);
            }
        }

        private static MaintenanceRecord ReadResponse(HttpResponseMessage response, Package package, DateTime now,
                                                      CancellationToken token)
        {
            using (var stream = new MemoryStream())
            {
                SourceHttp.CopyResponse(response, stream, MaxBytes, token);
                var json = new UTF8Encoding(false, true).GetString(stream.GetBuffer(), 0, (int)stream.Length);
                return MaintenanceRecord.Read(json, package, now);
            }
        }

        private MaintenanceRecord Load(string url, out DateTime saved)
        {
            var bytes = cache.Read(url, MaxRecord, out saved);
            if (bytes == null || saved > utcNow()) return null;
            try
            {
                return new JavaScriptSerializer().Deserialize<MaintenanceRecord>(Encoding.UTF8.GetString(bytes));
            }
            catch (ArgumentException) { return null; }
            catch (InvalidOperationException) { return null; }
        }

        private string Describe(Package package, MaintenanceRecord record, DateTime saved)
        {
            var lines = new List<string>();
            var now = utcNow();
            if (package.Deprecated) lines.Add("Versão descontinuada nos metadados locais.");
            if (package.PublishedUtc != DateTime.MinValue && package.PublishedUtc <= now)
                lines.Add("Publicação desta versão nos metadados locais em " + Date(package.PublishedUtc) + ".");
            if (record != null)
            {
                var details = new List<string>();
                string version = package.Ecosystem == "PyPI" ? PythonPackages.VersionKey(package.Version) : package.Version;
                if (record.Unpublished || record.Withdrawn.Contains(version)) details.Add("Versão retirada pelo registro.");
                if (record.Deprecated.Contains(version)) details.Add("Versão descontinuada.");
                if (record.Published > 0)
                {
                    var last = new DateTime(record.Published, DateTimeKind.Utc);
                    details.Add("Última publicação em " + Date(last) + ".");
                    if (last <= now.AddYears(-2)) details.Add("Revise o uso após dois anos sem publicação.");
                }
                if (record.Replaced) details.Add("Todos os mantenedores mudaram. Confira a origem da próxima atualização.");
                if (details.Count == 0) details.Add("Sem dados de manutenção");
                lines.Add(package.Ecosystem + " em " + Date(saved) + (now - saved >= Lifetime ? " (consulta vencida)" : "") +
                    " · " + String.Join(" ", details));
            }
            return lines.Count == 0 ? "Sem dados de manutenção" : String.Join("\r\n", lines);
        }

        private static string Date(DateTime time)
        {
            return time.ToString("dd/MM/yyyy", CultureInfo.InvariantCulture);
        }
    }
}

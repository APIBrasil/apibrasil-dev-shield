using System;
using System.Collections.Generic;
using System.IO;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

namespace DevShield
{
    // A validação antes da publicação é a mesma usada ao reabrir uma lista salva.
    internal sealed class FeedList
    {
        private const int MaxUrlBytes = 128 * 1024 * 1024;
        private const int MaxEntries = 500000;
        private const int MaxRowLength = 65536;
        private readonly HashSet<string> urls;
        private readonly DatadogManifest manifest;

        private FeedList() { urls = new HashSet<string>(StringComparer.Ordinal); }
        private FeedList(DatadogManifest manifest) { this.manifest = manifest; }

        public int Count { get { return manifest == null ? urls.Count : manifest.Count; } }
        public int Skipped { get; private set; }

        public static int ByteLimit(FeedSource source)
        {
            return source.Ecosystem() == null ? MaxUrlBytes : DatadogManifest.MaxBytes;
        }

        internal static byte[] Fingerprint(FileStream stream, FeedSource source, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            if (stream.Length > ByteLimit(source)) throw new InvalidDataException();
            using (var hash = SHA256.Create())
            {
                var buffer = new byte[64 * 1024];
                int count;
                while ((count = stream.Read(buffer, 0, buffer.Length)) > 0)
                {
                    token.ThrowIfCancellationRequested();
                    hash.TransformBlock(buffer, 0, count, buffer, 0);
                }
                hash.TransformFinalBlock(buffer, 0, 0);
                return hash.Hash;
            }
        }

        public bool Contains(string url)
        {
            return urls != null && urls.Contains(url);
        }

        public bool Contains(Package package)
        {
            return manifest != null && manifest.Contains(package);
        }

        public static FeedList Load(string path, CancellationToken token = default(CancellationToken),
                                   FeedSource source = FeedSource.URLhaus)
        {
            token.ThrowIfCancellationRequested();
            // Uma varredura pode terminar de ler a versão anterior durante a troca atômica.
            using (var stream = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete))
                return Read(stream, token, source, null);
        }

        internal static int Download(FeedSource source, string authKey, string destination, CancellationToken token,
                                     HttpClient client, Action validating = null)
        {
            token.ThrowIfCancellationRequested();
            var endpoint = FeedCatalog.Endpoint(source, authKey);
            try
            {
                using (var timeout = CancellationTokenSource.CreateLinkedTokenSource(token))
                using (var request = new HttpRequestMessage(HttpMethod.Get, endpoint))
                using (var content = new MemoryStream())
                {
                    timeout.CancelAfter(TimeSpan.FromSeconds(90));
                    SourceHttp.Fetch(client, request, content, ByteLimit(source), timeout.Token);
                    content.Position = 0;
                    if (validating != null) validating();
                    int count = Read(content, timeout.Token, source, authKey).Count;
                    SaveValidated(content, Path.GetFullPath(destination), timeout.Token);
                    return count;
                }
            }
            catch (Exception)
            {
                // A exceção de transporte pode conter a chave de autenticação do URLhaus.
                token.ThrowIfCancellationRequested();
                throw new InvalidDataException("Não foi possível atualizar a lista de " + source.Label() + ".");
            }
        }

        private static void SaveValidated(MemoryStream content, string destination, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            string folder = Path.GetDirectoryName(destination);
            Directory.CreateDirectory(folder);
            string staging = Path.Combine(folder, Path.GetRandomFileName());
            var file = new FileStream(staging, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            try
            {
                using (file) content.WriteTo(file);
                token.ThrowIfCancellationRequested();
                if (File.Exists(destination)) File.Replace(staging, destination, null);
                else File.Move(staging, destination);
            }
            finally { File.Delete(staging); }
        }

        internal static FeedList Read(Stream stream, CancellationToken token, FeedSource source, string authKey = null)
        {
            string ecosystem = source.Ecosystem();
            if (ecosystem != null) return new FeedList(DatadogManifest.Read(stream, ecosystem, token));
            if (stream.Length > MaxUrlBytes) throw new InvalidDataException("Lista acima de 128 MiB.");
            var list = new FeedList();
            var urlhaus = source == FeedSource.URLhaus ? new UrlhausList(authKey) : null;
            using (var reader = new StreamReader(stream, new UTF8Encoding(false, true), true, 4096, true))
            {
                string line;
                while ((line = reader.ReadLine()) != null)
                {
                    token.ThrowIfCancellationRequested();
                    if (line.Length > MaxRowLength) throw InvalidList();
                    string row = line.Trim();
                    string url = urlhaus != null ? urlhaus.Parse(row) : row;
                    if (url == null) continue;
                    if (urlhaus == null && (row.Length == 0 || row[0] == '#')) continue;
                    if (urlhaus == null ? !IsLiteral(url) : !IsUrl(url))
                    {
                        // A lista ativa inclui URLs com delimitadores literais. Cortá-las geraria falsos positivos.
                        if (source != FeedSource.PhishingDatabase || !IsUrl(url) ||
                            url.IndexOf('<') >= 0 || url.IndexOf('>') >= 0) throw InvalidList();
                        list.Skipped++;
                        continue;
                    }
                    list.urls.Add(url);
                    if (list.Count > MaxEntries) throw InvalidList();
                }
            }
            if (list.Count == 0) throw InvalidList();
            return list;
        }

        // Uri.TryCreate aceita espaços e delimitadores HTML. O TXT e os campos JSON já delimitam a URL.
        internal static bool IsLiteral(string row)
        {
            if (!row.StartsWith("https://", StringComparison.OrdinalIgnoreCase) &&
                !row.StartsWith("http://", StringComparison.OrdinalIgnoreCase)) return false;
            foreach (char c in row)
                if (Char.IsWhiteSpace(c) || Char.IsControl(c) || c == '<' || c == '>' || c == '"' ||
                    c == '\\' || c == '|' || c == '\x60') return false;
            return IsUrl(row);
        }

        private static bool IsUrl(string url)
        {
            Uri parsed;
            return Uri.TryCreate(url, UriKind.Absolute, out parsed) &&
                (parsed.Scheme == Uri.UriSchemeHttp || parsed.Scheme == Uri.UriSchemeHttps);
        }

        private static InvalidDataException InvalidList()
        {
            return new InvalidDataException("Lista de URLs vazia, inválida ou acima do limite.");
        }
    }
}

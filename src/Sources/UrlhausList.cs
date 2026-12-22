using System;
using System.Collections.Generic;
using System.IO;
using System.Net.Http;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace DevShield
{
    // Normalizar o caminho ou a consulta pode criar correspondências entre URLs distintas.
    internal sealed class UrlhausList
    {
        private const int MaxBytes = 128 * 1024 * 1024;
        private const int MaxEntries = 500000;
        private const int MaxRowLength = 65536;
        private const int MinimumExportColumns = 4; // id, dateadded, url e url_status
        private readonly HashSet<string> urls = new HashSet<string>(StringComparer.Ordinal);

        private UrlhausList() { }

        public int Count { get { return urls.Count; } }

        public bool Contains(string url)
        {
            return urls.Contains(url);
        }

        public static UrlhausList Load(string path)
        {
            using (var stream = File.OpenRead(path))
                return Read(stream, CancellationToken.None);
        }

        public static void Download(string authKey, string destination, CancellationToken token)
        {
            Download(authKey, destination, token, SourceHttp.Client);
        }

        internal static void Download(string authKey, string destination, CancellationToken token, HttpClient client)
        {
            token.ThrowIfCancellationRequested();
            if (authKey == null || !Regex.IsMatch(authKey, @"\A[a-zA-Z0-9_-]{1,256}\z"))
                throw new InvalidDataException("Confira a chave do URLhaus.");
            try
            {
                using (var timeout = CancellationTokenSource.CreateLinkedTokenSource(token))
                {
                    timeout.CancelAfter(TimeSpan.FromSeconds(90));
                    ReplaceList(authKey, Path.GetFullPath(destination), timeout.Token, client);
                }
            }
            catch (Exception)
            {
                // A exceção original pode conter a URL completa, inclusive a chave de autenticação.
                token.ThrowIfCancellationRequested();
                throw new InvalidDataException("Não foi possível atualizar a lista do URLhaus. Confira a chave e a conexão.");
            }
        }

        private static void ReplaceList(string authKey, string destination, CancellationToken token, HttpClient client)
        {
            string endpoint = "https://urlhaus-api.abuse.ch/v2/files/exports/" + authKey + "/recent.csv";
            using (var request = new HttpRequestMessage(HttpMethod.Get, endpoint))
            using (var content = new MemoryStream())
            {
                SourceHttp.Fetch(client, request, content, MaxBytes, token);
                content.Position = 0;
                Read(content, token, authKey);
                SaveValidated(content, destination, token);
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

        private static UrlhausList Read(Stream stream, CancellationToken token, string authKey = null)
        {
            if (stream.Length > MaxBytes)
                throw new InvalidDataException("Lista URLhaus acima de 128 MiB.");
            var list = new UrlhausList();
            int exportColumns = 0;
            using (var reader = new StreamReader(stream, new UTF8Encoding(false, true), true, 4096, true))
            {
                string line;
                while ((line = reader.ReadLine()) != null)
                {
                    token.ThrowIfCancellationRequested();
                    if (line.Length > MaxRowLength) throw InvalidList();
                    if (authKey != null && line.Contains(authKey)) throw InvalidList();
                    string row = line.Trim();
                    if (row.Length == 0 || row[0] == '#') continue;
                    if (row.StartsWith("id,dateadded,url,", StringComparison.OrdinalIgnoreCase) ||
                        row.StartsWith("\"id\",\"dateadded\",\"url\",", StringComparison.OrdinalIgnoreCase)) continue;
                    string url = row;
                    if (authKey != null || !row.StartsWith("http", StringComparison.OrdinalIgnoreCase))
                    {
                        int columns;
                        url = UrlColumn(row, out columns);
                        // A lista local aceita linhas em formatos diferentes. recent.csv tem esquema único.
                        if (authKey != null)
                        {
                            if (exportColumns == 0) exportColumns = columns;
                            if (columns < MinimumExportColumns || columns != exportColumns) throw InvalidList();
                        }
                    }
                    if (!IsUrl(url)) throw InvalidList();
                    list.urls.Add(url);
                    if (list.Count > MaxEntries) throw InvalidList();
                }
            }
            if (list.Count == 0) throw InvalidList();
            return list;
        }

        // Na exportação da URLhaus o indicador está na terceira coluna. Os demais links são metadados.
        private static string UrlColumn(string row, out int columns)
        {
            int start = 0, column = 0;
            bool quoted = false;
            string url = null;
            for (int pos = 0; pos <= row.Length; pos++)
            {
                if (pos < row.Length && row[pos] == '"') quoted = !quoted;
                if (quoted || (pos < row.Length && row[pos] != ',')) continue;
                if (column == 2)
                {
                    url = row.Substring(start, pos - start).Trim();
                    if (url.Length >= 2 && url[0] == '"' && url[url.Length - 1] == '"')
                        url = url.Substring(1, url.Length - 2).Replace("\"\"", "\"");
                }
                start = pos + 1;
                column++;
            }
            if (quoted || url == null) throw InvalidList();
            columns = column;
            return url;
        }

        private static bool IsUrl(string url)
        {
            Uri parsed;
            return Uri.TryCreate(url, UriKind.Absolute, out parsed) &&
                (parsed.Scheme == Uri.UriSchemeHttp || parsed.Scheme == Uri.UriSchemeHttps);
        }

        private static InvalidDataException InvalidList()
        {
            return new InvalidDataException("Lista URLhaus vazia, inválida ou acima do limite.");
        }
    }
}

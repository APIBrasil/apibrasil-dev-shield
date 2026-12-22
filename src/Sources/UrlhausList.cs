using System;
using System.IO;
using System.Text.RegularExpressions;

namespace DevShield
{
    // O TXT local também aceita linhas CSV. A exportação autenticada precisa manter o mesmo esquema.
    internal sealed class UrlhausList
    {
        private const int MinimumExportColumns = 4; // id, dateadded, url e url_status
        private readonly string authKey;
        private int exportColumns;

        public UrlhausList(string authKey) { this.authKey = authKey; }

        internal static bool IsValidKey(string authKey)
        {
            return authKey != null && Regex.IsMatch(authKey, @"\A[a-zA-Z0-9_-]{1,256}\z");
        }

        public string Parse(string row)
        {
            if (authKey != null && row.Contains(authKey)) throw InvalidList();
            if (row.Length == 0 || row[0] == '#' ||
                row.StartsWith("id,dateadded,url,", StringComparison.OrdinalIgnoreCase) ||
                row.StartsWith("\"id\",\"dateadded\",\"url\",", StringComparison.OrdinalIgnoreCase)) return null;
            if (authKey == null && row.StartsWith("http", StringComparison.OrdinalIgnoreCase)) return row;

            int columns;
            var url = UrlColumn(row, out columns);
            if (authKey != null)
            {
                if (exportColumns == 0) exportColumns = columns;
                if (columns < MinimumExportColumns || columns != exportColumns) throw InvalidList();
            }
            return url;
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

        private static InvalidDataException InvalidList()
        {
            return new InvalidDataException("Lista URLhaus vazia, inválida ou acima do limite.");
        }
    }
}

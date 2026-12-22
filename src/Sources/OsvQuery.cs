using System.Collections.Generic;
using System.IO;
using System.Text.RegularExpressions;

namespace DevShield
{
    // O token de continuação do OSV é individual, mesmo numa consulta de vários pacotes.
    internal sealed class OsvQuery
    {
        private const int MaxPages = 16;
        private const int MaxTokenLength = 4096;
        private readonly HashSet<string> tokens = new HashSet<string>();
        private readonly HashSet<string> seen = new HashSet<string>();
        private string pageToken;
        public readonly Package Package;
        public readonly List<string> Ids = new List<string>();

        public OsvQuery(Package package) { Package = package; }

        public Dictionary<string, object> Payload()
        {
            var payload = new Dictionary<string, object>();
            payload["package"] = new { name = Package.Name, ecosystem = Package.Ecosystem };
            payload["version"] = Package.Version;
            if (pageToken != null) payload["page_token"] = pageToken;
            return payload;
        }

        public bool ReadPage(Dictionary<string, object> row)
        {
            // {} indica ausência de registros. Erros ou formatos inesperados não comprovam cobertura.
            if (row == null) throw new InvalidDataException();
            foreach (var key in row.Keys)
                if (key != "vulns" && key != "next_page_token") throw new InvalidDataException();

            object value;
            if (row.TryGetValue("vulns", out value))
            {
                var vulns = value as object[];
                if (vulns == null) throw new InvalidDataException();
                foreach (var item in vulns)
                {
                    var vuln = item as Dictionary<string, object>;
                    if (vuln == null || !vuln.TryGetValue("id", out value)) throw new InvalidDataException();
                    string id = value as string;
                    if (id == null || !Regex.IsMatch(id, @"\A[A-Za-z0-9][A-Za-z0-9_+.:/-]{0,127}\z"))
                        throw new InvalidDataException();
                    if (seen.Add(id)) Ids.Add(id);
                }
            }

            if (!row.TryGetValue("next_page_token", out value)) return false;
            pageToken = value as string;
            if (string.IsNullOrEmpty(pageToken) || pageToken.Length > MaxTokenLength ||
                !tokens.Add(pageToken) || tokens.Count >= MaxPages) throw new InvalidDataException();
            return true;
        }
    }
}

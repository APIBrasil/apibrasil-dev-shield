using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;
using System.Linq;

namespace DevShield
{
    internal sealed class Alert
    {
        public readonly string RelativePath;
        public readonly Finding Issue;
        public readonly string Identity;
        public Alert(string path, Finding issue, string evidence = "")
        {
            RelativePath = path;
            Issue = issue;
            Identity = path + "|" + issue.Title + "|" + issue.Package + "|" + issue.Detail + "|" + evidence;
        }
    }

    internal sealed class ScanResult
    {
        public readonly List<Alert> Alerts = new List<Alert>();
        public Package[] Packages;
        public int Unresolved;
        public int Incomplete;
        public int FileCount;
        public int UrlCount;

        public static ScanResult Create(FolderIndex index, Func<string, bool> matches,
                                        Dictionary<string, string[]> advisories)
        {
            var scan = new ScanResult { FileCount = index.Files.Count, Incomplete = index.Incomplete };
            var packages = new Dictionary<string, Package>();
            var seen = new HashSet<string>();
            foreach (var pair in index.Files)
            {
                var path = pair.Key.Substring(index.Root.Length);
                var data = pair.Value;
                scan.Unresolved += data.Unresolved;
                scan.UrlCount += data.Urls.Count;
                foreach (var finding in data.Findings) scan.Add(seen, path, finding);
                if (matches != null)
                    foreach (var address in data.Urls.Where(matches))
                        scan.AddUrl(seen, path, data, address);
                foreach (var package in data.Packages)
                {
                    packages[package.Key] = package;
                    string[] ids;
                    if (advisories == null || !advisories.TryGetValue(package.Key, out ids)) continue;
                    foreach (var id in ids)
                    {
                        bool malicious = id.StartsWith("MAL-", StringComparison.Ordinal);
                        scan.Add(seen, path, new Finding(malicious ? "Crítico" : "Revisar",
                            malicious ? "Pacote reportado como malicioso" : "Vulnerabilidade conhecida",
                            "OSV · " + id + ". " + (malicious ? "Interrompa o uso e investigue a instalação." :
                            "Confira o aviso e as versões corrigidas antes de atualizar."), package.Key));
                    }
                }
            }
            scan.Packages = packages.Values.ToArray();
            scan.Alerts.Sort((a,b) => {
                int n = Priority(a.Issue.Level).CompareTo(Priority(b.Issue.Level));
                return n == 0 ? StringComparer.OrdinalIgnoreCase.Compare(a.Identity, b.Identity) : n;
            });
            return scan;
        }

        private void AddUrl(HashSet<string> seen, string path, FileReport report, string address)
        {
            // Distingue mudanças mesmo quando a única diferença está em parâmetros confidenciais.
            string evidence;
            using (var sha = SHA256.Create())
                evidence = Convert.ToBase64String(sha.ComputeHash(Encoding.UTF8.GetBytes(address)));
            HashSet<string> owners;
            bool resolved = report.ResolvedOwners.TryGetValue(address, out owners);
            if (!resolved) owners = new HashSet<string> { report.Owner };
            foreach (var owner in owners)
                Add(seen, path, new Finding("Crítico", "URL encontrada no URLhaus",
                    (resolved ? "Revise o campo resolved do pacote indicado." : "Revise os links deste arquivo.") +
                    " Confira a origem do download antes de instalar.", owner), evidence);
        }

        private void Add(HashSet<string> seen, string path, Finding issue, string evidence = "")
        {
            var alert = new Alert(path, issue, evidence);
            if (seen.Add(alert.Identity)) Alerts.Add(alert);
        }

        private static int Priority(string level)
        {
            return level == "Crítico" ? 0 : level == "Alto" ? 1 : 2;
        }
    }
}

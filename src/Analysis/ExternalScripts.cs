using System;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;

namespace DevShield
{
    // Somente referências literais dentro do pacote. Nenhum argumento vira comando do monitor.
    internal static class ExternalScripts
    {
        private const int Limit = 32;
        private static readonly Regex Local = FileScan.Pattern(
            @"(?:^|[;&|]\s*)(?:(?:node(?:\.exe)?|python[\d.]*|py|php|bash|sh|cmd|powershell|pwsh)(?:\.exe)?" +
            @"(?:\s+(?:-[\w-]+|/c))*\s+)?[""']?(?<path>[^""';&|<>]+?\.(?:[mc]?js|ps1|bat|cmd|py|sh|php))(?=[""'\s;&|]|$)");

        public static bool Candidate(string path)
        {
            switch (Path.GetExtension(path).ToLowerInvariant())
            {
                case ".js": case ".mjs": case ".cjs": case ".py": case ".sh":
                case ".ps1": case ".bat": case ".cmd": case ".php": return true;
                default: return false;
            }
        }

        public static void Track(string command, FileScan scan)
        {
            scan.Report.InstallDigest = FileAnalyzer.Fingerprint(scan.Report.InstallDigest + command);
            foreach (Match match in Local.Matches(command))
            {
                string relative = match.Groups["path"].Value.Trim().Replace('/', '\\');
                var parts = relative.Split('\\');
                if (parts.Any(p => p != "." && (p.TrimEnd(' ', '.').Length == 0 ||
                    p.TrimEnd(' ', '.') != p || p.StartsWith(".env", StringComparison.OrdinalIgnoreCase)
                    || p.Equals(".git", StringComparison.OrdinalIgnoreCase)))
                    || relative.IndexOfAny(Path.GetInvalidPathChars()) >= 0 || relative.IndexOfAny(new[] { ':', '*', '?', '$', '%' }) >= 0
                    || scan.Report.Scripts.Count >= Limit)
                {
                    scan.Report.Warning = "Referência externa ou ambígua no script de instalação.";
                    break;
                }
                scan.Report.Scripts.Add(relative);
            }
        }

        public static void Read(string text, FileScan scan)
        {
            scan.Report.Area = Protection.Scripts;
            scan.ExtractUrls(text);
            InstallSignals.Examine(text, "script externo de instalação", "", scan, Protection.Scripts);
        }
    }
}

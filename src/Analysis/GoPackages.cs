using System;
using System.Collections.Generic;
using System.IO;
using System.Text.RegularExpressions;

namespace DevShield
{
    internal static class GoPackages
    {
        private static readonly Regex Module = FileScan.Pattern(
            @"\A[a-z0-9-]+(?:\.[a-z0-9-]+)+(?:/[a-z0-9_~-][a-z0-9._~-]*)*\z");
        private static readonly Regex Spaces = FileScan.Pattern(@"\s+");

        public static void Read(string path, string text, FileScan scan)
        {
            bool sums = Path.GetFileName(path).Equals("go.sum", StringComparison.OrdinalIgnoreCase);
            var dependencies = new List<Package>();
            var replacements = new Dictionary<string, Package>();
            string group = null;
            bool recognized = false;
            foreach (string raw in PackageFormats.Lines(text, scan))
            {
                string line = raw.TrimStart();
                if (sums)
                {
                    var parts = Spaces.Split(line);
                    if (parts.Length != 3 || !parts[2].StartsWith("h1:", StringComparison.Ordinal))
                    {
                        scan.Report.Warning = PackageFormats.Invalid;
                        continue;
                    }
                    recognized = true;
                    if (!parts[1].EndsWith("/go.mod", StringComparison.Ordinal)) scan.Add(Resolve(parts[0], parts[1]));
                    continue;
                }
                int comment = line.IndexOf("//", StringComparison.Ordinal);
                if (comment >= 0) line = line.Substring(0, comment).TrimEnd();
                if (line.Length == 0) continue;
                if (line == ")") { group = null; continue; }
                var fields = Spaces.Split(line);
                string directive = group ?? fields[0];
                int start = group == null ? 1 : 0;
                if (directive == "module") recognized = true;
                if (directive != "require" && directive != "replace" && directive != "exclude") continue;
                recognized = true;
                if (fields.Length == 2 && fields[1] == "(") { group = directive; continue; }
                if (directive == "require")
                {
                    if (fields.Length != start + 2) { scan.Report.Warning = PackageFormats.Invalid; continue; }
                    dependencies.Add(Resolve(fields[start], fields[start + 1]));
                }
                else ReadReplacement(directive, fields, start, replacements, scan);
            }
            if (!recognized || group != null) scan.Report.Warning = PackageFormats.Invalid;
            // As substituições podem aparecer após os require, inclusive apontando para diretórios locais.
            foreach (var dependency in dependencies)
            {
                Package replacement;
                if (dependency != null && (replacements.TryGetValue(dependency.Key, out replacement) ||
                    replacements.TryGetValue(dependency.Name, out replacement))) scan.Add(replacement);
                else scan.Add(dependency);
            }
        }

        private static void ReadReplacement(string directive, string[] fields, int start,
                                            Dictionary<string, Package> replacements, FileScan scan)
        {
            int arrow = directive == "exclude" ? fields.Length : Array.IndexOf(fields, "=>");
            if (arrow != start + 1 && arrow != start + 2) { scan.Report.Warning = PackageFormats.Invalid; return; }
            string key = fields[start];
            if (arrow == start + 2)
            {
                var package = Resolve(key, fields[start + 1]);
                if (package == null) { scan.Report.Warning = PackageFormats.Invalid; return; }
                key = package.Key;
            }
            replacements[key] = fields.Length == arrow + 3 ? Resolve(fields[arrow + 1], fields[arrow + 2]) : null;
        }

        internal static Package Resolve(string name, string version)
        {
            if (name.Length > 255 || !Module.IsMatch(name) || !version.StartsWith("v", StringComparison.Ordinal))
                return null;
            var exact = NodeManifest.Resolve("go", version);
            return exact == null ? null : new Package("Go", name, exact.Version);
        }
    }
}

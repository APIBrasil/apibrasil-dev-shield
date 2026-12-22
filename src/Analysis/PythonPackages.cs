using System;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;

namespace DevShield
{
    internal static class PythonPackages
    {
        private const int MaxName = 255;
        private const int MaxVersion = 256;
        private static readonly Regex Name = FileScan.Pattern(@"\A[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?\z");
        private static readonly Regex Separators = FileScan.Pattern(@"[._-]+");
        private static readonly Regex Pin = FileScan.Pattern(
            @"\A([a-z0-9._-]+)\s*(?:\[[a-z0-9.,_ \t-]+\]\s*)?===?\s*([^\s;]+)" +
            @"(?:\s*;|\s+--hash(?:=|\s)|\s+#|\s*\z)");
        private static readonly Regex Version = FileScan.Pattern(
            @"\Av?(?:(?<epoch>[0-9]+)!)?(?<release>[0-9]+(?:\.[0-9]+)*)" +
            @"(?:[._-]?(?<pre>alpha|beta|preview|pre|rc|a|b|c)[._-]?(?<preN>[0-9]*))?" +
            @"(?:-(?<postN>[0-9]+)|[._-]?(?:post|rev|r)[._-]?(?<postN>[0-9]*))?" +
            @"(?:[._-]?dev[._-]?(?<devN>[0-9]*))?(?:\+(?<local>[a-z0-9]+(?:[._-][a-z0-9]+)*))?\z");
        private static readonly Regex Continuation = FileScan.Pattern(@"\\\r?\n");
        private static readonly Regex Reference = FileScan.Pattern(
            @"\A(?:-[rce]|--(?:requirement|constraint|editable)(?:=|\s))");
        private static readonly Regex Entry = FileScan.Pattern(@"\A[\w.]+:[\w.]+\z");

        public static void ReadRequirements(string text, FileScan scan)
        {
            // Linhas de hash pertencem ao mesmo requisito e não identificam outro pacote.
            using (var reader = new StringReader(Continuation.Replace(text, "")))
            {
                string line;
                while ((line = reader.ReadLine()) != null)
                {
                    line = line.Trim();
                    if (line.Length == 0 || line[0] == '#') continue;
                    scan.ExtractUrls(line);
                    if (line[0] == '-')
                    {
                        if (Reference.IsMatch(line)) scan.Report.Unresolved++;
                        continue;
                    }
                    Match match = Pin.Match(line);
                    scan.Add(match.Success ? Resolve(match.Groups[1].Value, match.Groups[2].Value) : null);
                }
            }
        }

        public static void ReadMetadata(string text, FileScan scan)
        {
            scan.ExtractUrls(text);
            string name = null;
            string version = null;
            bool ambiguous = false;
            using (var reader = new StringReader(text))
            {
                // Após o primeiro parágrafo o METADATA pode conter exemplos com "Name" e "Version".
                string line;
                while (!String.IsNullOrEmpty(line = reader.ReadLine()))
                {
                    if (line.StartsWith("Name:", StringComparison.OrdinalIgnoreCase))
                    {
                        ambiguous |= name != null;
                        name = line.Substring("Name:".Length).Trim();
                    }
                    if (line.StartsWith("Version:", StringComparison.OrdinalIgnoreCase))
                    {
                        ambiguous |= version != null;
                        version = line.Substring("Version:".Length).Trim();
                    }
                }
            }
            Package installed = ambiguous ? null : Resolve(name, version);
            scan.Add(installed);
            if (installed != null) scan.Report.Owner = installed.Key;
            if (installed == null)
                scan.Report.Warning = "Nome ou versão ausente, inválido ou duplicado nos metadados do Python.";
        }

        public static void ReadStartup(string text, bool entryPoint, FileScan scan)
        {
            bool automatic = false;
            string extension = entryPoint ? ".start" : ".pth";
            using (var reader = new StringReader(text))
            {
                string line;
                while ((line = reader.ReadLine()) != null)
                {
                    if (line.Length == 0 || line[0] == '#') continue;
                    scan.ExtractUrls(line);
                    if (entryPoint ? !Entry.IsMatch(line.Trim()) :
                        !line.StartsWith("import ", StringComparison.Ordinal) &&
                        !line.StartsWith("import\t", StringComparison.Ordinal)) continue;
                    automatic = true;
                    if (!entryPoint) InstallSignals.Examine(line, extension, "", scan);
                }
            }
            if (automatic && scan.Report.Findings.Count == 0)
                scan.Report.Findings.Add(new Finding("Revisar", "Inicialização automática do Python",
                    "O arquivo " + extension + " contém uma instrução que pode rodar ao iniciar o Python. " +
                    "Confirme se o ambiente e o pacote que a criou são confiáveis.", ""));
        }

        internal static Package Resolve(string name, string version)
        {
            if (String.IsNullOrEmpty(name) || name.Length > MaxName || !Name.IsMatch(name)) return null;
            if (String.IsNullOrEmpty(version) || version.Length > MaxVersion || !Version.IsMatch(version))
                return null;
            return new Package("PyPI", NormalizeName(name), version);
        }

        internal static string NormalizeName(string name)
        {
            return Separators.Replace(name.ToLowerInvariant(), "-");
        }

        // A identidade PEP 440 vale para a comparação exata; o inventário conserva a grafia publicada.
        internal static string VersionKey(string version)
        {
            if (String.IsNullOrEmpty(version) || version.Any(ch => ch > 127)) return version;
            var match = Version.Match(version);
            if (!match.Success) return version;

            var fields = match.Groups;
            string epoch = Number(fields["epoch"].Value);
            var release = fields["release"].Value.Split('.').Select(Number).ToArray();
            int count = release.Length;
            while (count > 1 && release[count - 1] == "0") count--;
            string key = (epoch == "0" ? "" : epoch + "!") + String.Join(".", release, 0, count);
            if (fields["pre"].Success)
            {
                string label = fields["pre"].Value.ToLowerInvariant();
                if (label == "alpha") label = "a";
                else if (label == "beta") label = "b";
                else if (label == "c" || label == "pre" || label == "preview") label = "rc";
                key += label + Number(fields["preN"].Value);
            }
            if (fields["postN"].Success) key += ".post" + Number(fields["postN"].Value);
            if (fields["devN"].Success) key += ".dev" + Number(fields["devN"].Value);
            if (fields["local"].Success)
            {
                var segments = fields["local"].Value.ToLowerInvariant().Split('.', '-', '_');
                key += "+" + String.Join(".", segments.Select(s => s.All(Char.IsDigit) ? Number(s) : s));
            }
            return key;
        }

        private static string Number(string digits)
        {
            var value = digits.TrimStart('0');
            return value.Length == 0 ? "0" : value;
        }
    }
}

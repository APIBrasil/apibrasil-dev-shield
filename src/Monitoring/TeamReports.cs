using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;
using JsonMap = System.Collections.Generic.Dictionary<string, object>;

namespace DevShield
{
    internal static class TeamReports
    {
        private const int MaxPolicyBytes = 1024 * 1024;
        private const int MaxKeyLength = 600;
        private const int MaxReportBytes = 16384;
        private const int MaxReports = 100;
        private const string DateFormat = "yyyy-MM-dd";
        private static readonly string[] Levels = { "Crítico", "Alto", "Revisar" };
        private static readonly Dictionary<Protection, string> Areas = new Dictionary<Protection, string> {
            { Protection.Dependencies, "Dependências" }, { Protection.Composer, "Dependências" },
            { Protection.Ecosystems, "Dependências" }, { Protection.Typos, "Nomes parecidos" },
            { Protection.Scripts, "Scripts externos" }, { Protection.Credentials, "Credenciais" },
            { Protection.Agents, "Agentes de IA e MCP" }, { Protection.Git, "Git" },
            { Protection.Extensions, "Extensões VS Code" }, { Protection.Docker, "Docker" },
            { Protection.Install, "Pré-instalação" }, { Protection.Trust, "Confiança" },
            { Protection.Team, "Equipe" }
        };

        public static void Apply(string policyPath, ScanResult result)
        {
            if (String.IsNullOrWhiteSpace(policyPath)) return;
            HashSet<string> prohibited;
            try { prohibited = ReadPolicy(policyPath); }
            catch (Exception error)
            {
                if (!LocalSource.Unavailable(error) && !(error is RegexMatchTimeoutException)) throw;
                result.SourceFailed = true;
                result.Alerts.Add(new Alert("Dev Shield", new Finding("Revisar", "Política de equipe indisponível",
                    "Confira se a lista local contém uma chave de pacote e versão exata por linha.", "", Protection.Team)));
                return;
            }
            result.PolicyDigest = FileAnalyzer.Fingerprint(String.Join("\n", prohibited.OrderBy(k => k, StringComparer.Ordinal)));
            foreach (var package in result.Packages ?? new Package[0])
                if (prohibited.Remove(package.Key))
                    result.Alerts.Add(new Alert("Dev Shield", new Finding("Alto", "Versão proibida pela equipe",
                        "Consulte a política da equipe e atualize ou substitua o pacote antes de instalar.",
                        package.Key, Protection.Team)));
        }

        private static HashSet<string> ReadPolicy(string path)
        {
            var keys = new HashSet<string>(StringComparer.Ordinal);
            using (var stream = LocalSource.Open(path))
            using (var reader = new StreamReader(stream, new UTF8Encoding(true, true), false))
            {
                if (stream.Length > MaxPolicyBytes) throw new InvalidDataException();
                string row;
                while ((row = reader.ReadLine()) != null)
                {
                    string key = row.Trim();
                    if (key.Length == 0 || key[0] == '#') continue;
                    if (key.Length > MaxKeyLength || !IsCanonicalKey(key)) throw new InvalidDataException();
                    keys.Add(key);
                }
            }
            if (keys.Count == 0) throw new InvalidDataException();
            return keys;
        }

        // A mesma normalização dos manifestos evita aceitar proibições que nunca vão corresponder.
        private static bool IsCanonicalKey(string key)
        {
            int slash = key.IndexOf('/');
            int separator = key.LastIndexOf('@');
            if (slash < 1 || separator <= slash + 1 || separator == key.Length - 1) return false;
            string name = key.Substring(slash + 1, separator - slash - 1);
            string version = key.Substring(separator + 1);
            Package exact;
            switch (key.Substring(0, slash))
            {
                case "npm": exact = NodeManifest.Resolve(name, version); break;
                case "PyPI": exact = PythonPackages.Resolve(name, version); break;
                case "Packagist": exact = ComposerPackages.Resolve(name, version); break;
                case "NuGet": exact = NuGetPackages.Resolve(name, version); break;
                case "Go": exact = GoPackages.Resolve(name, "v" + version); break;
                case "crates.io":
                    exact = NodeManifest.Resolve(name, version);
                    return exact != null && exact.Version == version && TomlPackages.CrateName.IsMatch(name);
                default: return false;
            }
            return exact != null && exact.Key == key;
        }

        public static void Export(string path, ScanResult scan)
        {
            try
            {
                if (String.IsNullOrEmpty(path) || path.Length < 4 || path[1] != ':' || path[2] != '\\' ||
                    path.IndexOf(':', 2) != -1 || Path.GetFullPath(path) != path ||
                    Path.GetFileName(path).StartsWith(".env", StringComparison.OrdinalIgnoreCase) ||
                    !FolderIndex.IsLocal(Path.GetDirectoryName(path))) throw new InvalidDataException();
                var totals = new Totals();
                byte[] exported = totals.Export(scan);
                using (var output = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    if (!FolderIndex.MatchesPath(output.SafeFileHandle, path)) throw new InvalidDataException();
                    output.Write(exported, 0, exported.Length);
                }
            }
            catch (Exception error)
            {
                if (!LocalSource.Unavailable(error)) throw;
                throw new InvalidDataException("Escolha um nome novo em uma pasta local com permissão de gravação.");
            }
        }

        public static string Summarize(string[] paths)
        {
            if (paths == null || paths.Length == 0 || paths.Length > MaxReports ||
                paths.Distinct(StringComparer.OrdinalIgnoreCase).Count() != paths.Length)
                throw new InvalidDataException("Selecione de 1 a 100 relatórios locais distintos.");
            var totals = new Totals();
            try
            {
                foreach (string path in paths)
                using (var input = LocalSource.Open(path))
                using (var reader = new StreamReader(input, new UTF8Encoding(true, true), false))
                {
                    if (input.Length > MaxReportBytes) throw new InvalidDataException();
                    totals.Include(reader.ReadToEnd());
                }
            }
            catch (Exception error)
            {
                if (!(LocalSource.Unavailable(error) || error is InvalidOperationException ||
                    error is FormatException || error is OverflowException)) throw;
                throw new InvalidDataException("Selecione apenas relatórios locais íntegros gerados pelo Dev Shield.");
            }
            return totals.Summary(paths.Length);
        }

        // Somente chaves fixas saem do computador. Caminhos, pacotes e alertas nunca são serializados.
        private sealed class Totals
        {
            private readonly Dictionary<string, long> levels = Levels.ToDictionary(key => key, key => 0L);
            private readonly Dictionary<string, long> areas = Areas.Values.Distinct().ToDictionary(key => key, key => 0L);
            private long files;
            private bool includesPreviousAreas;

            public byte[] Export(ScanResult scan)
            {
                if (scan == null || scan.FileCount < 0) throw new InvalidDataException();
                foreach (var alert in scan.Alerts)
                {
                    string area;
                    if (!Areas.TryGetValue(alert.Issue.Area, out area) || !levels.ContainsKey(alert.Issue.Level))
                        throw new InvalidDataException();
                    levels[alert.Issue.Level]++;
                    areas[area]++;
                }
                var report = new {
                    data = DateTime.UtcNow.ToString(DateFormat, CultureInfo.InvariantCulture),
                    arquivos = scan.FileCount, gravidade = levels, areas = areas
                };
                return Encoding.UTF8.GetBytes(new JavaScriptSerializer().Serialize(report));
            }

            public void Include(string json)
            {
                var parser = new JavaScriptSerializer { RecursionLimit = 5, MaxJsonLength = MaxReportBytes };
                var report = parser.DeserializeObject(json) as JsonMap;
                object date, count, severity, groups;
                DateTime parsed;
                // A representação emitida pelo app impede que chaves duplicadas alterem os totais.
                if (report == null || report.Count != 4 || parser.Serialize(report) != json ||
                    !report.TryGetValue("data", out date) || !DateTime.TryParseExact(date as string, DateFormat,
                        CultureInfo.InvariantCulture, DateTimeStyles.None, out parsed) ||
                    !report.TryGetValue("arquivos", out count) || !(count is int) || (int)count < 0 ||
                    !report.TryGetValue("gravidade", out severity) || !report.TryGetValue("areas", out groups))
                    throw new InvalidDataException();
                if (AddCounts(levels, severity as JsonMap) != AddAreas(groups as JsonMap))
                    throw new InvalidDataException();
                files += (int)count;
            }

            // Relatórios antigos não cruzam áreas com gravidades. Os totais por gravidade são históricos.
            private long AddAreas(JsonMap values)
            {
                if (values == null) throw new InvalidDataException();
                if (values.Count == areas.Count) return AddCounts(areas, values);
                long previous = 0;
                foreach (string key in new[] { "Binários", "Ransomware" })
                {
                    object count;
                    if (!values.TryGetValue(key, out count) || !(count is int) || (int)count < 0)
                        throw new InvalidDataException();
                    previous += (int)count;
                    values.Remove(key);
                }
                if (previous > 0) includesPreviousAreas = true;
                return previous + AddCounts(areas, values);
            }

            private static long AddCounts(Dictionary<string, long> totals, JsonMap values)
            {
                if (values == null || values.Count != totals.Count) throw new InvalidDataException();
                long sum = 0;
                foreach (var pair in values)
                {
                    if (!totals.ContainsKey(pair.Key) || !(pair.Value is int) || (int)pair.Value < 0)
                        throw new InvalidDataException();
                    totals[pair.Key] += (int)pair.Value;
                    sum += (int)pair.Value;
                }
                return sum;
            }

            public string Summary(int reports)
            {
                var text = new StringBuilder();
                text.AppendLine(Count(reports, "relatório") + " · " + Count(files, "arquivo") + " · " +
                    Count(levels.Values.Sum(), "alerta"));
                text.AppendLine().AppendLine("Gravidade");
                foreach (string key in Levels) text.AppendLine(key + " · " + levels[key].ToString("N0"));
                if (areas.Values.Any(count => count > 0))
                {
                    text.AppendLine().AppendLine("Alertas por área");
                    foreach (var pair in areas.Where(p => p.Value > 0).OrderByDescending(p => p.Value))
                        text.AppendLine(pair.Key + " · " + pair.Value.ToString("N0"));
                }
                if (includesPreviousAreas)
                    text.AppendLine().AppendLine("O total inclui alertas de áreas descontinuadas.");
                return text.ToString().TrimEnd();
            }

            private static string Count(long value, string noun)
            {
                return value.ToString("N0") + " " + noun + (value == 1 ? "" : "s");
            }
        }
    }
}

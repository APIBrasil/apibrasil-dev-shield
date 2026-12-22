using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;
using JsonMap = System.Collections.Generic.Dictionary<string, object>;

namespace DevShield
{
    // Só campos validados e rótulos locais podem sair de um registro público.
    internal static class AdvisoryParser
    {
        private const int MaxCharacters = 2 * 1024 * 1024;
        private static readonly Regex OsvId = new Regex(@"\A[A-Za-z0-9_]+-[A-Za-z0-9:_.-]+\z");
        private static readonly Regex Cve = new Regex(@"\ACVE-[0-9]{4}-[0-9]{4,19}\z");
        private static readonly Regex Ghsa = new Regex(@"\AGHSA(?:-[A-Z0-9]{4}){3}\z");
        private static readonly Regex Timestamp = new Regex(
            @"\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?(?:Z|[+-][0-9]{2}:[0-9]{2})\z");
        private static readonly object[] Empty = new object[0];

        public static AdvisoryInfo Osv(string json, string expectedId, Package package)
        {
            var root = Document(json);
            var ids = new List<string> { Identity(root, expectedId, false) };
            foreach (var alias in Items(root, "aliases")) AddAlias(ids, alias as string, null);
            var info = new AdvisoryInfo { Ids = ids.Distinct().ToArray(), Withdrawn = Withdrawn(root, "withdrawn") };
            if (info.Withdrawn) return info;

            var database = Field(root, "database_specific") as JsonMap;
            info.Severity = Severity(Text(database, "severity"));
            foreach (var cwe in Items(database, "cwe_ids"))
            {
                info.Category = AdvisoryCategory.Cwe(cwe as string);
                if (info.Category.Length != 0) break;
            }
            if (info.Category.Length == 0) info.Category = AdvisoryCategory.Summary(Text(root, "summary"));
            info.Score = OsvScore(root) ?? Score(Field(database, "cvss_score"));
            var ranges = new AdvisoryRanges(package);
            foreach (var affected in Rows(root, "affected"))
            {
                if (!ranges.Matches(Field(affected, "package") as JsonMap)) continue;
                ranges.Osv(affected);
                if (!info.Score.HasValue) info.Score = OsvScore(affected);
            }
            info.Fixed = ranges.Fix();
            return info;
        }

        public static AdvisoryInfo GitHub(string json, string expectedId, Package package)
        {
            var root = Document(json);
            var ids = new List<string> { Identity(root, expectedId, true) };
            AddAlias(ids, Text(root, "cve_id"), "CVE");
            foreach (var id in Rows(root, "identifiers"))
            {
                string type = Text(id, "type");
                if (type == "GHSA" || type == "CVE") AddAlias(ids, Text(id, "value"), type);
            }
            var info = new AdvisoryInfo { Ids = ids.Distinct().ToArray(), Withdrawn = Withdrawn(root, "withdrawn_at") };
            if (info.Withdrawn) return info;

            var cvss = Field(root, "cvss_severities") as JsonMap;
            info.Score = GitHubScore(cvss, "cvss_v4") ?? GitHubScore(cvss, "cvss_v3") ?? GitHubScore(root, "cvss");
            info.Severity = Severity(Text(root, "severity"));
            foreach (var cwe in Rows(root, "cwes"))
            {
                info.Category = AdvisoryCategory.Cwe(Text(cwe, "cwe_id"));
                if (info.Category.Length != 0) break;
            }
            if (info.Category.Length == 0) info.Category = AdvisoryCategory.Summary(Text(root, "summary"));
            var ranges = new AdvisoryRanges(package);
            foreach (var affected in Rows(root, "vulnerabilities"))
                if (ranges.Matches(Field(affected, "package") as JsonMap))
                    ranges.GitHub(Text(affected, "vulnerable_version_range"), Text(affected, "first_patched_version"));
            info.Fixed = ranges.Fix();
            return info;
        }

        private static string Identity(JsonMap root, string expected, bool github)
        {
            string id = Text(root, github ? "ghsa_id" : "id");
            if (String.IsNullOrEmpty(id) || id.Length > 128 || !OsvId.IsMatch(id)) throw Invalid();
            string upper = id.ToUpperInvariant();
            if (github || upper.StartsWith("GHSA-", StringComparison.Ordinal))
            {
                if (!Ghsa.IsMatch(upper) || !String.Equals(id, expected, StringComparison.OrdinalIgnoreCase)) throw Invalid();
                return "GHSA-" + id.Substring(5).ToLowerInvariant();
            }
            if (id != expected || (upper.StartsWith("CVE-", StringComparison.Ordinal) && !Cve.IsMatch(id))) throw Invalid();
            return id;
        }

        private static void AddAlias(List<string> ids, string value, string type)
        {
            if (String.IsNullOrEmpty(value) || value.Length > 32 || !OsvId.IsMatch(value)) return;
            string upper = value.ToUpperInvariant();
            if (type != null && !upper.StartsWith(type + "-", StringComparison.Ordinal)) return;
            if (Ghsa.IsMatch(upper)) upper = "GHSA-" + upper.Substring(5).ToLowerInvariant();
            else if (!Cve.IsMatch(upper)) return;
            ids.Add(upper);
        }

        private static bool Withdrawn(JsonMap root, string field)
        {
            if (Field(root, field) == null) return false;
            string date = Text(root, field);
            DateTimeOffset when;
            if (date == null || date.Length > 40 || !Timestamp.IsMatch(date) ||
                !DateTimeOffset.TryParse(date, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out when))
                throw Invalid();
            return true;
        }

        private static string Severity(string value)
        {
            string label = (value ?? "").ToUpperInvariant();
            switch (label)
            {
                case "MEDIUM": return "MODERATE";
                case "LOW": case "MODERATE": case "HIGH": case "CRITICAL": return label;
                default: return "";
            }
        }

        private static double? GitHubScore(JsonMap root, string field)
        {
            return Score(Field(Field(root, field) as JsonMap, "score"));
        }

        private static double? OsvScore(JsonMap root)
        {
            double? best = null;
            int priority = 0;
            foreach (var item in Rows(root, "severity"))
            {
                string type = Text(item, "type");
                int rank = type == "CVSS_V4" ? 4 : type == "CVSS_V3" ? 3 : type == "CVSS_V2" ? 2 : 0;
                if (rank <= priority) continue;
                object value = Field(item, "score");
                var score = Score(value);
                if (!score.HasValue && type == "CVSS_V3") score = Cvss3.BaseScore(value as string);
                if (!score.HasValue) continue;
                priority = rank;
                best = score;
            }
            return best;
        }

        // Pontuações explícitas usam ponto decimal, independentemente da região do Windows.
        private static double? Score(object value)
        {
            if (!(value is string || value is decimal || value is double || value is int || value is long)) return null;
            double score;
            string number = Convert.ToString(value, CultureInfo.InvariantCulture);
            if (Double.TryParse(number, NumberStyles.AllowDecimalPoint, CultureInfo.InvariantCulture, out score) &&
                score >= 0 && score <= 10) return score;
            return null;
        }

        private static JsonMap Document(string text)
        {
            try
            {
                var reader = new JavaScriptSerializer { MaxJsonLength = MaxCharacters, RecursionLimit = 32 };
                var root = reader.DeserializeObject(text) as JsonMap;
                if (root == null || root.ContainsKey("error")) throw Invalid();
                return root;
            }
            catch (Exception error)
            {
                if (!(error is ArgumentException || error is InvalidOperationException ||
                    error is OverflowException || error is FormatException)) throw;
                // A exceção do desserializador pode reproduzir o documento remoto.
                throw Invalid();
            }
        }

        internal static object Field(JsonMap map, string key)
        {
            object value;
            return map != null && map.TryGetValue(key, out value) ? value : null;
        }

        internal static string Text(JsonMap map, string key) { return Field(map, key) as string; }

        internal static object[] Items(JsonMap map, string key)
        {
            object value = Field(map, key);
            if (value == null) return Empty;
            if (!(value is object[])) throw Invalid();
            return (object[])value;
        }

        internal static IEnumerable<JsonMap> Rows(JsonMap map, string key)
        {
            foreach (var item in Items(map, key))
            {
                if (!(item is JsonMap)) throw Invalid();
                yield return (JsonMap)item;
            }
        }

        private static InvalidDataException Invalid()
        {
            return new InvalidDataException("Aviso de segurança inválido ou diferente do solicitado.");
        }
    }
}

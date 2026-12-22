using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text.RegularExpressions;

namespace DevShield
{
    internal sealed class PackageFix
    {
        public readonly Package Package;
        public readonly string Target;
        public PackageFix(Package package, string target) { Package = package; Target = target; }
    }

    // Uma ocorrência por arquivo, pacote, versão e conjunto de identificadores equivalentes.
    internal sealed class AdvisoryGroup
    {
        private readonly SortedSet<string> ids = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> fixes = new HashSet<string>();
        private string category = "";
        private double? score;
        private string kevId;
        private bool github, critical, high;
        public string MalwareId { get; private set; }

        internal static bool IsMalwareId(string id)
        {
            return !String.IsNullOrEmpty(id) && Regex.IsMatch(id, @"\AMAL-[0-9]{4}-[0-9]{1,19}\z");
        }

        public AdvisoryGroup(string id)
        {
            ids.Add(id);
            // Somente um identificador retornado para esta versão pelo OSV, nunca um alias de outra fonte.
            MalwareId = IsMalwareId(id) ? id : "";
        }

        public void Include(AdvisoryInfo info, bool fromGitHub)
        {
            ids.UnionWith(info.Ids);
            github |= fromGitHub;
            if (info.Fixed.Length > 0) fixes.Add(info.Fixed);
            if (info.Category.Length > 0 && (category.Length == 0 || fromGitHub)) category = info.Category;
            if (info.Score.HasValue && (!score.HasValue || score < info.Score)) score = info.Score;
            critical |= info.Severity == "CRITICAL";
            high |= info.Severity == "HIGH";
        }

        private void Merge(AdvisoryGroup other)
        {
            ids.UnionWith(other.ids);
            fixes.UnionWith(other.fixes);
            if (category.Length == 0) category = other.category;
            if (other.score.HasValue && (!score.HasValue || score < other.score)) score = other.score;
            github |= other.github;
            if (MalwareId.Length == 0) MalwareId = other.MalwareId;
            critical |= other.critical;
            high |= other.high;
        }

        // Um novo alias pode unir dois grupos já formados.
        public static AdvisoryGroup[] Combine(IEnumerable<AdvisoryGroup> records, HashSet<string> kev)
        {
            var owners = new Dictionary<string, AdvisoryGroup>(StringComparer.OrdinalIgnoreCase);
            foreach (var record in records)
            {
                var matches = record.ids.Where(owners.ContainsKey).Select(id => owners[id]).Distinct().ToArray();
                var group = matches.FirstOrDefault() ?? record;
                if (group != record) group.Merge(record);
                foreach (var other in matches.Skip(1)) group.Merge(other);
                foreach (string id in group.ids) owners[id] = group;
            }
            var groups = owners.Values.Distinct().ToArray();
            foreach (var group in groups)
                group.kevId = kev == null ? null : group.ids.FirstOrDefault(kev.Contains);
            return groups;
        }

        public static PackageFix Suggest(Package package, AdvisoryGroup[] groups)
        {
            if (groups.Length == 0 || groups.Any(g => g.MalwareId.Length != 0 || g.fixes.Count != 1)) return null;
            string candidate = groups[0].fixes.Single();
            return groups.All(g => g.fixes.Contains(candidate)) ? new PackageFix(package, candidate) : null;
        }

        public Finding Describe(Package package, Protection area, bool datadog = false)
        {
            bool exploited = kevId != null;
            bool malicious = MalwareId.Length != 0;
            string id = kevId ?? ids.FirstOrDefault(i => i.StartsWith("CVE-", StringComparison.Ordinal)) ?? ids.Min;
            string title = exploited ? id + " · CISA KEV" : id;
            string reason = category.Length == 0 ? "Vulnerabilidade conhecida" : category;
            string level = malicious || exploited || critical || score >= 9 ? "Crítico" :
                high || score >= 7 ? "Alto" : "Revisar";
            string sources = "OSV · " + (github ? "GitHub Advisory · " : "");
            string references = String.Join(", ", ids.OrderByDescending(i => i == id).Take(6));
            if (malicious)
                return new Finding(level, "Pacote reportado como malicioso", sources +
                    (datadog ? "Datadog " + package.Ecosystem + " · " : "") + references +
                    ". Interrompa o uso e investigue a instalação.", package.Key, area);

            string rating = score.HasValue ? "CVSS " + score.Value.ToString("0.0", CultureInfo.GetCultureInfo("pt-BR")) :
                "Sem nota CVSS";
            string fix = fixes.Count == 1 ? "Corrigida em " + fixes.Single() + "." :
                fixes.Count == 0 ? "Sem versão corrigida confirmada." : "As fontes divergem sobre a correção.";
            string priority = exploited ? "CISA KEV · Exploração conhecida. " : "";
            return new Finding(level, exploited ? title : title + " · " + reason, sources + priority + rating + " · " + fix +
                " " + reason + ". " + references, package.Key, area);
        }
    }
}

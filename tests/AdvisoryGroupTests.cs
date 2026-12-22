using System.Collections.Generic;
using System.Linq;

namespace DevShield
{
    internal static class AdvisoryGroupTests
    {
        private const string First = "CVE-2025-1100";
        private const string Listed = "CVE-2025-9900";
        private static readonly Package Sample = new Package("PyPI", "example", "1.0.0");

        public static void Run()
        {
            SelectListedCve();
            MergeThroughSharedAliases();
        }

        // A primeira CVE na ordem alfabética pode não ser a que consta no catálogo.
        private static void SelectListedCve()
        {
            var group = new AdvisoryGroup(First);
            group.Include(new AdvisoryInfo { Ids = new[] { Listed } }, false);
            var records = AdvisoryGroup.Combine(new[] { group }, new HashSet<string> { Listed });
            var alert = records.Single().Describe(Sample, Protection.Ecosystems);
            Check.True(alert.Title.Contains("CISA KEV") && alert.Title.Contains(Listed) && !alert.Title.Contains(First),
                "Destacar apenas a CVE do grupo que consta no KEV");
            Check.Equal("Crítico", alert.Level, "Preservar a prioridade da exploração conhecida");
            Check.True(alert.Detail.Contains(First) && alert.Detail.Contains(Listed), "Preservar os dois IDs nos detalhes");
            var ordinary = AdvisoryGroup.Combine(records, null).Single().Describe(Sample, Protection.Ecosystems);
            Check.True(ordinary.Title.Contains(First) && !ordinary.Title.Contains("KEV") && ordinary.Level == "Revisar",
                "Sem o catálogo, não atribuir o destaque de uma análise anterior");
        }

        // Um aviso posterior pode ligar grupos que não compartilhavam identificadores entre si.
        private static void MergeThroughSharedAliases()
        {
            const string ghsa = "GHSA-abcd-1234-efgh", other = "CVE-2025-7777";
            var first = new AdvisoryGroup(First);
            var second = new AdvisoryGroup(ghsa);
            second.Include(new AdvisoryInfo { Ids = new[] { Listed } }, true);
            var bridge = new AdvisoryGroup("PYSEC-2025-123");
            bridge.Include(new AdvisoryInfo { Ids = new[] { First, ghsa } }, false);
            var records = AdvisoryGroup.Combine(new[] { first, second, bridge, new AdvisoryGroup(other) },
                new HashSet<string> { Listed });
            Check.Equal(2, records.Length, "Unir os grupos ligados pelo terceiro aviso e preservar a CVE independente");
            var alerts = records.Select(g => g.Describe(Sample, Protection.Ecosystems)).ToArray();
            var priority = alerts.Single(a => a.Level == "Crítico");
            Check.True(priority.Title.Contains(Listed) && priority.Detail.Contains(First) &&
                priority.Detail.Contains(ghsa) && priority.Detail.Contains("PYSEC-2025-123"),
                "Avaliar o KEV após a união transitiva de todos os IDs");
            Check.True(alerts.Any(a => a.Title.Contains(other) && a.Level == "Revisar" && !a.Title.Contains("KEV")),
                "Não transferir a prioridade entre avisos independentes");
        }
    }
}

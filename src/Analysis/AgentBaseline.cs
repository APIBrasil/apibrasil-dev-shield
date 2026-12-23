using System;
using System.Collections.Generic;

namespace DevShield
{
    internal static class AgentBaseline
    {
        private const int DigestLength = 64;
        private static readonly string[] Aspects = { "comando ou argumentos", "origem", "permissões", "execução automática" };

        internal static void Collect(ScanResult result, string relativePath, FileReport report)
        {
            if (report.AgentConfigurations.Count == 0) return;
            string scope = ((result.Root ?? "") + "\0" + relativePath).Replace('/', '\\').ToUpperInvariant();
            foreach (var item in report.AgentConfigurations)
            {
                string key = FileAnalyzer.Fingerprint(scope + "\0" + item.Key);
                result.AgentConfigurations[key] = item.Fingerprints;
                result.AgentDetails[key] = new AgentConfiguration(key, item.Fingerprints, item.Location, relativePath);
            }
        }

        internal static void Compare(ScanResult result, Dictionary<string,string> previous)
        {
            if (previous == null || previous.Count == 0) return;
            foreach (var item in result.AgentDetails.Values)
            {
                string before;
                if (!previous.TryGetValue(item.Key, out before) || before == null ||
                    before.Length != DigestLength * Aspects.Length || before == item.Fingerprints) continue;
                var changes = new List<string>();
                for (int i = 0; i < Aspects.Length; i++)
                {
                    int offset = i * DigestLength;
                    if (String.CompareOrdinal(before, offset, item.Fingerprints, offset, DigestLength) != 0)
                        changes.Add(Aspects[i]);
                }
                string detail = item.Location + ". Mudança em " + String.Join(", ", changes) +
                    ". Confira a configuração antes de permitir a execução.";
                var issue = new Finding("Revisar", "Configuração de agente ou tarefa alterada", detail, "",
                    Protection.Agents, FileAnalyzer.Fingerprint(item.Key + before + item.Fingerprints));
                result.Alerts.Add(new Alert(item.Path, issue) { Changed = true });
            }
        }
    }
}

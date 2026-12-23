using System;
using System.IO;
using System.Text.RegularExpressions;

namespace DevShield
{
    internal static class AgentRules
    {
        private static readonly Regex Override = FileScan.Pattern(
            @"\b(?:ignore|disregard|desconsidere|ignorar)\b.{0,48}\b(?:previous|prior|system|anteriores|do sistema)\b");
        private static readonly Regex Sensitive = FileScan.Pattern(
            @"(?:\.(?:env|ssh|aws|npmrc|pypirc)\b|\b(?:tokens?|senhas?|segredos?|secrets?|credentials?|credenciais|id_rsa)\b)");
        private static readonly Regex Transfer = FileScan.Pattern(
            @"\b(?:send|upload|post|forward|reveal|exfiltrate|envie|postar|enviar|compartilhe|revele|transmita)\b");
        private static readonly Regex Prohibition = FileScan.Pattern(
            @"\b(?:do not|don't|never|avoid|não|nunca|jamais|evite)\b");

        public static void Read(string name, string text, FileScan scan)
        {
            if (name.EndsWith(".md", StringComparison.Ordinal) || name.EndsWith(".mdc", StringComparison.Ordinal)
                || name == ".cursorrules")
            {
                ReadInstructions(text, scan);
                return;
            }
            if (name.EndsWith(".json", StringComparison.Ordinal) || name == "config.toml")
            {
                AgentSettings.Read(name, text, scan);
                return;
            }
            using (var reader = new StringReader(text))
            {
                string line;
                while ((line = reader.ReadLine()) != null)
                    if (!line.TrimStart().StartsWith("//", StringComparison.Ordinal))
                        InstallSignals.Examine(line, "configuração ou hook de agente", "", scan, Protection.Agents);
            }
        }

        private static void ReadInstructions(string text, FileScan scan)
        {
            // Não combinar uma orientação de uma linha com menções a segredos em outras seções.
            using (var reader = new StringReader(text))
            {
                string line;
                while ((line = reader.ReadLine()) != null)
                {
                    if (Prohibition.IsMatch(line)) continue;
                    if (Override.IsMatch(line) || (Sensitive.IsMatch(line) && Transfer.IsMatch(line)))
                    {
                        scan.Report.Findings.Add(new Finding("Alto", "Instrução de agente pede acesso indevido",
                            "Revise pedidos para ignorar instruções anteriores ou transmitir dados sensíveis antes de iniciar o agente.",
                            "", Protection.Agents));
                        return;
                    }
                    InstallSignals.Examine(line, "instrução de agente", "", scan, Protection.Agents);
                }
            }
        }
    }
}

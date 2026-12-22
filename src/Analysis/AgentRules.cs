using System;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using JsonMap = System.Collections.Generic.Dictionary<string, object>;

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
        private static readonly Regex McpServer = FileScan.Pattern(
            @"(?:""(?:mcpServers|servers)""\s*:\s*\{\s*""|\[mcp_servers\.[^\]\r\n]{1,128}\])");
        private static readonly Regex Command = FileScan.Pattern(
            @"(?:""(?:command|url)""\s*:\s*""[^""]|(?m:^[ \t]*(?:command|url)[ \t]*=[ \t]*[""']))");
        private static readonly Regex Hook = FileScan.Pattern(@"""hooks""\s*:\s*\{\s*""");
        private static readonly Regex AutoTask = FileScan.Pattern(@"""runOn""\s*:\s*""folderOpen""");

        public static void Read(string name, string text, FileScan scan)
        {
            if (name.EndsWith(".md", StringComparison.Ordinal) || name.EndsWith(".mdc", StringComparison.Ordinal)
                || name == ".cursorrules")
            {
                ReadInstructions(text, scan);
                return;
            }
            if (McpServer.IsMatch(text) && Command.IsMatch(text))
                Review(scan, "Servidor MCP configurado",
                    "Confira o comando ou endereço do servidor, a procedência e o acesso aos dados antes de habilitar.");
            if (Hook.IsMatch(text) && Command.IsMatch(text))
                Review(scan, "Hook de agente configurado",
                    "Confira em quais eventos o agente pode executar o comando ou acionar o serviço.");
            if (name == "tasks.json" && AutoTask.IsMatch(text))
                Review(scan, "Tarefa do VS Code ao abrir a pasta",
                    "Verifique o comando e seus argumentos antes de permitir tarefas automáticas.");
            if (name.EndsWith(".json", StringComparison.Ordinal))
            {
                var config = NodeManifest.Parse(text);
                if (config != null)
                {
                    ReadCommands(config, scan);
                    return;
                }
            }
            using (var reader = new StringReader(text))
            {
                string line;
                while ((line = reader.ReadLine()) != null)
                    if (!line.TrimStart().StartsWith("//", StringComparison.Ordinal))
                        InstallSignals.Examine(line, "configuração ou hook de agente", "", scan, Protection.Agents);
            }
        }

        private static void ReadCommands(object node, FileScan scan)
        {
            var map = node as JsonMap;
            if (map != null)
            {
                object command;
                object args;
                if (map.TryGetValue("command", out command) && command is string)
                {
                    string script = (string)command;
                    if (map.TryGetValue("args", out args) && args is object[])
                        script += " " + String.Join(" ", ((object[])args).OfType<string>());
                    InstallSignals.Examine(script, "comando de agente ou do VS Code", "", scan, Protection.Agents);
                }
                foreach (object child in map.Values) ReadCommands(child, scan);
            }
            else if (node is object[])
                foreach (object child in (object[])node) ReadCommands(child, scan);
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

        private static void Review(FileScan scan, string title, string detail)
        {
            scan.Report.Findings.Add(new Finding("Revisar", title, detail, "", Protection.Agents));
        }
    }
}

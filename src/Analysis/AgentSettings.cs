using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using JsonMap = System.Collections.Generic.Dictionary<string, object>;

namespace DevShield
{
    // Cada servidor, tarefa ou hook é avaliado isoladamente, inclusive quando a desativação vem no fim.
    internal sealed class AgentSettings
    {
        private const int MaxEntries = 512;
        private const string Invalid = "Configuração de agente incompleta ou fora do formato reconhecido.";
        private static readonly Regex Section = FileScan.Pattern(
            @"^\[mcp_servers\.(?<name>[\w-]+|""[^""]+""|'[^']+')\]$");
        private static readonly Regex JsonToken = FileScan.Pattern(
            @"""(?:[^""\\]|\\.)*""|//[^\r\n]*|/\*[\s\S]*?\*/|,(?=\s*[\]}])");
        private readonly FileScan scan;
        private readonly Dictionary<string,int> taskLabels = new Dictionary<string,int>();
        private int servers, tasks, hooks;

        private AgentSettings(FileScan scan) { this.scan = scan; }

        internal static void Read(string name, string text, FileScan scan)
        {
            var settings = new AgentSettings(scan);
            if (name == "config.toml") { settings.Toml(text); return; }
            JsonMap config = NodeManifest.Parse(text);
            if (config == null)
            {
                // VS Code aceita JSON com comentários e vírgula final. Preservar strings com URLs.
                string json = JsonToken.Replace(text, token => token.Value[0] == '"' ? token.Value : " ");
                config = NodeManifest.Parse(json);
            }
            if (config == null) { scan.Report.Warning = Invalid; return; }
            if (Disabled(config)) return;
            settings.Json(config, name == "tasks.json", false, "");
        }

        private static object Get(JsonMap map, string field)
        {
            object value;
            return map != null && map.TryGetValue(field, out value) ? value : null;
        }

        private static bool Disabled(JsonMap map)
        {
            return true.Equals(Get(map, "disabled")) || false.Equals(Get(map, "enabled"));
        }

        private void Json(object node, bool taskFile, bool hook, string path)
        {
            if (node is object[])
            {
                int index = 0;
                foreach (object child in (object[])node) Json(child, taskFile, hook, path + "[" + index++ + "]");
                return;
            }
            var map = node as JsonMap;
            if (map == null || Disabled(map)) return;
            if (hook && (Get(map, "command") is string || Get(map, "url") is string))
            {
                Inspect(map, "hook/" + path, "Hook " + ++hooks, "Hook de agente configurado", true);
                return;
            }
            if (!hook && Get(map, "command") is string)
                ExamineCommand(map, "comando de agente ou do VS Code", "");
            foreach (var field in map)
            {
                if (field.Key == "mcpServers" || field.Key == "servers")
                {
                    var entries = field.Value as JsonMap;
                    if (entries == null) { scan.Report.Warning = Invalid; continue; }
                    foreach (var server in entries)
                        Server(server.Value as JsonMap, path + "/" + field.Key + "/" + server.Key, "Servidor MCP " + ++servers);
                }
                else if (taskFile && field.Key == "tasks" && field.Value is object[])
                {
                    foreach (var task in ((object[])field.Value).OfType<JsonMap>()) Task(task);
                }
                else if (!(field.Key == "hooks" && true.Equals(Get(map, "disableAllHooks"))))
                    Json(field.Value, taskFile, hook || field.Key == "hooks", path + "/" + field.Key);
            }
        }

        private void Task(JsonMap item)
        {
            int index = ++tasks;
            if (Disabled(item)) return;
            string name = Get(item, "label") as string ?? Get(item, "taskName") as string;
            string identity = "task/" + index;
            if (name != null)
            {
                int previous;
                taskLabels.TryGetValue(name, out previous);
                taskLabels[name] = previous + 1;
                identity = "label/" + previous + "/" + name;
            }
            bool automatic = "folderOpen".Equals(Get(Get(item, "runOptions") as JsonMap, "runOn"));
            Inspect(item, identity, "Tarefa do VS Code " + index,
                automatic ? "Tarefa do VS Code ao abrir a pasta" : null, automatic);
        }

        private void Server(JsonMap item, string identity, string location)
        {
            if (item == null || Disabled(item)) return;
            if (String.IsNullOrWhiteSpace(Get(item, "command") as string) &&
                String.IsNullOrWhiteSpace(Get(item, "url") as string) &&
                String.IsNullOrWhiteSpace(Get(item, "serverUrl") as string)) return;
            bool automatic = true.Equals(Get(item, "autoStart")) || true.Equals(Get(item, "auto_start"))
                || "automatic".Equals(Get(item, "startup"));
            Inspect(item, "server/" + identity, location, "Servidor MCP configurado", automatic);
        }

        private void Inspect(JsonMap item, string identity, string location, string title, bool automatic)
        {
            if (scan.Report.AgentConfigurations.Count >= MaxEntries) { scan.Report.Warning = Invalid; return; }
            bool permissions;
            var config = AgentConfiguration.Create(item, identity, location, out permissions);
            scan.Report.AddAgent(config);
            string evidence = FileAnalyzer.Fingerprint(config.Key + config.Fingerprints);
            if (title != null)
            {
                bool remote = Get(item, "url") is string || Get(item, "serverUrl") is string;
                string detail = location + ". " + (remote ? "Origem remota. " : "Comando local. ") +
                    (permissions ? "Revise as permissões definidas. " : "") +
                    (automatic ? "Execução automática configurada. " : "") +
                    "Confirme a procedência e o acesso aos dados antes de permitir a execução.";
                scan.Report.Findings.Add(new Finding("Revisar", title, detail, "", Protection.Agents, evidence));
            }
            ExamineCommand(item, location, evidence);
            foreach (string platform in new[] { "windows", "linux", "osx" })
            {
                var platformOptions = Get(item, platform) as JsonMap;
                if (platformOptions == null || Disabled(platformOptions) ||
                    (!platformOptions.ContainsKey("command") && !platformOptions.ContainsKey("args"))) continue;
                var effective = new JsonMap(item);
                foreach (var pair in platformOptions) effective[pair.Key] = pair.Value;
                ExamineCommand(effective, location + " (" + platform + ")", evidence);
            }
        }

        private void ExamineCommand(JsonMap item, string location, string evidence)
        {
            string command = Get(item, "command") as string;
            if (String.IsNullOrWhiteSpace(command)) return;
            object arguments = Get(item, "args");
            if (arguments is object[]) command += " " + String.Join(" ", ((object[])arguments).OfType<string>());
            else if (arguments is string) command += " " + arguments;
            InstallSignals.Examine(command, location, "", scan, Protection.Agents, evidence);
        }

        private void Toml(string text)
        {
            using (var reader = new StringReader(text))
            {
                string raw, key = "", location = "";
                int number = 0;
                JsonMap item = null;
                while ((raw = reader.ReadLine()) != null)
                {
                    number++;
                    string line = YamlBlock.WithoutComment(raw).Trim();
                    if (line.Length == 0) continue;
                    if (line[0] == '[')
                    {
                        if (item != null) Server(item, key, location);
                        var match = Section.Match(line);
                        item = match.Success ? new JsonMap() : null;
                        key = YamlBlock.Unquote(match.Groups["name"].Value);
                        location = "Servidor MCP na linha " + number;
                        continue;
                    }
                    if (item == null) continue;
                    int separator = line.IndexOf('=');
                    if (separator < 1) continue;
                    string field = line.Substring(0, separator).Trim();
                    string value = line.Substring(separator + 1).Trim();
                    if (value.StartsWith("[", StringComparison.Ordinal) && !value.EndsWith("]", StringComparison.Ordinal))
                    {
                        var list = new StringBuilder(value);
                        while ((raw = reader.ReadLine()) != null)
                        {
                            number++;
                            string part = YamlBlock.WithoutComment(raw).Trim();
                            list.Append(' ').Append(part);
                            if (part.EndsWith("]", StringComparison.Ordinal)) break;
                        }
                        if (raw == null) { scan.Report.Warning = Invalid; return; }
                        value = list.ToString();
                    }
                    bool flag;
                    item[field] = Boolean.TryParse(value, out flag) ? (object)flag : YamlBlock.Unquote(value);
                }
                if (item != null) Server(item, key, location);
            }
        }
    }
}

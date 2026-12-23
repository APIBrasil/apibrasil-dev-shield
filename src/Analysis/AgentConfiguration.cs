using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text;
using JsonMap = System.Collections.Generic.Dictionary<string, object>;

namespace DevShield
{
    // Somente a identificação opaca e as quatro impressões chegam à referência protegida.
    internal sealed class AgentConfiguration
    {
        public readonly string Key, Fingerprints, Location, Path;
        private static readonly string[] Commands = { "command", "args", "cwd", "env", "options", "dependsOn", "windows", "linux", "osx" };
        private static readonly string[] Origins = { "url", "serverUrl", "type", "transport", "origin", "headers" };
        private static readonly string[] Permissions = {
            "permissions", "autoApprove", "alwaysAllow", "allowedTools", "disabledTools", "enabled_tools",
            "disabled_tools", "approval_policy", "auto_approve", "sandbox", "trust", "tools"
        };
        private static readonly string[] Automatic = { "autoStart", "auto_start", "startup", "runOptions", "runOn" };

        public AgentConfiguration(string key, string fingerprints, string location, string path = "")
        {
            Key = key;
            Fingerprints = fingerprints;
            Location = location;
            Path = path;
        }

        internal static AgentConfiguration Create(JsonMap item, string identity, string location, out bool permissions)
        {
            string access = Fields(item, Permissions);
            permissions = access.Length != 0;
            string digests = FileAnalyzer.Fingerprint(Fields(item, Commands)) +
                FileAnalyzer.Fingerprint(Fields(item, Origins)) + FileAnalyzer.Fingerprint(access) +
                FileAnalyzer.Fingerprint(Fields(item, Automatic));
            return new AgentConfiguration(FileAnalyzer.Fingerprint(identity), digests, location);
        }

        private static string Fields(JsonMap item, string[] names)
        {
            var buffer = new StringBuilder();
            foreach (string name in names)
            {
                object value;
                if (!item.TryGetValue(name, out value)) continue;
                buffer.Append(name).Append('=');
                Append(buffer, value);
            }
            return buffer.ToString();
        }

        // Reordenar as chaves de um objeto não muda a configuração. A ordem dos argumentos importa.
        private static void Append(StringBuilder buffer, object value)
        {
            var map = value as JsonMap;
            if (map != null)
            {
                buffer.Append('{');
                foreach (string key in map.Keys.OrderBy(k => k, StringComparer.Ordinal))
                {
                    Append(buffer, key);
                    Append(buffer, map[key]);
                }
                buffer.Append('}');
            }
            else if (value is object[])
            {
                buffer.Append('[');
                foreach (object child in (object[])value) Append(buffer, child);
                buffer.Append(']');
            }
            else
            {
                string text = Convert.ToString(value, CultureInfo.InvariantCulture);
                buffer.Append(value is string ? 's' : 'v').Append(text.Length).Append(':').Append(text);
            }
        }
    }
}

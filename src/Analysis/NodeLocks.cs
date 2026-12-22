using System;
using System.Text;
using System.Text.RegularExpressions;
using JsonMap = System.Collections.Generic.Dictionary<string, object>;

namespace DevShield
{
    internal static class NodeLocks
    {
        private static readonly Regex YarnHeader = FileScan.Pattern(
            @"\A[""']?((?:@[^@/\s]+/)?[^@/\s]+)@(?:npm:)?(?:((?:@[^@/\s]+/)?[^@/\s]+)@)?[~^*0-9xv<>=]");
        private static readonly Regex PnpmKey = FileScan.Pattern(
            @"\A  ['""]?/?((?:@[a-z0-9._~-]+/)?[a-z0-9._~-]+)[@/]([a-z0-9+.-]+)" +
            @"(?:\([^\s""']+\))*['""]?:(?:\s|\z)");

        public static void ReadYarn(string path, string text, FileScan scan)
        {
            string header = null;
            string version = null;
            string resolution = null;
            bool recognized = false;
            foreach (string line in PackageFormats.Lines(text, scan))
            {
                if (!Char.IsWhiteSpace(line[0]))
                {
                    if (header != null) scan.Add(ResolveYarn(header, version, resolution));
                    version = resolution = header = null;
                    if (!line.EndsWith(":", StringComparison.Ordinal)) { scan.Report.Warning = PackageFormats.Invalid; continue; }
                    if (line == "__metadata:") continue;
                    if (line.IndexOf('@') < 0) { scan.Report.Warning = PackageFormats.Invalid; continue; }
                    header = line;
                    recognized = true;
                }
                else if (line.StartsWith("  version ", StringComparison.Ordinal) ||
                         line.StartsWith("  version: ", StringComparison.Ordinal))
                    version = line.Substring("  version".Length).TrimStart(':', ' ').Trim('"', '\'');
                else if (line.StartsWith("  resolution: ", StringComparison.Ordinal))
                    resolution = line.Substring("  resolution: ".Length).Trim().Trim('"', '\'');
            }
            if (header != null) scan.Add(ResolveYarn(header, version, resolution));
            if (!recognized) scan.Report.Warning = PackageFormats.Invalid;
        }

        private static Package ResolveYarn(string header, string version, string resolution)
        {
            // O Yarn Berry informa o nome real em resolution, inclusive para aliases.
            if (resolution != null)
            {
                int separator = resolution.IndexOf("@npm:", StringComparison.Ordinal);
                return separator < 1 ? null : NodeManifest.Resolve(resolution.Substring(0, separator),
                    resolution.Substring(separator + "@npm:".Length));
            }
            Match match = YarnHeader.Match(header);
            if (!match.Success) return null;
            return NodeManifest.Resolve(match.Groups[2].Success ? match.Groups[2].Value : match.Groups[1].Value, version);
        }

        public static void ReadPnpm(string path, string text, FileScan scan)
        {
            bool inPackages = false;
            bool recognized = false;
            foreach (string line in PackageFormats.Lines(text, scan))
            {
                if (!Char.IsWhiteSpace(line[0]))
                {
                    inPackages = line == "packages:";
                    recognized |= inPackages || line == "packages: {}";
                    continue;
                }
                if (!inPackages || !line.StartsWith("  ", StringComparison.Ordinal) || Char.IsWhiteSpace(line[2])) continue;
                Match key = PnpmKey.Match(line);
                scan.Add(key.Success ? NodeManifest.Resolve(key.Groups[1].Value, key.Groups[2].Value) : null);
            }
            if (!recognized) scan.Report.Warning = PackageFormats.Invalid;
        }

        public static void ReadBun(string path, string text, FileScan scan)
        {
            var root = PackageFormats.Object(BunJson(text), scan);
            var packages = PackageFormats.Field(root, "packages") as JsonMap;
            if (packages == null) { scan.Report.Warning = PackageFormats.Invalid; return; }
            foreach (var pair in packages)
            {
                var entry = pair.Value as object[];
                string spec = entry == null || entry.Length == 0 ? null : entry[0] as string;
                if (spec == null) { scan.Report.Warning = PackageFormats.Invalid; continue; }
                int at = spec.LastIndexOf('@');
                scan.Add(at < 1 ? null : NodeManifest.Resolve(spec.Substring(0, at), spec.Substring(at + 1)));
            }
        }

        // O Bun grava JSON com vírgulas finais. Removê-las dentro de uma string corromperia URLs.
        private static string BunJson(string text)
        {
            bool quoted = false;
            var json = new StringBuilder(text.Length);
            for (int i = 0; i < text.Length; i++)
            {
                char c = text[i];
                if (quoted && c == '\\' && i + 1 < text.Length)
                {
                    json.Append(c).Append(text[++i]);
                    continue;
                }
                if (c == '"') quoted = !quoted;
                if (!quoted && c == ',')
                {
                    int next = i + 1;
                    while (next < text.Length && Char.IsWhiteSpace(text[next])) next++;
                    if (next < text.Length && (text[next] == '}' || text[next] == ']')) continue;
                }
                json.Append(c);
            }
            return json.ToString();
        }
    }
}

using System;
using System.Globalization;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;
using JsonMap = System.Collections.Generic.Dictionary<string, object>;

namespace DevShield
{
    internal static class NodeManifest
    {
        private const int MaxJsonDepth = 96;
        private const int MaxJsonCharacters = 16 * 1024 * 1024;
        private const int MaxName = 214;
        private const int MaxVersion = 256;
        private const string Invalid = "Manifesto npm incompleto ou inválido. Verifique a sintaxe do JSON.";
        private static readonly string[] Groups = {
            "dependencies", "optionalDependencies", "devDependencies", "peerDependencies"
        };
        private static readonly string[] Lifecycle = {
            "preinstall", "install", "postinstall", "prepublish", "preprepare", "prepare",
            "postprepare", "dependencies"
        };
        private static readonly Regex PackageName =
            FileScan.Pattern(@"\A(?:@[a-z0-9~-][a-z0-9._~-]*/)?[a-z0-9~-][a-z0-9._~-]*\z");
        private static readonly Regex ExactVersion = FileScan.Pattern(
            @"\A(?:=\s*)?v?((?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)" +
            @"(?:-(?!0[0-9]+(?:[.+]|\z))[a-z0-9-]+(?:\.(?!0[0-9]+(?:[.+]|\z))[a-z0-9-]+)*)?" +
            @"(?:\+[a-z0-9-]+(?:\.[a-z0-9-]+)*)?)\z");
        private static readonly Regex InstalledManifest =
            FileScan.Pattern(@"/node_modules/(?:@[^/]+/)?[^/]+/package\.json\z");

        public static void Read(string path, string text, bool isLock, FileScan scan)
        {
            JsonMap root = Parse(text);
            if (root == null)
            {
                scan.Report.Warning = Invalid;
                return;
            }
            ReadUrls(root, scan);
            if (isLock) ReadLock(root, scan);
            else ReadManifest(path, root, scan);
        }

        internal static JsonMap Parse(string text)
        {
            // O JSON vem do projeto monitorado. Não usar resolução de tipos CLR nem exibir erros do parser.
            var parser = new JavaScriptSerializer { RecursionLimit = MaxJsonDepth, MaxJsonLength = MaxJsonCharacters };
            try
            {
                return parser.DeserializeObject(text) as JsonMap;
            }
            catch (ArgumentException) { return null; }
            catch (InvalidOperationException) { return null; }
            catch (FormatException) { return null; }
            catch (OverflowException) { return null; }
        }

        internal static void ReadUrls(object item, FileScan scan)
        {
            if (item is string) scan.ExtractUrls((string)item, jsonValue: true);
            else if (item is JsonMap)
            {
                foreach (object value in ((JsonMap)item).Values) ReadUrls(value, scan);
            }
            else if (item is object[])
            {
                foreach (object value in (object[])item) ReadUrls(value, scan);
            }
        }

        private static void ReadManifest(string path, JsonMap root, FileScan scan)
        {
            Package owner = Resolve(Field(root, "name"), Field(root, "version"));
            if (owner != null) scan.Report.Owner = owner.Key;
            ReadLifecycle(root, owner, scan);
            string normalized = "/" + path.Replace('\\', '/');
            if (InstalledManifest.IsMatch(normalized))
            {
                scan.Add(WithMetadata(owner, root));
                return;
            }
            foreach (string group in Groups)
            {
                if (!root.ContainsKey(group)) continue;
                var declarations = root[group] as JsonMap;
                if (declarations == null)
                {
                    scan.Report.Warning = Invalid;
                    continue;
                }
                foreach (var pair in declarations)
                {
                    var resolved = Resolve(pair.Key, pair.Value as string);
                    if (resolved == null && pair.Key.Length <= MaxName && PackageName.IsMatch(pair.Key))
                    {
                        PackageFormats.CheckName(scan, "npm", pair.Key);
                        LockedDeclarations.Declare(scan.Report, pair.Key, pair.Value as string);
                    }
                    scan.Add(resolved);
                }
            }
        }

        private static void ReadLifecycle(JsonMap root, Package owner, FileScan scan)
        {
            object value;
            if (!root.TryGetValue("scripts", out value)) return;
            var scripts = value as JsonMap;
            if (scripts == null) { scan.Report.Warning = Invalid; return; }
            string label = owner == null ? "" : owner.Name + "@" + owner.Version;
            foreach (string phase in Lifecycle)
            {
                string script = Field(scripts, phase);
                if (script != null)
                {
                    InstallSignals.Examine(script, phase, label, scan);
                    ExternalScripts.Track(script, scan);
                }
                else if (scripts.ContainsKey(phase)) scan.Report.Warning = Invalid;
            }
        }

        private static void ReadLock(JsonMap root, FileScan scan)
        {
            object entries;
            if (root.TryGetValue("packages", out entries))
            {
                if (!(entries is JsonMap)) { scan.Report.Warning = Invalid; return; }
                object metadata;
                var packages = (JsonMap)entries;
                if (packages.TryGetValue("", out metadata) && !(metadata is JsonMap))
                    scan.Report.Warning = Invalid;
                // O lock v2 repete a árvore legada em dependencies. Só packages informa o local real.
                foreach (var pair in packages)
                {
                    const string prefix = "/node_modules/";
                    string path = "/" + pair.Key.Replace('\\', '/');
                    int index = path.LastIndexOf(prefix, StringComparison.OrdinalIgnoreCase);
                    if (index < 0) continue;
                    var item = pair.Value as JsonMap;
                    if (item == null) { scan.Report.Warning = Invalid; continue; }
                    if (item.ContainsKey("link") && true.Equals(item["link"])) continue;
                    string name = Field(item, "name") ?? path.Substring(index + prefix.Length);
                    var package = RecordResolved(scan, item, name);
                    if (package != null && pair.Key == "node_modules/" + package.Name)
                        RecordDirect(scan, item, package, metadata as JsonMap);
                }
            }
            else if (root.ContainsKey("dependencies")) ReadLegacy(root, scan, true);
            else scan.Report.Warning = Invalid;
        }

        private static void ReadLegacy(JsonMap root, FileScan scan, bool direct)
        {
            object entries;
            if (!root.TryGetValue("dependencies", out entries)) return;
            var tree = entries as JsonMap;
            if (tree == null) { scan.Report.Warning = Invalid; return; }
            foreach (var pair in tree)
            {
                var item = pair.Value as JsonMap;
                if (item == null) { scan.Report.Warning = Invalid; continue; }
                var package = RecordResolved(scan, item, pair.Key);
                if (direct && package != null && package.Name == pair.Key) RecordDirect(scan, item, package, null);
                ReadLegacy(item, scan, false);
            }
        }

        private static void RecordDirect(FileScan scan, JsonMap item, Package package, JsonMap metadata)
        {
            string url = Field(item, "resolved");
            if (item.ContainsKey("resolved") && (url == null || !url.StartsWith("https://", StringComparison.OrdinalIgnoreCase)))
                return;
            if (item.ContainsKey("name") && Field(item, "name") != package.Name) return;
            string constraint = null;
            if (metadata != null)
            {
                foreach (string group in Groups)
                {
                    var declarations = PackageFormats.Field(metadata, group) as JsonMap;
                    if (declarations == null || !declarations.ContainsKey(package.Name)) continue;
                    if (constraint != null || Field(declarations, package.Name) == null) return;
                    constraint = Field(declarations, package.Name);
                }
                if (constraint == null) return;
            }
            LockedDeclarations.Record(scan.Report, package, constraint);
        }

        private static Package RecordResolved(FileScan scan, JsonMap item, string name)
        {
            var package = WithMetadata(Resolve(name, Field(item, "version")), item);
            scan.Add(package);
            var url = Field(item, "resolved");
            if (package == null || String.IsNullOrEmpty(url)) return package;
            System.Collections.Generic.HashSet<string> owners;
            if (!scan.Report.ResolvedOwners.TryGetValue(url, out owners))
            {
                owners = new System.Collections.Generic.HashSet<string>();
                scan.Report.ResolvedOwners.Add(url, owners);
            }
            owners.Add(package.Key);
            return package;
        }

        private static Package WithMetadata(Package package, JsonMap item)
        {
            if (package == null) return null;
            var time = PackageFormats.Field(item, "time") as JsonMap;
            var published = PublishedAt(PackageFormats.Field(time, package.Version) as string);
            bool deprecated = IsDeprecated(item);
            if (!deprecated && published == DateTime.MinValue) return package;
            return new Package(package.Ecosystem, package.Name, package.Version, deprecated, published);
        }

        internal static bool IsDeprecated(JsonMap item)
        {
            object marker = PackageFormats.Field(item, "deprecated");
            return true.Equals(marker) || !String.IsNullOrWhiteSpace(marker as string);
        }

        internal static DateTime PublishedAt(string value)
        {
            DateTime utc;
            if (String.IsNullOrEmpty(value) || value.Length > 40 ||
                !DateTime.TryParseExact(value, "yyyy-MM-dd'T'HH:mm:ss.FFFFFFFK", CultureInfo.InvariantCulture,
                    DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out utc)) return DateTime.MinValue;
            return utc;
        }

        internal static Package Resolve(string name, string version)
        {
            if (version != null && version.StartsWith("npm:", StringComparison.Ordinal))
            {
                int at = version.LastIndexOf('@');
                if (at <= "npm:".Length) return null;
                name = version.Substring("npm:".Length, at - "npm:".Length);
                version = version.Substring(at + 1);
            }
            if (String.IsNullOrEmpty(name) || name.Length > MaxName || !PackageName.IsMatch(name))
                return null;
            if (String.IsNullOrEmpty(version) || version.Length > MaxVersion) return null;
            Match exact = ExactVersion.Match(version.Trim());
            return exact.Success ? new Package("npm", name, exact.Groups[1].Value) : null;
        }

        private static string Field(JsonMap map, string key)
        {
            object value;
            return map.TryGetValue(key, out value) ? value as string : null;
        }
    }
}

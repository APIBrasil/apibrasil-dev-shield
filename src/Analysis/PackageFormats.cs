using System;
using System.Collections.Generic;
using System.IO;
using System.Text.RegularExpressions;
using JsonMap = System.Collections.Generic.Dictionary<string, object>;

namespace DevShield
{
    internal static class PackageFormats
    {
        internal const string Invalid = "Formato de dependências incompleto ou incompatível. Verificação parcial.";
        private const int MaxLines = 250000;
        private const int MaxLineLength = 65536;
        private static readonly Dictionary<string, Action<string, string, FileScan>> Readers =
            new Dictionary<string, Action<string, string, FileScan>>(StringComparer.OrdinalIgnoreCase) {
                { "composer.json", ComposerPackages.Read },
                { "composer.lock", ComposerPackages.Read },
                { "yarn.lock", NodeLocks.ReadYarn },
                { "pnpm-lock.yaml", NodeLocks.ReadPnpm },
                { "bun.lock", NodeLocks.ReadBun },
                { "poetry.lock", TomlPackages.Read },
                { "uv.lock", TomlPackages.Read },
                { "Cargo.lock", TomlPackages.Read },
                { "packages.lock.json", NuGetPackages.ReadLock },
                { "packages.config", NuGetPackages.ReadConfig },
                { "go.mod", GoPackages.Read },
                { "go.sum", GoPackages.Read }
            };

        public static bool Supports(string path)
        {
            return !String.IsNullOrEmpty(path) && SupportsName(Path.GetFileName(path));
        }

        internal static bool SupportsName(string name)
        {
            return Readers.ContainsKey(name);
        }

        public static Protection Area(string path)
        {
            return Path.GetFileName(path).StartsWith("composer.", StringComparison.OrdinalIgnoreCase)
                ? Protection.Composer : Protection.Ecosystems;
        }

        public static void Read(string path, string text, FileScan scan)
        {
            Action<string, string, FileScan> read;
            if (!Readers.TryGetValue(Path.GetFileName(path), out read)) return;
            scan.Report.Area = Area(path);
            read(path, text, scan);
        }

        public static void CheckNames(FileScan scan)
        {
            foreach (var package in scan.Report.Packages)
                CheckName(scan, package.Ecosystem, package.Name);
        }

        public static void CheckName(FileScan scan, string ecosystem, string name)
        {
            PackageSpelling.Check(scan, ecosystem, name);
        }

        internal static JsonMap Object(string text, FileScan scan)
        {
            var root = NodeManifest.Parse(text);
            if (root == null) scan.Report.Warning = Invalid;
            else NodeManifest.ReadUrls(root, scan);
            return root;
        }

        internal static object Field(JsonMap map, string key)
        {
            object value;
            return map != null && map.TryGetValue(key, out value) ? value : null;
        }

        internal static IEnumerable<string> Lines(string text, FileScan scan)
        {
            using (var reader = new StringReader(text))
            {
                int count = 0;
                string line;
                while ((line = reader.ReadLine()) != null)
                {
                    if (++count > MaxLines || line.Length > MaxLineLength)
                    {
                        scan.Report.Warning = "Limite de leitura do arquivo de dependências atingido. Verificação parcial.";
                        yield break;
                    }
                    line = line.TrimEnd();
                    if (line.Length == 0 || line.TrimStart()[0] == '#') continue;
                    scan.ExtractUrls(line);
                    yield return line;
                }
            }
        }

        private static readonly Regex Release = FileScan.Pattern(
            @"\A[0-9]+(?:\.[0-9]+){1,3}(?:-[a-z0-9-]+(?:\.[a-z0-9-]+)*)?(?:\+[a-z0-9-]+(?:\.[a-z0-9-]+)*)?\z");

        internal static bool IsRelease(string version)
        {
            return !String.IsNullOrEmpty(version) && version.Length <= 256 && Release.IsMatch(version);
        }
    }
}

using System;
using System.Collections.Generic;
using System.IO;
using System.Text.RegularExpressions;
using JsonMap = System.Collections.Generic.Dictionary<string, object>;

namespace DevShield
{
    internal static class ComposerPackages
    {
        private const int MaxAliases = 64;
        private static readonly Regex Name = FileScan.Pattern(@"\A[a-z0-9]+(?:[._-][a-z0-9]+)*/[a-z0-9]+(?:[._-]+[a-z0-9]+)*\z");
        private static readonly Regex Vendor = FileScan.Pattern(@"/vendor/[^/]+/[^/]+/composer\.json\z");
        private static readonly string[] Events = {
            "pre-install-cmd", "post-install-cmd", "pre-update-cmd", "post-update-cmd",
            "pre-autoload-dump", "post-autoload-dump", "post-root-package-install",
            "post-create-project-cmd", "pre-operations-exec", "pre-package-install", "post-package-install",
            "pre-package-update", "post-package-update", "pre-package-uninstall", "post-package-uninstall"
        };

        public static void Read(string path, string text, FileScan scan)
        {
            JsonMap root = PackageFormats.Object(text, scan);
            if (root == null) return;
            if (Path.GetFileName(path).Equals("composer.lock", StringComparison.OrdinalIgnoreCase))
            {
                ReadLock(root, "packages", scan);
                if (root.ContainsKey("packages-dev")) ReadLock(root, "packages-dev", scan);
                return;
            }
            // Somente o projeto raiz controla os scripts e permissões da instalação.
            if (Vendor.IsMatch("/" + path.Replace('\\', '/'))) return;
            ReadRequirements(root, "require", scan);
            ReadRequirements(root, "require-dev", scan);
            if (root.ContainsKey("config")) ReadPermissions(root["config"] as JsonMap, scan);
            if (root.ContainsKey("scripts")) ReadEvents(root["scripts"] as JsonMap, scan);
        }

        private static bool ValidName(string name)
        {
            return !String.IsNullOrEmpty(name) && name.Length <= 255 && Name.IsMatch(name);
        }

        internal static Package Resolve(string name, string version)
        {
            if (!ValidName(name) || String.IsNullOrEmpty(version)) return null;
            if (version.StartsWith("v", StringComparison.OrdinalIgnoreCase)) version = version.Substring(1);
            if (!PackageFormats.IsRelease(version) || version.EndsWith("-dev", StringComparison.OrdinalIgnoreCase))
                return null;
            return new Package("Packagist", name.ToLowerInvariant(), version);
        }

        private static void ReadRequirements(JsonMap root, string field, FileScan scan)
        {
            if (!root.ContainsKey(field)) return;
            var requirements = root[field] as JsonMap;
            if (requirements == null) { scan.Report.Warning = PackageFormats.Invalid; return; }
            foreach (var item in requirements)
            {
                // php, ext-* e outros requisitos da plataforma não são pacotes do Packagist.
                if (!item.Key.Contains("/")) continue;
                var package = Resolve(item.Key, item.Value as string);
                scan.Add(package);
                if (package == null && ValidName(item.Key))
                {
                    PackageFormats.CheckName(scan, "Packagist", item.Key);
                    LockedDeclarations.Declare(scan.Report, item.Key.ToLowerInvariant(), item.Value as string, field == "require-dev");
                }
            }
        }

        private static void ReadLock(JsonMap root, string field, FileScan scan)
        {
            var items = PackageFormats.Field(root, field) as object[];
            if (items == null) { scan.Report.Warning = PackageFormats.Invalid; return; }
            foreach (var item in items)
            {
                var entry = item as JsonMap;
                if (entry == null) { scan.Report.Warning = PackageFormats.Invalid; continue; }
                string name = PackageFormats.Field(entry, "name") as string;
                var package = Resolve(name, PackageFormats.Field(entry, "version") as string);
                scan.Add(package);
                LockedDeclarations.Record(scan.Report, package, development: field == "packages-dev");
                if ("composer-plugin".Equals(PackageFormats.Field(entry, "type")))
                    scan.Report.Findings.Add(new Finding("Revisar", "Plugin no composer.lock",
                        "Este pacote pode executar código se for autorizado. Confira o mantenedor e a lista allow-plugins.",
                        package != null ? package.Key : ValidName(name) ? name : "", Protection.Composer));
            }
        }

        private static void ReadPermissions(JsonMap config, FileScan scan)
        {
            if (config == null) { scan.Report.Warning = PackageFormats.Invalid; return; }
            if (!config.ContainsKey("allow-plugins")) return;
            object value = config["allow-plugins"];
            if (value is bool)
            {
                if ((bool)value) Permission("", scan);
                return;
            }
            var permissions = value as JsonMap;
            if (permissions == null) { scan.Report.Warning = PackageFormats.Invalid; return; }
            foreach (var pair in permissions)
            {
                if (!(pair.Value is bool)) { scan.Report.Warning = PackageFormats.Invalid; continue; }
                if ((bool)pair.Value) Permission(ValidName(pair.Key) ? pair.Key : "", scan);
            }
        }

        private static void Permission(string plugin, FileScan scan)
        {
            scan.Report.Findings.Add(new Finding("Revisar",
                plugin == "" ? "Permissão ampla para plugins" : "Execução de plugin autorizada",
                "Confira allow-plugins no composer.json. Autorize apenas os plugins necessários e de origem conhecida.",
                plugin, Protection.Composer));
        }

        private static void ReadEvents(JsonMap scripts, FileScan scan)
        {
            if (scripts == null) { scan.Report.Warning = PackageFormats.Invalid; return; }
            foreach (string phase in Events)
            {
                if (!scripts.ContainsKey(phase)) continue;
                var visited = new HashSet<string>(StringComparer.Ordinal);
                var pending = new Queue<string>();
                pending.Enqueue(phase);
                visited.Add(phase);
                while (pending.Count > 0)
                {
                    object value = scripts[pending.Dequeue()];
                    foreach (var item in value as object[] ?? new[] { value })
                    {
                        string command = item as string;
                        if (command == null) { scan.Report.Warning = PackageFormats.Invalid; continue; }
                        command = command.TrimStart();
                        if (command.StartsWith("@", StringComparison.Ordinal))
                        {
                            string alias = command.Substring(1).Split(new[] { ' ', '\t' }, 2)[0];
                            if (scripts.ContainsKey(alias) && visited.Add(alias))
                            {
                                if (visited.Count > MaxAliases) { scan.Report.Warning = PackageFormats.Invalid; return; }
                                pending.Enqueue(alias);
                            }
                            if (alias == "php") command = command.Substring(1);
                        }
                        InstallSignals.Examine(command, phase, "", scan, Protection.Composer);
                        ExternalScripts.Track(command, scan);
                    }
                }
            }
        }
    }
}

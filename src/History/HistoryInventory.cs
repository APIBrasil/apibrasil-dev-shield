using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;

namespace DevShield
{
    // Uma verificação incremental registra o índice resultante. A hora de cada arquivo é a da leitura real.
    internal static class HistoryInventory
    {
        public static HistoryData Capture(FolderIndex index, ExtensionIndex extensions, Snapshot snapshot, CancellationToken token)
        {
            var paths = index.Files.Keys.ToArray();
            Array.Sort(paths, StringComparer.OrdinalIgnoreCase);
            var files = new ActivityEntry[paths.Length + extensions.Files.Count];
            var packages = new ActivityEntry[snapshot.Result.Packages.Length];
            var alerts = new ActivityEntry[snapshot.Result.Alerts.Count];
            var known = new HashSet<string>(StringComparer.Ordinal);
            int packageIndex = 0;
            for (int i = 0; i < paths.Length; i++)
            {
                token.ThrowIfCancellationRequested();
                string path = paths[i].Substring(index.Root.Length);
                var report = index.Files[paths[i]];
                files[i] = new ActivityEntry(report.ReadAt, "Arquivo", path, Describe(report));
                foreach (var package in report.Packages)
                    if (known.Add(package.Key))
                        packages[packageIndex++] = new ActivityEntry(report.ReadAt, package.Ecosystem, path,
                            package.Name + "@" + package.Version);
            }
            extensions.Files.CopyTo(files, paths.Length);
            for (int i = 0; i < alerts.Length; i++)
            {
                token.ThrowIfCancellationRequested();
                alerts[i] = ActivityEntry.FromAlert(snapshot.Result.Alerts[i], snapshot.UsingPrevious);
            }
            return new HistoryData { Files = files, Packages = packages, Alerts = alerts };
        }

        private static string Describe(FileReport report)
        {
            string summary = String.IsNullOrEmpty(report.Warning) ? "Analisado" : "Leitura parcial";
            int count = report.Packages.Count;
            if (count > 0)
            {
                summary += count == 1 ? " · 1 versão" : " · " + count + " versões";
                for (int i = 0; i < Math.Min(count, 3); i++)
                {
                    string key = report.Packages[i].Key;
                    if (summary.Length + key.Length < 460) summary += " · " + key;
                }
                if (count > 3) summary += " …";
            }
            if (report.Digest.Length == 64) summary += " · SHA-256 " + report.Digest;
            return summary;
        }
    }
}

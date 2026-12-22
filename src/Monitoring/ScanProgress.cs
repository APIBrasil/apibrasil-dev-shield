using System;
using System.Collections.Generic;

namespace DevShield
{
    internal sealed class ScanProgressSnapshot
    {
        public readonly int Files, Manifests, Urls, Versions, Incomplete;
        public readonly string LastPath;

        internal ScanProgressSnapshot(int files, int manifests, int urls, int versions, int incomplete, string lastPath)
        {
            Files = files;
            Manifests = manifests;
            Urls = urls;
            Versions = versions;
            Incomplete = incomplete;
            LastPath = lastPath;
        }
    }

    // O leitor é o único escritor. A interface consulta um resumo imutável sem percorrer o índice.
    internal sealed class ScanProgress
    {
        private static readonly ScanProgressSnapshot Empty = new ScanProgressSnapshot(0, 0, 0, 0, 0, "");
        private readonly object gate = new object();
        private ScanProgressSnapshot current = Empty;
        private string lastPath;
        private int fileCount, manifests, urls, versionCount, incomplete;
        private HashSet<string> files;
        private HashSet<string> versions;

        public ScanProgressSnapshot Read()
        {
            lock (gate)
            {
                if (current == null)
                {
                    current = new ScanProgressSnapshot(fileCount, manifests, urls, versionCount,
                        incomplete, ActivityEntry.SafePath(lastPath));
                    lastPath = null;
                }
                return current;
            }
        }

        internal void Begin()
        {
            lock (gate)
            {
                current = Empty;
                lastPath = null;
                fileCount = manifests = urls = versionCount = incomplete = 0;
            }
            files = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            versions = new HashSet<string>(StringComparer.Ordinal);
        }

        internal void End()
        {
            // Liberar as chaves do lote antes de criar o resultado consolidado e consultar as fontes.
            files = null;
            versions = null;
            Read();
        }

        internal void Record(string relative, FileReport report)
        {
            bool manifest = FileAnalyzer.IsInstallInput(relative);
            report.InstallInput = manifest;
            // Scripts de instalação podem ser lidos novamente após descobrir as referências no manifesto.
            if (!files.Add(relative)) return;
            foreach (var package in report.Packages) versions.Add(package.Key);
            lock (gate)
            {
                fileCount = files.Count;
                versionCount = versions.Count;
                if (manifest) manifests++;
                urls += report.Urls.Count;
                lastPath = relative;
                current = null;
            }
        }

        internal void Incomplete(string relative)
        {
            lock (gate)
            {
                incomplete++;
                lastPath = relative;
                current = null;
            }
        }
    }
}

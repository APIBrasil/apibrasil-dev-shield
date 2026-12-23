using System;
using System.Collections.Generic;
using System.Diagnostics;

namespace DevShield
{
    // A referência vive na sessão, sem persistir caminhos ou misturar lotes com leituras do monitor.
    internal sealed class ScanEstimates
    {
        private const int MaxScopes = 32;
        private readonly Dictionary<string,int> totals = new Dictionary<string,int>();

        internal static string Key(string root, Settings options, string mode)
        {
            return FileAnalyzer.Fingerprint(root.ToUpperInvariant() + "\0" + ScanBudget.Scope(options) + "\0" +
                mode + "|" + options.Osv + "|" + options.WatchExtensions + "|" + options.Parallelism + "|" +
                options.EconomyMode + "|" + options.CpuPercent + "|" + options.MemoryMiB);
        }

        public int Previous(string key)
        {
            int files;
            lock (totals) return key != null && totals.TryGetValue(key, out files) ? files : 0;
        }

        public void Remember(string key, int files)
        {
            if (key == null) return;
            lock (totals)
            {
                if (totals.Count >= MaxScopes && !totals.ContainsKey(key)) totals.Clear();
                totals[key] = files;
            }
        }
    }

    internal sealed class ScanProgressSnapshot
    {
        public readonly int Files, Manifests, Urls, Versions, Incomplete;
        public readonly string LastPath;
        public readonly TimeSpan Elapsed;
        public readonly TimeSpan? Remaining;
        public readonly double FilesPerSecond;
        public readonly bool WaitingForNetwork;

        internal ScanProgressSnapshot(int files, int manifests, int urls, int versions, int incomplete, string lastPath,
            TimeSpan elapsed = default(TimeSpan), TimeSpan network = default(TimeSpan), bool waiting = false, int expected = 0)
        {
            Files = files;
            Manifests = manifests;
            Urls = urls;
            Versions = versions;
            Incomplete = incomplete;
            LastPath = lastPath;
            Elapsed = elapsed;
            WaitingForNetwork = waiting;
            double seconds = (elapsed - network).TotalSeconds;
            FilesPerSecond = seconds <= 0 ? 0 : files / seconds;
            if (!waiting && files >= 8 && files < expected && FilesPerSecond > 0)
                Remaining = TimeSpan.FromSeconds(Math.Max(1, (expected - files) / FilesPerSecond));
        }

        internal static string Duration(TimeSpan duration)
        {
            return ((long)duration.TotalHours).ToString("00") + duration.ToString(@"\:mm\:ss");
        }

        public string Timing
        {
            get
            {
                string reading = Duration(Elapsed) + " · " + FilesPerSecond.ToString("N1") + " arq./s";
                if (WaitingForNetwork) return reading + " · Aguardando a rede";
                return Remaining.HasValue ? reading + " · Restam cerca de " + Duration(Remaining.Value) : reading;
            }
        }
    }

    // O leitor é o único escritor. A interface consulta um resumo imutável sem percorrer o índice.
    internal sealed class ScanProgress
    {
        private static readonly ScanProgressSnapshot Empty = new ScanProgressSnapshot(0, 0, 0, 0, 0, "");
        private readonly object gate = new object();
        private readonly Stopwatch clock = new Stopwatch();
        private readonly Stopwatch network = new Stopwatch();
        private int expected, previousFiles;
        private ScanProgressSnapshot current = Empty;
        private string lastPath;
        private int fileCount, manifests, urls, versionCount, incomplete;
        private HashSet<string> files;
        private HashSet<string> versions;

        public ScanProgressSnapshot Read()
        {
            lock (gate)
            {
                TimeSpan elapsed = clock.Elapsed;
                if (current == null || (clock.IsRunning && (elapsed - current.Elapsed).TotalMilliseconds >= 250))
                {
                    current = new ScanProgressSnapshot(previousFiles + fileCount, manifests, urls, versionCount,
                        incomplete, ActivityEntry.SafePath(lastPath), elapsed, network.Elapsed, network.IsRunning,
                        clock.IsRunning && incomplete == 0 ? expected : 0);
                }
                return current;
            }
        }

        internal void Start(int reference)
        {
            lock (gate)
            {
                expected = reference;
                network.Reset();
                clock.Restart();
                ResetCounts();
            }
        }

        internal void Stop()
        {
            lock (gate)
            {
                network.Stop();
                clock.Stop();
                current = null;
            }
        }

        internal T AwaitNetwork<T>(Func<T> action)
        {
            lock (gate) { network.Start(); current = null; }
            try { return action(); }
            finally { lock (gate) { network.Stop(); current = null; } }
        }

        private void ResetCounts()
        {
            current = null;
            lastPath = null;
            previousFiles = fileCount = manifests = urls = versionCount = incomplete = 0;
        }

        internal void Begin(bool nextBatch = false)
        {
            lock (gate)
            {
                if (nextBatch)
                {
                    previousFiles += fileCount;
                    fileCount = 0;
                }
                else ResetCounts();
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

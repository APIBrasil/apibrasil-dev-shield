using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace DevShield
{
    // O monitor e os lotes manuais usam o mesmo recorte, inclusive ao resolver referências.
    internal sealed class ScanBudget
    {
        internal const int MaxWorkers = 8, MinMemory = 128, MaxMemory = 8192;
        private const int SampleMilliseconds = 100, PauseMilliseconds = 40, MaxPauseMilliseconds = 2000;
        private static readonly List<int> limits = new List<int>();
        private static int active;
        private readonly Settings options;
        private readonly Stopwatch clock = Stopwatch.StartNew();
        private long sampledAt = -SampleMilliseconds;
        private TimeSpan lastCpu;
        private bool pressure;
        private readonly string[] excluded;
        internal string CacheScope { get { return excluded.Length == 0 ? "" : Scope(options); } }
        internal int QueueLimit { get { return options.Parallelism * 4; } }

        public ScanBudget(Settings settings)
        {
            options = settings == null ? new Settings() : settings.Copy();
            excluded = options.ExcludedFolders;
        }

        internal void Run(int count, CancellationToken token, Action<int> work)
        {
            if (count == 0) return;
            token.ThrowIfCancellationRequested();
            int limit = options.Parallelism;
            if (options.EconomyMode && UnderPressure(token)) limit = 1;
            // Uma mudança de ajustes pode coincidir com o fim da varredura manual anterior.
            lock (limits) limits.Add(limit);
            try
            {
                if (count == 1 || limit == 1)
                {
                    for (int i = 0; i < count; i++) Execute(i, token, work);
                    return;
                }
                Parallel.For(0, count, new ParallelOptions {
                    CancellationToken = token, MaxDegreeOfParallelism = limit
                }, i => Execute(i, token, work));
            }
            finally { lock (limits) { limits.Remove(limit); Monitor.PulseAll(limits); } }
        }

        private static void Execute(int i, CancellationToken token, Action<int> work)
        {
            lock (limits)
            {
                while (active >= limits.Min())
                {
                    token.ThrowIfCancellationRequested();
                    Monitor.Wait(limits, PauseMilliseconds);
                }
                token.ThrowIfCancellationRequested();
                active++;
            }
            try { work(i); }
            finally { lock (limits) { active--; Monitor.PulseAll(limits); } }
        }

        private bool UnderPressure(CancellationToken token)
        {
            long now = clock.ElapsedMilliseconds;
            long elapsed = now - sampledAt;
            if (elapsed < SampleMilliseconds) return pressure;
            int pause;
            using (var process = Process.GetCurrentProcess())
            {
                var cpu = process.TotalProcessorTime;
                pause = Delay(Environment.ProcessorCount, options.CpuPercent, elapsed,
                    sampledAt < 0 ? 0 : (cpu - lastCpu).TotalMilliseconds,
                    process.WorkingSet64 >= options.MemoryMiB * 1024L * 1024L);
                lastCpu = cpu;
            }
            pressure = pause > 0;
            if (pressure && token.WaitHandle.WaitOne(pause)) token.ThrowIfCancellationRequested();
            sampledAt = clock.ElapsedMilliseconds;
            return pressure;
        }

        internal static int Delay(int processors, int percent, long elapsed, double used, bool overMemory)
        {
            // A meta considera a capacidade de todos os núcleos. O índice retido pode superar a meta
            // de memória até o fim da leitura, então toda pausa precisa ter um limite.
            double excess = used * 100 / (processors * percent) - elapsed;
            double delay = Math.Max(overMemory ? PauseMilliseconds : 0, Math.Ceiling(excess));
            return (int)Math.Min(MaxPauseMilliseconds, delay);
        }

        private static string LocalPath(string path)
        {
            if (String.IsNullOrWhiteSpace(path) || path.Length < 3 || path[1] != ':' ||
                (path[2] != '\\' && path[2] != '/') || path.IndexOf(':', 2) >= 0 ||
                Char.ToUpperInvariant(path[0]) < 'A' || Char.ToUpperInvariant(path[0]) > 'Z') return null;
            try
            {
                string full = Path.GetFullPath(path);
                return full.Length == 3 ? full : full.TrimEnd('\\');
            }
            catch (Exception error)
            {
                if (!LocalSource.Unavailable(error)) throw;
                return null;
            }
        }

        internal static string[] NormalizeFolders(string[] paths)
        {
            return (paths ?? new string[0]).Select(LocalPath).Where(path => path != null)
                .Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(path => path, StringComparer.OrdinalIgnoreCase).ToArray();
        }

        public static string Scope(Settings settings)
        {
            return FileAnalyzer.Fingerprint(String.Join("\0", NormalizeFolders(settings.ExcludedFolders)).ToUpperInvariant());
        }

        public static bool InFolder(string folder, string path)
        {
            string root = LocalPath(folder);
            string candidate = LocalPath(path);
            return root != null && candidate != null && Contains(root, candidate);
        }

        private static bool Contains(string folder, string path)
        {
            return path.StartsWith(folder, StringComparison.OrdinalIgnoreCase) &&
                (path.Length == folder.Length || folder.Length == 3 || path[folder.Length] == '\\');
        }

        public bool Excludes(string path)
        {
            if (excluded.Length == 0) return false;
            var full = LocalPath(path);
            if (full == null) return false;
            foreach (var folder in excluded)
                if (Contains(folder, full)) return true;
            return false;
        }
    }
}

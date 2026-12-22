using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;

namespace DevShield
{
    // A falha de uma lista não deve retirar da análise as demais fontes locais.
    internal sealed class LocalFeeds
    {
        private sealed class Cached
        {
            public DateTime Modified;
            public FeedList List;
        }

        private readonly SettingsStore store;
        private readonly Action<string,string> log;
        private readonly Dictionary<FeedSource,Cached> cache = new Dictionary<FeedSource,Cached>();
        private FeedSource unavailable;
        public bool Failed { get { return unavailable != FeedSource.None; } }
        public bool HasManifests
        {
            get { return cache.ContainsKey(FeedSource.DatadogNpm) || cache.ContainsKey(FeedSource.DatadogPyPI); }
        }

        public LocalFeeds(SettingsStore store, Action<string,string> log)
        {
            this.store = store;
            this.log = log;
        }

        public void Invalidate() { cache.Clear(); }

        public string Refresh(bool full, CancellationToken token)
        {
            unavailable = FeedSource.None;
            var status = new List<string>();
            foreach (var source in FeedCatalog.All)
            {
                token.ThrowIfCancellationRequested();
                string state = Load(source, full, token);
                if (state != null) status.Add(state);
            }
            return status.Count == 0 ? "Sem listas locais" : String.Join(" · ", status);
        }

        private string Load(FeedSource source, bool full, CancellationToken token)
        {
            try
            {
                string path = store.PathFor(source);
                // File.Exists também retorna false em caso de acesso negado, ocultando uma falha da CLI.
                if ((File.GetAttributes(path) & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != 0)
                    throw new InvalidDataException();
                var modified = File.GetLastWriteTimeUtc(path);
                Cached current;
                if (!cache.TryGetValue(source, out current) || current.Modified != modified)
                {
                    log(source.Label(), "Carregando lista local");
                    current = new Cached { Modified = modified, List = FeedList.Load(path, token, source) };
                    cache[source] = current;
                    if (current.List.Skipped > 0)
                        log(source.Label(), "Linhas ignoradas por formato incompatível · " + current.List.Skipped);
                }
                return source.Label() + " " + current.List.Count.ToString("N0") +
                    (modified < DateTime.UtcNow.AddDays(-1) ? " (desatualizada)" : "");
            }
            catch (Exception error)
            {
                if (!LocalSource.Unavailable(error)) throw;
                bool removed = cache.Remove(source);
                if (error is FileNotFoundException || error is DirectoryNotFoundException)
                {
                    if (full || removed) log(source.Label(), "Sem lista local");
                    return null;
                }
                unavailable |= source;
                string status = source.Label() + " indisponível";
                log("Atenção", status + " · cobertura parcial");
                return status;
            }
        }

        public FeedSource Match(string address)
        {
            var sources = FeedSource.None;
            foreach (var pair in cache)
                if (pair.Value.List.Contains(address)) sources |= pair.Key;
            return sources;
        }

        private static FeedSource Manifest(Package package)
        {
            if (package.Ecosystem == "npm") return FeedSource.DatadogNpm;
            if (package.Ecosystem == "PyPI") return FeedSource.DatadogPyPI;
            return FeedSource.None;
        }

        public bool Reported(Package package)
        {
            Cached current;
            return cache.TryGetValue(Manifest(package), out current) && current.List.Contains(package);
        }

        public bool AllowsRepair(PackageFix fix)
        {
            var package = fix.Package;
            return (unavailable & Manifest(package)) == 0 && !Reported(package) &&
                !Reported(new Package(package.Ecosystem, package.Name, fix.Target));
        }

        public bool RecheckRepair(PackageFix fix, CancellationToken token)
        {
            var source = Manifest(fix.Package);
            if (source == FeedSource.None) return true;
            // O download pode terminar durante a consulta ao OSV e preservar a data do arquivo anterior.
            var current = new LocalFeeds(store, log);
            current.Load(source, false, token);
            return current.AllowsRepair(fix);
        }

        public void LogComparisons(int count, Package[] packages)
        {
            foreach (var pair in cache)
            {
                string detail = count == 1 ? "1 endereço comparado" : count + " endereços comparados";
                string ecosystem = pair.Key.Ecosystem();
                if (ecosystem != null)
                {
                    int total = packages.Count(p => p.Ecosystem == ecosystem);
                    detail = total == 1 ? "1 versão comparada" : total + " versões comparadas";
                }
                log(pair.Key.Label(), detail + " · lista de " + pair.Value.Modified.ToLocalTime().ToString("dd/MM/yyyy HH:mm"));
            }
        }
    }
}

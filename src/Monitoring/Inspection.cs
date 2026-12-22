using System;
using System.Collections.Generic;
using System.IO;
using System.Net.Http;
using System.Threading;

namespace DevShield
{
    internal sealed class Snapshot
    {
        public ScanResult Result;
        public string OsvStatus;
        public string UrlStatus;
        public bool UsingPrevious;
        public bool StalePackageIds;
        public HistoryData History;
        public bool HistorySaved;
    }

    internal sealed class AlertChanges
    {
        private HashSet<string> known = new HashSet<string>();
        public int Update(ScanResult result, Action<Alert> report = null, bool preview = false)
        {
            var next = new HashSet<string>();
            int count = 0;
            foreach (var alert in result.Alerts)
            {
                if (!next.Add(alert.NotificationKey) || known.Contains(alert.NotificationKey)) continue;
                if (report != null && count < ActivityJournal.Capacity) report(alert);
                count++;
            }
            if (preview) known.UnionWith(next);
            else known = next;
            return count;
        }
    }

    internal sealed class Inspection
    {
        public readonly ScanProgress Progress = new ScanProgress();
        private readonly FolderIndex index;
        private readonly ExtensionIndex extensions = new ExtensionIndex();
        private readonly Settings options;
        private readonly SettingsStore store;
        private readonly Func<IEnumerable<Package>, CancellationToken, Dictionary<string,string[]>> query;
        private readonly Action<string,string,string> log;
        private readonly LocalFeeds lists;
        private readonly OsvSnapshot cache;
        private readonly AdvisoryFeeds feeds;
        private readonly HttpClient http;
        private Dictionary<string,string[]> previous;

        public Inspection(Settings options, SettingsStore store,
                          Func<IEnumerable<Package>, CancellationToken, Dictionary<string,string[]>> query,
                          Action<string,string,string> log = null, HttpClient http = null)
        {
            this.store = store;
            this.options = options;
            this.http = http ?? SourceHttp.Client;
            this.query = query ?? new OsvClient(this.http).Query;
            if (query == null)
            {
                cache = new OsvSnapshot(store.DataDirectory, options.Folder);
                feeds = new AdvisoryFeeds(store.DataDirectory, this.http);
            }
            this.log = log;
            lists = new LocalFeeds(store, Log);
            index = new FolderIndex(options.Folder, log);
        }

        public void EnableCache() { index.EnableCache(store.DataDirectory); }

        private void Log(string kind, string detail)
        {
            if (log != null) log(kind, "", detail);
        }

        public Snapshot RunTracked(string[] changes, CancellationToken token, Action<Snapshot> onLocal = null)
        {
            var snapshot = Run(changes, token, onLocal);
            snapshot.History = HistoryInventory.Capture(index, extensions, snapshot, token);
            return snapshot;
        }

        public Snapshot Run(string[] changes, CancellationToken token, Action<Snapshot> onLocal = null)
        {
            index.Update(changes, token, Progress);
            if (changes == null && options.WatchExtensions)
            {
                Log("Extensões", "Conferindo manifestos das extensões do VS Code");
                extensions.Load(index.Root, token);
            }
            return Evaluate(lists.Refresh(changes == null, token), token, onLocal, false);
        }

        internal void RunBatches(CancellationToken token, Action<Snapshot> onBatch, int batchSize = 30000)
        {
            if (onBatch == null) throw new ArgumentNullException("onBatch");
            if (batchSize < 1) throw new ArgumentOutOfRangeException("batchSize");
            var status = lists.Refresh(true, token);
            var teamAlerts = new HashSet<string>();
            index.ReadBatches(token, Progress, batchSize, () => {
                var snapshot = Evaluate(status, token, null, true);
                token.ThrowIfCancellationRequested();
                snapshot.Result.Alerts.RemoveAll(a => a.Issue.Area == Protection.Team && !teamAlerts.Add(a.Identity));
                onBatch(snapshot);
            });
        }

        private Snapshot Evaluate(string status, CancellationToken token, Action<Snapshot> onLocal, bool manual)
        {
            var snapshot = new Snapshot {
                UrlStatus = status, OsvStatus = "OSV desativado",
                Result = ScanResult.Collect(index, lists.Match, token)
            };
            token.ThrowIfCancellationRequested();
            lists.LogComparisons(snapshot.Result.UrlCount, snapshot.Result.Packages);
            int count = snapshot.Result.Packages.Length;
            if (!options.Osv || count == 0)
            {
                Complete(snapshot.Result, null, manual, token);
                if (!options.Osv) return snapshot;
                snapshot.OsvStatus = "OSV sem versões para consultar";
                Log("OSV", "Sem versões para consultar");
                return snapshot;
            }
            if (onLocal != null)
            {
                var local = new ScanResult(snapshot.Result);
                Complete(local, null, manual, token);
                onLocal(new Snapshot { UrlStatus = status, OsvStatus = "Consultando OSV · GitHub Advisory · CISA KEV…", Result = local });
            }
            token.ThrowIfCancellationRequested();
            Log("OSV", count == 1 ? "Consultando 1 pacote" : "Consultando " + count + " pacotes");
            Package[] packages = snapshot.Result.Packages;
            Dictionary<string,string[]> ids = cache == null ? null : cache.Read(packages, false, token);
            bool failed = false;
            if (ids == null)
            {
                try
                {
                    ids = query(packages, token);
                    token.ThrowIfCancellationRequested();
                    // O cache em disco representa a raiz do monitor. Um lote isolado não pode substituí-lo.
                    if (!manual)
                    {
                        if (cache != null) cache.Save(ids, token);
                        else previous = ids;
                    }
                }
                catch (InvalidDataException)
                {
                    failed = true;
                    ids = cache == null ? previous : cache.Read(packages, true, token);
                }
            }
            var report = ids == null || feeds == null ? VulnerabilityReport.Basic(ids) :
                VulnerabilityReport.Read(packages, ids, feeds, failed, token);
            token.ThrowIfCancellationRequested();
            Complete(snapshot.Result, report, manual, token);
            snapshot.StalePackageIds = failed && ids != null;
            snapshot.UsingPrevious = snapshot.StalePackageIds || (report != null && report.Previous);
            bool partial = failed || (report != null && report.Partial);
            snapshot.Result.SourceFailed |= partial;
            snapshot.OsvStatus = failed ? (ids == null ? "OSV indisponível · cobertura parcial" :
                "OSV indisponível · avisos da consulta anterior · cobertura parcial") :
                feeds == null ? "OSV consultado" : report.Status;
            Log(partial ? "Atenção" : "OSV", snapshot.OsvStatus);
            return snapshot;
        }

        public bool CheckTarget(PackageFix fix, CancellationToken token)
        {
            if (!options.Osv || feeds == null) return false;
            var target = new Package(fix.Package.Ecosystem, fix.Package.Name, fix.Target);
            var response = new OsvClient(http).Query(new[] { target }, token);
            string[] ids;
            if (!response.TryGetValue(target.Key, out ids) || ids.Length != 0) return false;
            return lists.RecheckRepair(fix, token);
        }

        private void Complete(ScanResult result, VulnerabilityReport report, bool manual, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            if (report == null && lists.HasManifests) report = new VulnerabilityReport();
            if (report != null)
            {
                report.Local = lists;
                report.AddTo(result, index, token);
            }
            // Um lote não pode inferir a remoção de arquivos que pertencem a outro lote.
            if (!manual)
            {
                if (options.WatchExtensions) extensions.Include(result);
                store.Compare(options.Folder, result);
            }
            else result.TrustStatus = "Referência não comparada na leitura por lotes";
            if (lists.Failed) result.SourceFailed = true;
            TeamReports.Apply(options.PolicyPath, result);
            token.ThrowIfCancellationRequested();
            result.Sort();
            token.ThrowIfCancellationRequested();
        }

        public void InvalidateList() { lists.Invalidate(); }
    }
}

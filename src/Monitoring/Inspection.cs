using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;

namespace DevShield
{
    internal sealed class Snapshot
    {
        public ScanResult Result;
        public string OsvStatus;
        public string UrlStatus;
    }

    internal sealed class AlertChanges
    {
        private HashSet<string> known = new HashSet<string>();
        public int Update(ScanResult result)
        {
            var next = new HashSet<string>(result.Alerts.Select(a => a.Identity));
            int count = next.Count(id => !known.Contains(id));
            known = next;
            return count;
        }
    }

    internal sealed class Inspection
    {
        private readonly FolderIndex index;
        private readonly Settings options;
        private readonly SettingsStore store;
        private readonly Func<IEnumerable<Package>, CancellationToken, Dictionary<string,string[]>> query;
        private UrlhausList list;
        private DateTime listDate;
        private Dictionary<string,string[]> previous;

        public Inspection(Settings options, SettingsStore store,
                          Func<IEnumerable<Package>, CancellationToken, Dictionary<string,string[]>> query)
        {
            this.store = store;
            this.options = options;
            this.query = query;
            index = new FolderIndex(options.Folder);
        }

        public Snapshot Run(string[] changes, CancellationToken token, Action<Snapshot> onLocal = null)
        {
            token.ThrowIfCancellationRequested();
            index.Update(changes, token);
            var status = LoadList();
            Func<string,bool> matches = list == null ? null : (Func<string,bool>)list.Contains;
            var snapshot = new Snapshot {
                UrlStatus = status, OsvStatus = "OSV desativado",
                Result = ScanResult.Create(index, matches, options.Osv ? previous : null)
            };
            token.ThrowIfCancellationRequested();
            if (!options.Osv) return snapshot;
            if (snapshot.Result.Packages.Length == 0)
            {
                snapshot.OsvStatus = "OSV sem versões para consultar";
                return snapshot;
            }
            if (onLocal != null)
                onLocal(new Snapshot { UrlStatus = status, OsvStatus = "Consultando OSV…", Result = snapshot.Result });
            try
            {
                var ids = query(snapshot.Result.Packages, token);
                token.ThrowIfCancellationRequested();
                previous = ids;
                snapshot.Result = ScanResult.Create(index, matches, ids);
                snapshot.OsvStatus = "OSV consultado";
            }
            catch (InvalidDataException)
            {
                snapshot.OsvStatus = previous == null ? "OSV indisponível · cobertura parcial" :
                    "OSV indisponível · avisos da consulta anterior";
            }
            return snapshot;
        }

        private string LoadList()
        {
            if (!File.Exists(store.ListPath))
            {
                list = null;
                return "URLhaus sem lista";
            }
            try
            {
                var modified = File.GetLastWriteTimeUtc(store.ListPath);
                if (list == null || listDate != modified)
                {
                    list = UrlhausList.Load(store.ListPath);
                    listDate = modified;
                }
                return String.Format("URLhaus · {0:N0} URLs · {1:dd/MM/yyyy HH:mm}{2}",
                    list.Count, modified.ToLocalTime(), modified.AddDays(1) < DateTime.UtcNow ? " · lista desatualizada" : "");
            }
            catch (Exception error)
            {
                if (!(error is IOException || error is InvalidDataException || error is UnauthorizedAccessException ||
                      error is ArgumentException)) throw;
                list = null;
                return "URLhaus indisponível · cobertura parcial";
            }
        }
    }
}

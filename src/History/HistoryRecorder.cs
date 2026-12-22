using System;
using System.Collections.Generic;
using System.Threading.Tasks;

namespace DevShield
{
    // O painel ao vivo descarta linhas antigas. O registro da execução recebe os eventos antes do descarte.
    internal sealed class HistoryRecorder
    {
        private readonly object gate = new object();
        private readonly HistoryStore store;
        private string folder;
        private HistoryRun current;
        private List<ActivityEntry> rows;

        public HistoryRecorder(HistoryStore store, string folder)
        {
            this.store = store;
            this.folder = folder ?? "";
        }

        public void Begin(string root, string kind)
        {
            lock (gate)
            {
                folder = root ?? "";
                current = new HistoryRun { Folder = folder, Kind = kind };
                rows = new List<ActivityEntry>();
            }
        }

        public void Add(ActivityEntry entry)
        {
            lock (gate)
            {
                if (current != null) rows.Add(entry);
                else store.Enqueue(new HistoryRun {
                    Folder = folder, Started = entry.Time, Kind = "Monitor", Status = entry.Kind
                }, new HistoryData { Logs = new[] {entry} });
            }
        }

        public Task<bool> Finish(Snapshot snapshot, string status = null, bool saveDashboard = false)
        {
            lock (gate)
            {
                if (current == null) return Task.FromResult(false);
                var data = snapshot == null ? new HistoryData() : snapshot.History;
                if (snapshot != null)
                {
                    var result = snapshot.Result;
                    current.FileCount = result.FileCount;
                    current.AlertCount = result.Alerts.Count;
                    current.PackageCount = result.Packages.Length;
                    current.Incomplete = result.Incomplete;
                    if (saveDashboard)
                    {
                        current.Dashboard = result;
                        current.UsingPrevious = snapshot.UsingPrevious;
                    }
                    status = result.Incomplete > 0 || result.SourceFailed ? "Parcial" : "Concluída";
                }
                current.Status = status ?? "Interrompida";
                data.Logs = rows.ToArray();
                var task = store.Enqueue(current, data);
                current = null;
                rows = null;
                return task;
            }
        }
    }
}

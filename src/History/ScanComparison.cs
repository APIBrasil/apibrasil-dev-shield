using System;
using System.Collections.Generic;
using System.Linq;

namespace DevShield
{
    internal sealed class ScanComparison
    {
        private readonly HashSet<string> added = new HashSet<string>();
        internal readonly List<Alert> Absent = new List<Alert>();
        internal readonly DateTime Previous;
        internal readonly int Persistent;
        internal bool IsNew(Alert alert) { return added.Contains(alert.DecisionKey); }
        internal string Summary
        {
            get { return String.Format("{0:N0} novos · {1:N0} persistentes · {2:N0} ausentes", added.Count, Persistent, Absent.Count); }
        }

        private ScanComparison(HistoryRun before, ScanResult now)
        {
            Previous = before.Started;
            var known = new HashSet<string>(before.Dashboard.Alerts.Select(a => a.DecisionKey));
            var present = new HashSet<string>();
            foreach (var alert in now.Alerts)
            {
                if (!present.Add(alert.DecisionKey)) continue;
                if (known.Contains(alert.DecisionKey)) Persistent++;
                else added.Add(alert.DecisionKey);
            }
            foreach (var alert in before.Dashboard.Alerts)
                if (!present.Contains(alert.DecisionKey) && known.Remove(alert.DecisionKey)) Absent.Add(alert);
        }

        internal static void Apply(HistoryStore store, Snapshot snapshot, Settings settings, FeedSource sources)
        {
            var result = snapshot.Result;
            result.Comparison = null;
            result.ComparisonScope = "";
            if (result.IsSaved) return;
            // Mudanças em servidores presentes nas duas leituras independem da disponibilidade do OSV.
            if (result.AgentDetails.Count > 0)
            {
                var recent = store.LatestDashboard(settings.Folder);
                if (recent != null && recent.Dashboard != null)
                {
                    int count = result.Alerts.Count;
                    AgentBaseline.Compare(result, recent.Dashboard.AgentConfigurations);
                    if (count != result.Alerts.Count) result.Sort();
                }
            }
            if (result.Incomplete != 0 || result.Unresolved != 0 || result.SourceFailed ||
                snapshot.StalePackageIds || snapshot.UsingPrevious) return;
            string scope = FileAnalyzer.Fingerprint(typeof(Inspection).Module.ModuleVersionId + "|" +
                ScanBudget.Scope(settings) + "|" + settings.Osv + "|" + settings.WatchExtensions + "|" +
                sources + "|" + result.PolicyDigest);
            result.ComparisonScope = scope;
            var previous = store.LatestDashboard(settings.Folder, scope);
            if (previous == null || previous.UsingPrevious || previous.Dashboard == null ||
                previous.Dashboard.ComparisonScope != scope || previous.Dashboard.Incomplete != 0 ||
                previous.Dashboard.Unresolved != 0 || previous.Dashboard.SourceFailed) return;
            result.Comparison = new ScanComparison(previous, result);
        }
    }
}

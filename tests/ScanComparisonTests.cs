using System;
using System.IO;
using System.Linq;

namespace DevShield
{
    internal static class ScanComparisonTests
    {
        private static Snapshot Reading(params string[] names)
        {
            var scan = new ScanResult { Packages = new Package[0] };
            foreach (var name in names)
                scan.Alerts.Add(new Alert(name, new Finding("Alto", "Arquivo suspeito", "Detalhes", "")));
            return new Snapshot { Result = scan };
        }

        private static void Record(HistoryStore store, string root, Snapshot reading)
        {
            Check.True(store.Save(new HistoryRun {
                Folder = root, Kind = "Completa", Status = reading.Result.Incomplete > 0 ? "Parcial" : "Concluída",
                Dashboard = reading.Result, AlertCount = reading.Result.Alerts.Count
            }, new HistoryData()), "Salvar referência");
        }

        public static void Run()
        {
            var data = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "comparison-" + Guid.NewGuid().ToString("N")));
            try
            {
                var store = new HistoryStore(data.FullName);
                var options = new Settings { Folder = data.FullName };
                var first = Reading("antigo", "ainda");
                first.Result.AgentConfigurations.Add(new string('a', 64), new string('b', 256));
                ScanComparison.Apply(store, first, options, FeedSource.None);
                Check.True(first.Result.Comparison == null, "Sem referência anterior");
                Record(store, options.Folder, first);
                var partial = Reading();
                partial.Result.Incomplete = 1;
                partial.Result.AgentConfigurations.Add(new string('a', 64), new string('b', 256));
                ScanComparison.Apply(store, partial, options, FeedSource.None);
                Check.True(partial.Result.Comparison == null, "Não declarar ausências em leitura parcial");
                Record(store, options.Folder, partial);
                var failed = Reading();
                failed.Result.SourceFailed = true;
                var item = new AgentConfiguration(new string('a', 64), new string('c', 256), "Tarefa", "tasks.json");
                failed.Result.AgentDetails.Add(item.Key, item);
                ScanComparison.Apply(store, failed, options, FeedSource.None);
                Check.True(failed.Result.Comparison == null, "Falha de fonte invalida comparação");
                Check.True(failed.Result.Alerts.Any(a => a.Changed), "Uma falha de rede não oculta comandos locais alterados");
                var missingVersion = Reading();
                missingVersion.Result.Unresolved = 1;
                ScanComparison.Apply(store, missingVersion, options, FeedSource.None);
                Check.True(missingVersion.Result.Comparison == null, "Versões não resolvidas não comprovam ausência");
                var other = Reading();
                ScanComparison.Apply(store, other, options, FeedSource.URLhaus);
                Check.True(other.Result.Comparison == null, "Mudança de lista");
                Record(store, options.Folder, other);
                options.Osv = true;
                var changed = Reading("ainda","novo");
                ScanComparison.Apply(store, changed, options, FeedSource.None);
                Check.True(changed.Result.Comparison == null, "Mudança de permissão");
                options.Osv = false;
                options.ExcludedFolders = new[] { Path.Combine(data.FullName, "ignorar") };
                ScanComparison.Apply(store, changed, options, FeedSource.None);
                Check.True(changed.Result.Comparison == null, "Mudança de escopo");
                options.ExcludedFolders = new string[0];
                ScanComparison.Apply(new HistoryStore(data.FullName), changed, options, FeedSource.None);
                var diff = changed.Result.Comparison;
                Check.True(diff != null && diff.IsNew(changed.Result.Alerts.Last()) && diff.Persistent == 1 &&
                    diff.Absent.Single().RelativePath == "antigo", "Retomar última leitura completa compatível");
                var restored = store.LatestDashboard(options.Folder, changed.Result.ComparisonScope).Dashboard;
                Check.Equal(1, restored.AgentConfigurations.Count, "Persistir referência de agentes protegida");
                Check.True(restored.Alerts[0].DecisionKey == first.Result.Alerts[0].DecisionKey, "Preservar identidade da leitura salva");
            }
            finally { data.Delete(true); }
        }
    }
}

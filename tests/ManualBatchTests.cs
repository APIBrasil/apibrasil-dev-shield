using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;

namespace DevShield
{
    internal static class ManualBatchTests
    {
        public static void Run()
        {
            var root = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "shield-batches-" + Guid.NewGuid().ToString("N")));
            try
            {
                KeepsLocksAndScriptReferences(root.CreateSubdirectory("projects"));
                RespectsSourceSettings(root.CreateSubdirectory("sources"));
                ContinuesPastMissingFolders(root.CreateSubdirectory("moved"));
                CancelsBetweenFolders(root.CreateSubdirectory("cancel"));
                ExcludesQuarantine(root.CreateSubdirectory("isolation"));
                ReportsEmptyFolder(root.CreateSubdirectory("empty"));
            }
            finally { root.Delete(true); }
        }

        private static void KeepsLocksAndScriptReferences(DirectoryInfo folder)
        {
            var app = folder.CreateSubdirectory("app");
            File.WriteAllText(Path.Combine(folder.FullName, "package.json"),
                @"{""dependencies"":{""sample"":""^1.2.0""},""scripts"":{""install"":""node ./app/start.js""}}");
            File.WriteAllText(Path.Combine(folder.FullName, "package-lock.json"),
                @"{""packages"":{"""":{""dependencies"":{""sample"":""^1.2.0""}},""node_modules/sample"":{""version"":""1.3.0""}}}");
            File.WriteAllText(Path.Combine(app.FullName, "package.json"), @"{""scripts"":{""install"":""node ./start.js""}}");
            File.WriteAllText(Path.Combine(app.FullName, "start.js"), "eval(atob(input))");
            var store = new SettingsStore(folder.FullName);
            var settings = new Settings { Folder = folder.FullName };
            var scan = new Inspection(settings, store, null);
            store.Approve(folder.FullName, scan.Run(null, CancellationToken.None).Result);
            var batches = new List<Snapshot>();
            scan.RunBatches(CancellationToken.None, batches.Add, 1);
            Check.True(batches.Count > 1, "Publicar antes de terminar a raiz");
            Check.Equal(4, batches.Sum(b => b.Result.FileCount), "Contar o script da subpasta uma única vez");
            Check.Equal(0, batches.Sum(b => b.Result.Incomplete), "Lotes normais preservam a cobertura");
            Check.Equal(0, batches.Sum(b => b.Result.Unresolved), "Usar o lock vizinho mesmo no limite do lote");
            Check.Equal(1, batches.Sum(b => b.Result.Covered(Protection.Scripts)), "Preservar a análise de scripts");
            var alerts = batches.SelectMany(b => b.Result.Alerts).ToArray();
            Check.Equal(1, alerts.Length, "Não duplicar alertas nem inferir remoções de outros lotes");
            Check.Equal(@"app\start.js", alerts[0].RelativePath, "Identificar o script referenciado");
        }

        private static void RespectsSourceSettings(DirectoryInfo folder)
        {
            var store = new SettingsStore(folder.FullName);
            var settings = new Settings { Folder = folder.FullName, PolicyPath = Path.Combine(folder.FullName, "team.txt") };
            File.WriteAllText(settings.PolicyPath, "PyPI/sample@1.2.3");
            File.WriteAllText(store.ListPath, "https://unit.invalid/path");
            foreach (var project in new[] {"one", "two"})
            {
                var dir = folder.CreateSubdirectory(project);
                File.WriteAllText(Path.Combine(dir.FullName, "requirements.txt"), "sample==1.2.3");
                File.WriteAllText(Path.Combine(dir.FullName, "package.json"), @"{""homepage"":""https://unit.invalid/path""}");
            }
            var scan = new Inspection(settings, store, (items, token) =>
                items.ToDictionary(p => p.Key, p => new[] {"MAL-2026-10"}));
            var batches = new List<Snapshot>();
            scan.RunBatches(CancellationToken.None, snapshot => {
                batches.Add(snapshot);
                if (batches.Count == 1) File.Delete(store.ListPath);
            }, 1);
            var local = batches.SelectMany(b => b.Result.Alerts).ToArray();
            Check.Equal(2, local.Count(a => a.Issue.Title.Contains("URLhaus")), "Comparar todos os lotes com a mesma lista local");
            Check.Equal(1, local.Count(a => a.Issue.Area == Protection.Team), "A política de equipe vale para toda a raiz");
            Check.Equal(0, local.Count(a => a.FromOsv), "Não consultar versões sem autorização");
            settings.Osv = true;
            batches.Clear();
            scan.RunBatches(CancellationToken.None, batches.Add, 1);
            Check.Equal(2, batches.SelectMany(b => b.Result.Alerts).Count(a => a.FromOsv),
                "Com autorização, conferir avisos nos dois projetos");
        }

        private static void ContinuesPastMissingFolders(DirectoryInfo folder)
        {
            File.WriteAllText(Path.Combine(folder.FullName, "requirements.txt"), "sample==1.2.3");
            var removed = folder.CreateSubdirectory(".github");
            File.WriteAllText(Path.Combine(folder.CreateSubdirectory("other").FullName, "requirements.txt"), "other==2.0.0");
            var scan = new Inspection(new Settings { Folder = folder.FullName }, new SettingsStore(folder.FullName), null);
            var batches = new List<Snapshot>();
            scan.RunBatches(CancellationToken.None, snapshot => {
                batches.Add(snapshot);
                if (batches.Count == 1) removed.Delete();
            }, 1);
            Check.Equal(1, batches.Sum(b => b.Result.Incomplete), "Avisar quando uma pasta fica indisponível durante a leitura");
            Check.Equal(2, batches.Sum(b => b.Result.FileCount), "Continuar a leitura nas pastas acessíveis");
        }

        private static void CancelsBetweenFolders(DirectoryInfo folder)
        {
            foreach (var project in new[] {"one", "two"})
                File.WriteAllText(Path.Combine(folder.CreateSubdirectory(project).FullName, "requirements.txt"), "sample==1.2.3");
            var scan = new Inspection(new Settings { Folder = folder.FullName }, new SettingsStore(folder.FullName), null);
            using (var stop = new CancellationTokenSource())
            {
                int files = 0;
                try
                {
                    scan.RunBatches(stop.Token, snapshot => { files += snapshot.Result.FileCount; stop.Cancel(); }, 1);
                    throw new InvalidOperationException("Propagar cancelamento para o chamador");
                }
                catch (OperationCanceledException) { }
                Check.Equal(1, files, "Não publicar lotes depois do cancelamento");
            }
        }

        private static void ExcludesQuarantine(DirectoryInfo folder)
        {
            var isolated = folder.CreateSubdirectory(".DEVSHIELD-QUARANTINE");
            File.WriteAllText(Path.Combine(isolated.FullName, "package.json"), "{}");
            File.WriteAllText(Path.Combine(isolated.FullName, "start.js"), "eval(atob(input))");
            File.WriteAllText(Path.Combine(folder.FullName, "package.json"),
                @"{""scripts"":{""install"":""node ./.devshield-quarantine/start.js""}}");
            var scan = new Inspection(new Settings { Folder = folder.FullName }, new SettingsStore(folder.FullName), null);
            Check.Equal(1, scan.Run(null, CancellationToken.None).Result.FileCount, "O monitor não relê a quarentena por referência");
            var batches = new List<Snapshot>();
            scan.RunBatches(CancellationToken.None, batches.Add);
            Check.Equal(1, batches.Sum(b => b.Result.FileCount), "O lote não relê a quarentena por referência");
        }

        private static void ReportsEmptyFolder(DirectoryInfo folder)
        {
            var scan = new Inspection(new Settings { Folder = folder.FullName }, new SettingsStore(folder.FullName), null);
            var batches = new List<Snapshot>();
            scan.RunBatches(CancellationToken.None, batches.Add);
            Check.Equal(0, batches.Single().Result.FileCount, "Entregar o estado de uma raiz sem arquivos compatíveis");
        }
    }
}

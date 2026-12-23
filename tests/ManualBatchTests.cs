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
                RespectFolderBoundaries(root.CreateSubdirectory("scope"), root.CreateSubdirectory("settings"));
                DoNotMoveExcludedChildren(root.CreateSubdirectory("quarantine"), root.CreateSubdirectory("store"));
                ExcludeIndirectPolicy(root.CreateSubdirectory("policy-project"), root.CreateSubdirectory("policy-storage"));
            }
            finally { root.Delete(true); }
        }

        private static void ExcludeIndirectPolicy(DirectoryInfo folder, DirectoryInfo data)
        {
            var blocked = folder.CreateSubdirectory("private");
            string policy = Path.Combine(blocked.FullName, "team.txt");
            File.WriteAllText(policy, "PyPI/sample@1.0");
            File.WriteAllText(Path.Combine(folder.FullName, "requirements.txt"), "sample==1.0");
            var settings = new Settings { Folder = folder.FullName, PolicyPath = policy,
                ExcludedFolders = new[] { blocked.FullName } };
            var store = new SettingsStore(data.FullName);
            var worker = new Inspection(settings, store, null);
            var first = worker.Run(null, CancellationToken.None).Result;
            Check.True(first.SourceFailed && first.PolicyDigest == "" && first.Alerts.Single().Issue.Area == Protection.Team &&
                first.Alerts.Single().Issue.Title.Contains("ignorada") && !first.Alerts.Single().Identity.Contains(policy),
                "Uma política em pasta ignorada não participa da análise nem da comparação");
            using (File.Open(policy, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                var changed = worker.Run(new string[0], CancellationToken.None).Result;
                Check.Equal(first.Alerts.Single().Identity, changed.Alerts.Single().Identity,
                    "Não depender da disponibilidade de uma política excluída na atualização incremental");
                var batches = new List<Snapshot>();
                worker.RunBatches(CancellationToken.None, batches.Add, 1);
                Check.True(batches.All(item => item.Result.SourceFailed) &&
                    batches.SelectMany(item => item.Result.Alerts).Single().Identity == first.Alerts.Single().Identity,
                    "Informar a mesma exclusão nos lotes manuais");
            }
            var explicitCheck = Preflight.Inspect(settings, store, CancellationToken.None).Result;
            Check.True(!explicitCheck.SourceFailed && explicitCheck.PolicyDigest != "" &&
                explicitCheck.Alerts.Single().Issue.Level == "Alto", "A política continua obrigatória pelo terminal");
        }

        private static void DoNotMoveExcludedChildren(DirectoryInfo folder, DirectoryInfo data)
        {
            var package = folder.CreateSubdirectory(@"node_modules\sample");
            string ignored = package.CreateSubdirectory("private").FullName;
            File.WriteAllText(Path.Combine(package.FullName, "package.json"), @"{""name"":""sample"",""version"":""1.0.0""}");
            var settings = new Settings { Osv = true, ExcludedFolders = new[] { ignored } };
            var worker = new ManualScan(settings, new SettingsStore(data.FullName), (items, token) =>
                items.ToDictionary(p => p.Key, p => new[] { "MAL-2026-123" }));
            var result = worker.Run(new ManualScanOptions { Target = folder.FullName, Pdf = false }, CancellationToken.None);
            Check.True(result.Alerts.Count > 0 && result.Quarantined == 0 && Directory.Exists(ignored) &&
                result.Alerts.Any(a => a.Issue.Detail.Contains("pasta ignorada")),
                "A quarentena automática não pode ler nem mover subpastas excluídas");
        }

        private static void RespectFolderBoundaries(DirectoryInfo folder, DirectoryInfo data)
        {
            var skipped = folder.CreateSubdirectory("build");
            var sibling = folder.CreateSubdirectory("builder");
            string hidden = Path.Combine(skipped.FullName, "start.js");
            string visible = Path.Combine(sibling.FullName, "requirements.txt");
            File.WriteAllText(hidden, "eval(atob(input))");
            File.WriteAllText(visible, "sample==1.0");
            File.WriteAllText(Path.Combine(skipped.FullName, ".env"), "");
            File.WriteAllText(Path.Combine(folder.FullName, "package.json"),
                @"{""scripts"":{""install"":""node ./build/start.js""}}");
            var store = new SettingsStore(data.FullName);
            File.WriteAllText(Path.Combine(data.FullName, "settings.json"), new System.Web.Script.Serialization.JavaScriptSerializer()
                .Serialize(new { Folder = folder.FullName, ExcludedFolders = new[] { skipped.FullName.ToUpperInvariant() + @"\" } }));
            var options = store.Load();
            var scan = new Inspection(options, store, null);
            var first = scan.Run(null, CancellationToken.None).Result;
            Check.Equal(2, first.FileCount, "Ignorar a pasta inteira, inclusive o script referenciado");
            Check.True(first.Alerts.Count == 0 && first.Packages.Single().Name == "sample",
                "A exclusão não oculta o projeto vizinho e não produz aviso do .env");
            var changed = scan.Run(new[] { hidden, Path.Combine(skipped.FullName, ".env") }, CancellationToken.None);
            Check.True(changed.Result.FileCount == 2 && scan.Progress.Read().Files == 0 && changed.Result.Alerts.Count == 0,
                "O lote incremental não reabre arquivos excluídos");
            var batches = new List<Snapshot>();
            scan.RunBatches(CancellationToken.None, batches.Add, 1);
            Check.Equal(2, batches.Sum(item => item.Result.FileCount), "Ignorar as mesmas pastas nos lotes manuais");
            var manual = new ManualScan(options, store).Run(new ManualScanOptions {
                Target = folder.FullName, Quarantine = false, Pdf = false }, CancellationToken.None);
            Check.True(manual.FileCount == 2 && manual.Notes.Any(note => note.Contains("BUILD")),
                "Exibir as exclusões no resultado manual");
            var explicitCheck = Preflight.Inspect(options, store, CancellationToken.None);
            Check.True(explicitCheck.Result.FileCount == 3 && explicitCheck.Result.Alerts.Any(a => a.RelativePath == @"build\start.js"),
                "A exclusão do monitor não autoriza omissões na verificação do terminal");
            options.ExcludedFolders = new[] { folder.FullName };
            var excluded = new Inspection(options, store, null).Run(null, CancellationToken.None).Result;
            Check.True(excluded.Incomplete > 0 && excluded.FileCount == 0, "Não declarar completa uma raiz totalmente excluída");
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

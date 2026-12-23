using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;

namespace DevShield
{
    internal static class ScanProgressTests
    {
        public static void Run()
        {
            var root = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "shield-progress-" + Guid.NewGuid().ToString("N")));
            try
            {
                ReportBeforeCompletion(root.CreateSubdirectory("live").FullName);
                ResetEachBatch(root.CreateSubdirectory("batches").FullName);
                ReportIncompleteReadsWithoutLeakingPaths(root.CreateSubdirectory("private").FullName);
                DistinguishNetwork(root.CreateSubdirectory("network").FullName);
                EstimateOnlyComparableScans(root.CreateSubdirectory("estimate").FullName);
                UnavailableParentIsNotRemoval(root.CreateSubdirectory("unavailable"));
            }
            finally { root.Delete(true); }
        }

        private static void UnavailableParentIsNotRemoval(DirectoryInfo root)
        {
            string parent = root.CreateSubdirectory("app").FullName;
            string path = Path.Combine(parent, "startup.pth");
            File.WriteAllText(path, "import sample");
            var log = new System.Collections.Generic.List<string>();
            var worker = new Inspection(new Settings { Folder = root.FullName }, new SettingsStore(root.FullName), null,
                (kind, relative, detail) => log.Add(kind));
            var first = worker.Run(null, CancellationToken.None);
            Check.True(first.Result.Alerts.Count == 1 && first.Result.Incomplete == 0, "Criar a referência do arquivo conhecido");
            File.Delete(path);
            Directory.Delete(parent);
            var uncertain = worker.Run(new[] { path }, CancellationToken.None);
            Check.True(uncertain.Result.Incomplete > 0 && worker.Progress.Read().Incomplete > 0 && !log.Contains("Remoção"),
                "Não interpretar como remoção a perda de acesso à pasta no lote incremental");
            Directory.CreateDirectory(parent);
            File.WriteAllText(path, "import sample");
            var recovered = worker.Run(new[] { path }, CancellationToken.None);
            Check.True(recovered.Result.Incomplete == 0 && recovered.Result.Alerts.Count == 1, "Retomar ao recuperar acesso");
            File.Delete(path);
            var removed = worker.Run(new[] { path }, CancellationToken.None);
            Check.True(removed.Result.Incomplete == 0 && removed.Result.Alerts.Count == 0 && log.Contains("Remoção"),
                "Aceitar remoção confirmada quando a pasta segue acessível");
        }

        private static void EstimateOnlyComparableScans(string folder)
        {
            for (int i = 0; i < 48; i++) File.WriteAllText(Path.Combine(folder, "app" + i + ".js"), "console.log(1)");
            var options = new Settings { Folder = folder };
            var store = new SettingsStore(folder);
            ScanProgressSnapshot live = null;
            Inspection worker = null;
            Action<string,string,string> capture = (kind, path, detail) => {
                if (kind == "Leitura" && worker.Progress.Read().Files == 16) live = worker.Progress.Read();
            };
            worker = new Inspection(options, store, null, capture);
            worker.Run(null, CancellationToken.None);
            Check.True(live.FilesPerSecond > 0 && live.Elapsed.TotalMilliseconds > 0 && !live.Remaining.HasValue,
                "Na primeira varredura há duração e vazão reais, sem previsão inventada");
            worker = new Inspection(options, store, null, capture);
            worker.Run(null, CancellationToken.None);
            Check.True(live.Remaining > TimeSpan.Zero && !worker.Progress.Read().Remaining.HasValue,
                "Usar o total anterior da mesma pasta apenas durante a próxima leitura");
            options.ExcludedFolders = new[] { Path.Combine(folder, "generated") };
            worker = new Inspection(options, store, null, capture);
            worker.Run(null, CancellationToken.None);
            Check.True(!live.Remaining.HasValue, "Não aplicar estimativa depois de mudar o escopo");
        }

        private static void DistinguishNetwork(string folder)
        {
            File.WriteAllText(Path.Combine(folder, "requirements.txt"), "sample==1.0");
            var options = new Settings { Folder = folder, Osv = true };
            var store = new SettingsStore(folder);
            ManualScan scan = null;
            string status = null;
            scan = new ManualScan(options, store, (packages, token) => {
                status = scan.Status();
                return new System.Collections.Generic.Dictionary<string,string[]>();
            });
            scan.Run(new ManualScanOptions { Target = folder, Quarantine = false, Pdf = false }, CancellationToken.None);
            Check.True(status.Contains("rede") && status.Contains("1 arquivo") && !status.Contains("estim"),
                "Uma consulta em andamento informa a espera de rede separadamente da leitura local");
        }

        private static void ReportBeforeCompletion(string folder)
        {
            string app = Directory.CreateDirectory(Path.Combine(folder, "app")).FullName;
            File.WriteAllText(Path.Combine(app, "requirements.txt"), "sample==1.0\nother==3.4");
            File.WriteAllText(Path.Combine(app, "requirements-dev.txt"), "sample==1.0\nsample==2.0");
            File.WriteAllText(Path.Combine(app, "package.json"),
                @"{""homepage"":""https://unit.invalid/secret"",""scripts"":{""install"":""node ./start.js""}}");
            File.WriteAllText(Path.Combine(app, "start.js"), "console.log(1)");
            using (var reading = new ManualResetEventSlim())
            using (var resume = new ManualResetEventSlim())
            {
                var scan = new Inspection(new Settings { Folder = folder }, new SettingsStore(folder), null,
                    (kind, path, detail) => {
                        if (kind != "Leitura" || reading.IsSet) return;
                        reading.Set();
                        if (!resume.Wait(5000)) throw new TimeoutException();
                    });
                Check.Equal(0, scan.Progress.Read().Files, "Aguardar o início sem inventar leituras");
                var work = Task.Run(() => scan.Run(null, CancellationToken.None));
                bool reached = reading.Wait(5000);
                var first = scan.Progress.Read();
                resume.Set();
                var result = work.GetAwaiter().GetResult().Result;
                Check.True(reached && first.Files == 1, "Ler a primeira contagem com a tarefa ainda em execução");
                Check.True(first.LastPath.StartsWith(@"app\", StringComparison.Ordinal), "Exibir um caminho relativo da pasta");
                var live = scan.Progress.Read();
                Check.Equal(4, live.Files, "Contar o script externo uma única vez");
                Check.Equal(3, live.Manifests, "Reconhecer apenas os manifestos de instalação");
                Check.Equal(3, live.Versions, "Distinguir versões sem repetir pacotes em vários arquivos");
                Check.Equal(1, live.Urls, "Exibir a quantidade sem incluir a própria URL");
                Check.True(live.Files == result.FileCount && live.Urls == result.UrlCount &&
                    live.Versions == result.Packages.Length && live.Manifests == result.Manifests,
                    "A prévia de uma leitura completa deve acompanhar os totais locais");
                Check.Equal(1, first.Files, "A publicação de novos contadores não muda a prévia anterior");
            }
        }

        private static void ResetEachBatch(string folder)
        {
            var scan = new Inspection(new Settings { Folder = folder }, new SettingsStore(folder), null);
            string file = Path.Combine(folder, "requirements.txt");
            File.WriteAllText(file, "demo==1\ntool==3");
            scan.Run(null, CancellationToken.None);
            Check.Equal(2, scan.Progress.Read().Versions, "Contar versões mesmo com o log desligado");
            File.WriteAllText(file, "demo==2");
            scan.Run(new[] {file, file}, CancellationToken.None);
            var batch = scan.Progress.Read();
            Check.True(batch.Files == 1 && batch.Manifests == 1 && batch.Versions == 1,
                "Zerar o lote e não duplicar eventos repetidos do Windows");
            scan.Run(new string[0], CancellationToken.None);
            var empty = scan.Progress.Read();
            Check.True(empty.Files == 0 && empty.LastPath == "" && empty.Versions == 0,
                "Não reutilizar leituras anteriores na reavaliação de fontes");
            scan.Run(null, CancellationToken.None);
            Check.Equal(1, scan.Progress.Read().Files, "Reiniciar após a reavaliação");
            try
            {
                scan.Run(null, new CancellationToken(true));
                throw new InvalidOperationException("O cancelamento deveria ter sido respeitado");
            }
            catch (OperationCanceledException) { }
            Check.Equal(0, scan.Progress.Read().Files, "Limpar dados antes mesmo de uma leitura cancelada");
        }

        private static void ReportIncompleteReadsWithoutLeakingPaths(string folder)
        {
            string app = Directory.CreateDirectory(Path.Combine(folder, "ghp_1234567890abcdef")).FullName;
            string file = Path.Combine(app, "package.json");
            File.WriteAllText(file, "inválido");
            var scan = new Inspection(new Settings { Folder = folder }, new SettingsStore(folder), null);
            scan.Run(null, CancellationToken.None);
            var progress = scan.Progress.Read();
            Check.True(progress.Files == 1 && progress.Incomplete == 1, "Análise parcial também é uma leitura");
            Check.Equal("[dado omitido]", progress.LastPath, "Não exibir tokens no caminho da última leitura");
            using (var large = File.Create(Path.Combine(folder, "large.pth"))) large.SetLength(9 * 1024 * 1024);
            scan.Run(null, CancellationToken.None);
            progress = scan.Progress.Read();
            Check.True(progress.Files == 1 && progress.Incomplete == 2,
                "Contabilizar arquivos ignorados sem somá-los aos lidos");
        }
    }
}

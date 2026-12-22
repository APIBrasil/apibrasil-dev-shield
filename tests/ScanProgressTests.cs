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
            }
            finally { root.Delete(true); }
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

using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;

namespace DevShield
{
    internal static class ScanBudgetTests
    {
        public static void Run()
        {
            Check.True(ScanBudget.InFolder(@"D:\repo\build", @"d:/repo/app/../build/a.js"), "Normalizar o destino");
            Check.True(!ScanBudget.InFolder(@"D:\repo\build", @"D:\repo\builder\a.js"), "Preservar a pasta vizinha");
            Check.True(!ScanBudget.InFolder(@"\\pc\share", @"\\pc\share\a.js"), "Não aceitar caminhos de rede");
            Check.True(!ScanBudget.InFolder(@"D:\repo", @"D:\repo\..\out\a.js"), "Resolver saída da raiz");
            Check.True(ScanBudget.InFolder(@"D:\", @"D:\repo\a.js"), "Preservar a barra da unidade");
            CheckSharedSlots();
            CheckPressure();
            CheckWatcher();
            ExcludedExtensions();
        }

        private static void ExcludedExtensions()
        {
            string directory = ExtensionIndex.DirectoryPath;
            var settings = new Settings { WatchExtensions = true, ExcludedFolders = new[] { directory } };
            var index = new ExtensionIndex();
            foreach (string root in new[] { Path.GetTempPath(), Path.GetPathRoot(directory) })
            {
                index.Load(root, CancellationToken.None, settings);
                var result = new ScanResult();
                index.Include(result);
                Check.True(result.FileCount == 0 && result.Incomplete == 0 && result.ExtensionsStatus.Contains("ignorada"),
                    "Informar a exclusão das extensões dentro e fora do projeto, sem contar como falha");
            }
        }

        private static void CheckPressure()
        {
            Check.Equal(0, ScanBudget.Delay(4, 25, 250, 200, false),
                "Não reduzir a leitura antes da meta de CPU e memória");
            Check.True(ScanBudget.Delay(4, 25, 250, 260, false) < ScanBudget.Delay(4, 25, 250, 500, false),
                "Uma sobrecarga maior exige uma pausa maior para acompanhar a meta de CPU");
            Check.True(ScanBudget.Delay(4, 25, 250, 0, true) > 0, "Pausar também sob pressão de memória isolada");
        }

        private static void CheckSharedSlots()
        {
            var settings = new Settings { Parallelism = 2 };
            var monitor = new ScanBudget(settings);
            var manual = new ScanBudget(settings);
            using (var full = new CountdownEvent(2))
            using (var release = new ManualResetEventSlim())
            using (var stop = new CancellationTokenSource())
            {
                var occupying = Task.Run(() => monitor.Run(2, CancellationToken.None, i => {
                    full.Signal();
                    if (!release.Wait(6000)) throw new TimeoutException();
                }));
                try
                {
                    Check.True(full.Wait(4000), "Analisar dois arquivos simultaneamente");
                    stop.CancelAfter(100);
                    bool canceled = false;
                    try { manual.Run(1, stop.Token, i => { throw new InvalidOperationException("Excedeu o limite do processo"); }); }
                    catch (OperationCanceledException) { canceled = true; }
                    Check.True(canceled, "Cancelar a espera sem liberar uma vaga do monitor");
                }
                finally { release.Set(); occupying.GetAwaiter().GetResult(); }
                int work = 0;
                manual.Run(8, CancellationToken.None, i => Interlocked.Increment(ref work));
                Check.Equal(8, work, "Liberar as vagas para uma nova varredura");
            }
        }

        private static void CheckWatcher()
        {
            var root = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "shield-budget-" + Guid.NewGuid()));
            try
            {
                var ignored = root.CreateSubdirectory("build");
                var sibling = root.CreateSubdirectory("builder");
                var settings = new Settings { ExcludedFolders = new[] { ignored.FullName } };
                using (var watcher = new FolderChanges(root.FullName, settings))
                {
                    ignored.CreateSubdirectory("nested");
                    File.WriteAllText(Path.Combine(ignored.FullName, "package.json"), "{}");
                    var expected = Path.Combine(sibling.FullName, "package.json");
                    File.WriteAllText(expected, "{}");
                    string[] paths = null;
                    Check.True(SpinWait.SpinUntil(() => watcher.TryTake(out paths), 8000) &&
                        paths != null && paths.Length == 1 && paths[0] == expected,
                        "Não agendar mudanças de arquivo nem reconciliação de subpasta em exclusões");
                }
            }
            finally { root.Delete(true); }
        }
    }
}

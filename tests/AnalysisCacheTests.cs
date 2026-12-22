using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;

namespace DevShield
{
    internal static class AnalysisCacheTests
    {
        public static void Run()
        {
            var root = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "shield-cache-" + Guid.NewGuid().ToString("N")));
            try
            {
                ReconcileOfflineChanges(root.CreateSubdirectory("app").FullName,
                    new SettingsStore(root.CreateSubdirectory("data").FullName));
                ReevaluateSourcesAndLocks(root.CreateSubdirectory("locks").FullName,
                    new SettingsStore(root.CreateSubdirectory("lists").FullName));
                CheckScriptMode(root.CreateSubdirectory("scripts").FullName,
                    new SettingsStore(root.CreateSubdirectory("script-cache").FullName));
                ReevaluateTrustAndPolicy(root.CreateSubdirectory("policy").FullName,
                    new SettingsStore(root.CreateSubdirectory("references").FullName));
                IgnoreInvalidCache(root.CreateSubdirectory("broken").FullName,
                    new SettingsStore(root.CreateSubdirectory("bad-cache").FullName));
                ResumeInterruptedScan(root.CreateSubdirectory("many").FullName,
                    new SettingsStore(root.CreateSubdirectory("checkpoints").FullName));
            }
            finally { root.Delete(true); }
        }

        private static ScanResult Reopen(string folder, SettingsStore store, List<string> reused,
                                         bool osv = false, string policy = null)
        {
            reused.Clear();
            var scan = new Inspection(new Settings { Folder = folder, Osv = osv, PolicyPath = policy }, store,
                (items, token) => items.ToDictionary(item => item.Key, item => new[] { "MAL-2026-123" }),
                (kind, path, detail) => {
                    if (kind == "Leitura" && detail.Contains("reaproveitada")) reused.Add(path);
                });
            scan.EnableCache();
            return scan.Run(null, CancellationToken.None).Result;
        }

        private static void ReevaluateTrustAndPolicy(string folder, SettingsStore store)
        {
            var reused = new List<string>();
            string file = Path.Combine(folder, "requirements.txt");
            string policy = Path.Combine(store.DataDirectory, "policy.txt");
            File.WriteAllText(file, "privateapp==1.0");
            store.Approve(folder, Reopen(folder, store, reused));
            File.WriteAllText(policy, "PyPI/privateapp@1.0");
            var result = Reopen(folder, store, reused, policy: policy);
            Check.True(reused.Count == 1 && result.Alerts.Single().Issue.Area == Protection.Team,
                "Conferir a política atual e manter a referência da leitura aprovada");
            File.WriteAllText(file, "privateapp==2.0");
            Reopen(folder, store, reused);
            result = Reopen(folder, store, reused, policy: policy);
            Check.True(reused.Count == 1 && result.Alerts.Single().Issue.Area == Protection.Trust,
                "Reaproveitar o resultado novo não aprova a nova versão");
        }

        private static void ReevaluateSourcesAndLocks(string folder, SettingsStore store)
        {
            const string address = "https://fixture.invalid/raw?key=PRIVATE";
            var reused = new List<string>();
            string locked = Path.Combine(folder, "package-lock.json");
            File.WriteAllText(Path.Combine(folder, "package.json"), @"{""dependencies"":{""privatelib"":""^1.0.0""}}");
            File.WriteAllText(locked, @"{""packages"":{""node_modules/privatelib"":{""version"":""1.2.3"",
                ""resolved"":""https://fixture.invalid/raw?key=PRIVATE""}}}");
            var first = Reopen(folder, store, reused);
            Check.True(first.Unresolved == 0 && first.Alerts.Count == 0, "Resolver a faixa pelo lock vizinho");
            var path = Directory.GetFiles(store.DataDirectory, "analysis-*.dat").Single();
            string disk = Encoding.UTF8.GetString(File.ReadAllBytes(path));
            Check.True(!disk.Contains("PRIVATE") && !disk.Contains("privatelib") && !disk.Contains(folder),
                "Não expor endereços, dependências nem caminhos no arquivo local");
            File.WriteAllText(store.ListPath, address);
            var result = Reopen(folder, store, reused, true);
            Check.True(reused.Count == 2 && result.Unresolved == 0 && result.UrlCount == 1,
                "Preservar as faixas e versões dos dois arquivos revalidados");
            Check.True(result.Alerts.Count == 2 && result.Alerts.All(a => a.Issue.Package == "npm/privatelib@1.2.3")
                && result.Alerts.Any(a => a.Issue.Title.Contains("URLhaus")),
                "Reavaliar as listas e o OSV com a URL do pacote correspondente");
            File.Delete(locked);
            result = Reopen(folder, store, reused);
            Check.True(result.Unresolved == 1 && result.Alerts.Count == 0 && result.Packages.Length == 0,
                "Descartar a versão e o alerta se o lock for removido");
        }

        private static void CheckScriptMode(string folder, SettingsStore store)
        {
            var reused = new List<string>();
            string manifest = Path.Combine(folder, "package.json");
            File.WriteAllText(Path.Combine(folder, "start.js"), "console.log(1)");
            Reopen(folder, store, reused);
            File.WriteAllText(manifest, @"{""scripts"":{""install"":""node ./start.js""}}");
            var first = Reopen(folder, store, reused);
            Check.Equal(1, first.Covered(Protection.Scripts), "Uma nova referência ativa a análise do script de instalação");
            Check.True(Reopen(folder, store, reused).Covered(Protection.Scripts) == 1 && reused.Contains("package.json"),
                "Preservar a lista de scripts de um manifesto reaproveitado");
            File.Delete(manifest);
            Check.Equal(0, Reopen(folder, store, reused).Covered(Protection.Scripts),
                "O mesmo conteúdo volta a ser código comum ao remover a referência");
        }

        private static void IgnoreInvalidCache(string folder, SettingsStore store)
        {
            var reused = new List<string>();
            File.WriteAllText(Path.Combine(folder, "requirements.txt"), "privateapp==1.0");
            File.WriteAllText(Path.Combine(folder, "package.json"), "inválido");
            File.WriteAllText(Path.Combine(folder, "secret.js"), "const data = '" + JwtSignalsTests.Sample() + "'");
            Reopen(folder, store, reused);
            var result = Reopen(folder, store, reused);
            Check.True(reused.SequenceEqual(new[] {"requirements.txt"}) && result.Incomplete == 1 && result.Alerts.Count == 1,
                "Refazer análises parciais e conferir de novo os arquivos com alertas");
            string path = Directory.GetFiles(store.DataDirectory, "analysis-*.dat").Single();
            File.WriteAllText(path, "ilegível");
            result = Reopen(folder, store, reused);
            Check.True(reused.Count == 0 && result.Packages.Length == 1 && result.Alerts.Count == 1,
                "Reconstruir o índice quando o Windows não conseguir abrir o cache");
        }

        private static void ReconcileOfflineChanges(string folder, SettingsStore store)
        {
            var reused = new List<string>();
            string file = Path.Combine(folder, "requirements.txt");
            string old = Path.Combine(folder, "requirements-old.txt");
            File.WriteAllText(file, "privateapp==1.0");
            File.WriteAllText(old, "retired==1.0");
            File.WriteAllText(Path.Combine(folder, "index.ts"), "export const current = 1");
            var time = File.GetLastWriteTimeUtc(file);
            var plain = new Inspection(new Settings { Folder = folder }, store, null);
            plain.Run(null, CancellationToken.None);
            Check.Equal(0, Directory.GetFiles(store.DataDirectory).Length,
                "Só o monitor habilita o cache de textos");
            Reopen(folder, store, reused);
            Check.Equal(0, reused.Count, "A primeira análise precisa ler todos os textos");
            var previous = Reopen(folder, store, reused);
            Check.Equal(3, reused.Count, "Uma nova instância deve reaproveitar os textos inalterados");
            Check.Equal(2, previous.Packages.Length, "Recompor versões exatas ao reabrir o aplicativo");
            Check.True(!previous.Fingerprints.ContainsKey("index.ts"), "A chave do cache não faz parte da referência");

            File.WriteAllText(file, "privateapp==2.0");
            File.SetLastWriteTimeUtc(file, time);
            File.Delete(old);
            File.WriteAllText(Path.Combine(folder, "requirements-new.txt"), "added==1.0");
            var current = Reopen(folder, store, reused);
            Check.True(reused.SequenceEqual(new[] {"index.ts"}), "Conferir o conteúdo mesmo com tamanho e data iguais");
            Check.True(current.Packages.Length == 2 && current.Packages.Any(p => p.Name == "privateapp" && p.Version == "2.0")
                && current.Packages.Any(p => p.Name == "added"), "Conciliar inclusões, exclusões e edições feitas com o aplicativo fechado");
        }

        private static void ResumeInterruptedScan(string folder, SettingsStore store)
        {
            var reused = new List<string>();
            for (int i = 0; i < 540; i++)
                File.WriteAllText(Path.Combine(folder, i + ".js"), "const id = " + i);
            Interrupt(folder, store, 530);
            var current = Reopen(folder, store, reused);
            Check.True(reused.Count > 0 && reused.Count <= 530 && current.FileCount == 540,
                "Aproveitar a primeira etapa interrompida e conferir os arquivos restantes");
            Interrupt(folder, store, 10);
            Reopen(folder, store, reused);
            Check.Equal(540, reused.Count, "Uma interrupção posterior preserva o cache completo");
        }

        private static void Interrupt(string folder, SettingsStore store, int after)
        {
            using (var cancellation = new CancellationTokenSource())
            {
                var scan = new Inspection(new Settings { Folder = folder }, store, null,
                    (kind, path, detail) => {
                        if (kind == "Leitura" && --after == 0) cancellation.Cancel();
                    });
                scan.EnableCache();
                try { scan.Run(null, cancellation.Token); }
                catch (OperationCanceledException) { return; }
                throw new InvalidOperationException("Uma varredura cancelada não pode ser concluída");
            }
        }
    }
}

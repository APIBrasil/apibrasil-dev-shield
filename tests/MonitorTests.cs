using System;
using System.IO;
using System.Linq;
using System.Threading;

namespace DevShield
{
    internal static class MonitorTests
    {
        public static void Run()
        {
            var npm = new Package("npm", "exemplo", "1.0.0");
            var python = new Package("PyPI", "exemplo", "1.0.0");
            Check.True(npm.Key != python.Key, "OSV deve separar ecossistemas");
            Check.True(npm.Key != new Package("npm", "exemplo", "2").Key, "Versões têm identidade própria");
            var report = new FileReport();
            Check.Equal(0, report.Findings.Count, "Relatório nasce sem alertas");
            var folder = Path.Combine(Path.GetTempPath(), "devshield-test-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(folder);
            try
            {
                ReconcileProject(folder);
                RejectMismatchedOpenedFiles(folder);
                WatchActualChanges(folder);
                WatchDirectoryMoves(folder);
                IgnoreDeletionOfUnrelatedFiles(folder);
                SourcesAreOptional(folder);
            }
            finally
            {
                Directory.Delete(folder, true);
            }
        }

        private static void RejectMismatchedOpenedFiles(string folder)
        {
            string root = Directory.CreateDirectory(Path.Combine(folder, "review")).FullName;
            string sibling = Directory.CreateDirectory(Path.Combine(folder, "review-old")).FullName;
            string expected = Path.Combine(root, "requirements.txt");
            string outside = Path.Combine(sibling, "requirements.txt");
            string other = Path.Combine(root, "requirements-dev.txt");
            File.WriteAllText(outside, "sample==1.0");
            File.WriteAllText(other, "sample==1.0");
            var index = new FolderIndex(root);
            // Simula o destino trocado entre a enumeração e a abertura sem criar links ou exigir elevação.
            foreach (string real in new[] { outside, other })
            {
                using (var stream = File.OpenRead(real))
                {
                    index.ReadOpened(expected, stream);
                    Check.Equal(0L, stream.Position, "Verificar o destino antes de ler o conteúdo");
                    Check.True(index.Incomplete > 0, "Arquivos desviados reduzem a cobertura");
                }
            }
            using (var stream = File.OpenRead(outside)) index.ReadOpened(outside, stream);
            Check.Equal(0, index.Files.Count, "Recusar arquivos de outra pasta com o mesmo prefixo");
            File.Delete(outside);
            File.Delete(other);
        }

        private static void WatchDirectoryMoves(string folder)
        {
            string ignored = Path.Combine(folder, "__pycache__");
            string visible = Path.Combine(folder, "moved.package");
            Directory.CreateDirectory(ignored);
            File.WriteAllText(Path.Combine(ignored, "package.json"), "{}");
            using (var watch = new FolderChanges(folder))
            {
                string[] changes = null;
                Directory.Move(ignored, visible);
                Check.True(SpinWait.SpinUntil(() => watch.TryTake(out changes) && changes == null, 8000),
                    "Reconciliar projetos vindos de uma pasta ignorada");
                Directory.Delete(visible, true);
                Check.True(SpinWait.SpinUntil(() => watch.TryTake(out changes) && changes == null, 8000),
                    "Reconciliar a remoção de pasta mesmo com ponto no nome");
            }
        }

        private static void IgnoreDeletionOfUnrelatedFiles(string folder)
        {
            string document = Path.Combine(folder, "generated-note.txt");
            string manifest = Path.Combine(folder, "package.json");
            File.WriteAllText(document, "ignore");
            using (var watch = new FolderChanges(folder))
            {
                string[] changes = null;
                File.Delete(document);
                File.WriteAllText(manifest, "{}");
                Check.True(SpinWait.SpinUntil(() => watch.TryTake(out changes), 8000), "Receber o manifesto novo");
                Check.True(changes != null && changes.Length == 1 && changes[0] == manifest,
                    "Excluir um arquivo irrelevante não exige reler todos os projetos");
            }
            File.Delete(manifest);
        }

        private static void ReconcileProject(string folder)
        {
            var nested = Directory.CreateDirectory(Path.Combine(folder, "app", "deps")).FullName;
            var file = Path.Combine(nested, "requirements.txt");
            File.WriteAllText(file, "example==1.0.0");
            File.WriteAllText(Path.Combine(folder, "notes.txt"), "ignore");
            var index = new FolderIndex(folder);
            index.Update(null, CancellationToken.None);
            Check.Equal(1, index.Files.Count, "Ignorar arquivos sem interesse");
            Check.Equal("1.0.0", index.Files[file].Packages.Single().Version, "Ler subpastas");
            File.WriteAllText(file, "example==2.0.0");
            index.Update(new[] { file }, CancellationToken.None);
            Check.Equal("2.0.0", index.Files[file].Packages.Single().Version, "Reanalisar mudança");
            var moved = Path.Combine(folder, "requirements.txt");
            File.Move(file, moved);
            index.Update(new[] {file, moved}, CancellationToken.None);
            Check.True(!index.Files.ContainsKey(file) && index.Files.ContainsKey(moved), "Renomeação");
            File.Delete(moved);
            index.Update(null, CancellationToken.None);
            Check.Equal(0, index.Files.Count, "Excluir resíduos na reconciliação");
            index.Update(new[] {Path.Combine(folder, "..", "package.json")}, CancellationToken.None);
            Check.Equal(0, index.Files.Count, "Nunca escapar da raiz");
            File.WriteAllText(file, new string('x', 9 * 1024 * 1024));
            index.Update(null, CancellationToken.None);
            Check.True(index.Incomplete > 0, "Avisar sobre arquivo grande");
            File.Delete(file);
        }

        private static void WatchActualChanges(string folder)
        {
            var path = Path.Combine(folder, "package.json");
            using (var watch = new FolderChanges(folder))
            {
                File.WriteAllText(path, "{}");
                string[] files = new string[0];
                Check.True(SpinWait.SpinUntil(() => watch.TryTake(out files), 8000), "Receber evento real");
                Check.True(files == null || files.Contains(path), "Identificar o manifesto correto");
                File.Delete(path);
                Check.True(SpinWait.SpinUntil(() => watch.TryTake(out files), 8000), "Receber exclusão");
                Directory.CreateDirectory(Path.Combine(folder, "newdir"));
                Check.True(SpinWait.SpinUntil(() => watch.TryTake(out files) && files == null, 8000), "Rastrear diretório novo");
            }
        }

        private static void SourcesAreOptional(string folder)
        {
            var path = Path.Combine(folder, "requirements.txt");
            File.WriteAllText(path, "example==1.0.0");
            var index = new FolderIndex(folder);
            index.Update(null, CancellationToken.None);
            var data = index.Files[path];
            data.Urls.Add("https://unit.invalid/private?secret=do-not-log");
            var sample = new Finding("Alto", "Regra", "Examine o pacote.", "example");
            data.Findings.Add(sample);
            data.Findings.Add(sample);
            var local = ScanResult.Create(index, null, null);
            Check.Equal(1, local.Alerts.Count, "Remover alertas duplicados sem consultar a rede");
            var package = data.Packages.Single();
            var ids = new System.Collections.Generic.Dictionary<string, string[]>();
            ids.Add(package.Key, new[] {"MAL-2026-12", "GHSA-test"});
            var expanded = ScanResult.Create(index, u => u.EndsWith("do-not-log"), ids);
            Check.Equal(4, expanded.Alerts.Count, "Exibir URL, pacote malicioso, vulnerabilidade e sinal local");
            Check.True(expanded.Alerts.Count(a => a.Issue.Level == "Crítico") == 2, "Priorizar MAL e URL");
            Check.True(expanded.Alerts.All(a => !a.Issue.Detail.Contains("secret")), "Não divulgar parâmetros");
            Check.Equal(1, expanded.Packages.Length, "Contar dependências distintas");
        }
    }
}

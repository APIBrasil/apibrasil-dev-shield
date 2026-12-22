using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Windows.Forms;

namespace DevShield
{
    internal static class ManualScanTests
    {
        public static void Run()
        {
            using (var view = new Dashboard())
            {
                var scan = view.Choose.Parent.Controls.OfType<Button>().SingleOrDefault(b => b.Text == "Escanear");
                Check.True(scan != null && scan.Enabled, "Escanear deve estar disponível antes de configurar o monitor");
                view.Size = view.MinimumSize;
                Check.True(!scan.Bounds.IntersectsWith(view.Rescan.Bounds), "Ações distintas no painel compacto");
            }
            var result = new ManualScanResult();
            result.Alerts.Add(new Alert("a", new Finding("Revisar", "CVE-2026-0001", "OSV · revisão", "")));
            result.Alerts.Add(new Alert("b", new Finding("Alto", "Evento", "", "")));
            result.Alerts.Add(new Alert("c", new Finding("Crítico", "Outro", "", "")));
            result.Alerts.Add(new Alert("d", new Finding("Crítico", "CVE-2026-1234", "OSV · aviso", "")));
            result.Sort();
            Check.Equal("dcba", String.Concat(result.Alerts.Select(a => a.RelativePath)),
                "Ordenar por nível antes de destacar CVEs de cada nível");
            var local = new[] { @"C:\", @"D:\" };
            Check.True(new ManualScanOptions { Scope = ScanScope.Computer }.Roots(local).SequenceEqual(local),
                "PC inclui todas as unidades disponíveis");
            var disk = new ManualScanOptions { Scope = ScanScope.Drive, Target = @"D:\" };
            Check.Equal(@"D:\", disk.Roots(local).Single(), "Restringir a leitura ao disco selecionado");
            Check.True(disk.Roots(new[] { @"C:\" }).Length == 0, "Disco removido não deve selecionar outra unidade");
            var folder = new ManualScanOptions { Target = @"D:\projetos" };
            Check.Equal(@"D:\projetos", folder.Roots(local).Single(), "Escolher pasta não deve incluir a unidade inteira");
            Check.True(folder.Pdf && folder.Quarantine, "PDF e quarentena começam marcados");
            var root = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "shield-manual-" + Guid.NewGuid()));
            try
            {
                KeepsMonitorAndScopesSeparate(root);
                ReportsUnresolvedVersions(root);
                AppliesChoicesAtTheEnd(root);
                KeepsFindingsIfPdfFails(root);
            }
            finally { root.Delete(true); }
        }

        private static void ReportsUnresolvedVersions(DirectoryInfo root)
        {
            var folder = root.CreateSubdirectory("unresolved");
            File.WriteAllText(Path.Combine(folder.FullName, "package.json"), @"{""dependencies"":{""example"":""^1.0.0""}}");
            var scan = new ManualScan(new Settings(), new SettingsStore(root.CreateSubdirectory("coverage").FullName));
            var report = scan.Run(new ManualScanOptions { Target = folder.FullName }, CancellationToken.None);
            const string message = "1 dependência sem versão exata";
            Check.True(report.Incomplete > 0 && report.Notes.Any(note => note.Contains(message)),
                "Indicar a cobertura parcial de versões na janela");
            Check.True(File.ReadAllText(report.PdfPath, System.Text.Encoding.GetEncoding(1252)).Contains(message),
                "Explicar a limitação da consulta de versões também no PDF");
        }

        private static void KeepsMonitorAndScopesSeparate(DirectoryInfo root)
        {
            var a = root.CreateSubdirectory("first");
            var b = root.CreateSubdirectory("second");
            var store = new SettingsStore(root.CreateSubdirectory("store").FullName);
            var settings = new Settings { Folder = root.FullName, WatchExtensions = true };
            store.Save(settings);
            File.WriteAllText(Path.Combine(a.FullName, "startup.pth"), "import sample");
            File.WriteAllText(Path.Combine(b.FullName, "requirements.txt"), "sample==1.0.0");
            var scan = new ManualScan(settings, store, (packages, token) => { throw new Exception("Consulta sem permissão"); });
            var options = new ManualScanOptions { Scope = ScanScope.Computer, Pdf = false };
            var result = scan.Run(options, CancellationToken.None, new[] {
                a.FullName, Path.Combine(root.FullName, "ausente"), b.FullName
            });
            Check.Equal(2, result.FileCount, "Continuar nas demais raízes depois de falha de leitura");
            Check.True(result.Incomplete > 0 && result.Alerts.Count == 1, "Sinalizar leitura parcial e preservar alertas");
            Check.True(result.PdfPath == null && !Directory.Exists(Path.Combine(store.DataDirectory, "Relatorios")),
                "Não exportar ao desmarcar o PDF");
            Check.True(settings.WatchExtensions && settings.Folder == root.FullName && store.Load().Folder == root.FullName,
                "Escanear não altera as preferências ou o monitor");
        }

        private static void AppliesChoicesAtTheEnd(DirectoryInfo root)
        {
            var folder = root.CreateSubdirectory("example");
            var installed = folder.CreateSubdirectory(@"node_modules\example");
            File.WriteAllText(Path.Combine(installed.FullName, "package.json"), @"{""name"":""example"",""version"":""1.0.0""}");
            File.WriteAllText(Path.Combine(folder.FullName, "package.json"), @"{""dependencies"":{""example"":""1.0.0""}}");
            var store = new SettingsStore(root.CreateSubdirectory("local").FullName);
            var settings = new Settings { Osv = true };
            var options = new ManualScanOptions { Target = folder.FullName, Quarantine = false };
            Func<IEnumerable<Package>, CancellationToken, Dictionary<string,string[]>> query =
                (items, t) => items.ToDictionary(p => p.Key, p => new[] {"MAL-2026-11", "MAL-2026-12", "CVE-2026-1234"});
            var report = new ManualScan(settings, store, query).Run(options, CancellationToken.None);
            Check.True(File.Exists(report.PdfPath) && report.Alerts.Count(a => a.IsCve) == 2, "Gerar PDF com os alertas finais");
            Check.True(Directory.Exists(installed.FullName) && report.Quarantined == 0, "Desmarcar a quarentena mantém o pacote");
            options.Quarantine = true;
            using (var source = new CancellationTokenSource())
            {
                var cancel = new ManualScan(settings, store, (items, t) => { source.Cancel(); return query(items, t); });
                bool stopped = false;
                try { cancel.Run(options, source.Token); }
                catch (OperationCanceledException) { stopped = true; }
                Check.True(stopped && Directory.Exists(installed.FullName), "Cancelar durante a leitura preserva o projeto");
                Check.Equal(1, Directory.GetFiles(Path.GetDirectoryName(report.PdfPath), "*.pdf").Length,
                    "Cancelamento não gera um segundo PDF");
            }
            var final = new ManualScan(settings, store, query).Run(options, CancellationToken.None);
            Check.True(File.Exists(final.PdfPath) && final.PdfPath != report.PdfPath, "Um relatório para cada execução");
            Check.True(final.Quarantined == 1 && final.QuarantineFailures == 0 && !Directory.Exists(installed.FullName),
                "Dois registros MAL do mesmo pacote instalado exigem um único isolamento");
            Check.True(File.Exists(Path.Combine(folder.FullName, "package.json")), "Preservar a declaração do projeto");
            var vault = new PackageQuarantine(store.DataDirectory);
            vault.Restore(vault.Entries().Single());
            Check.True(Directory.Exists(installed.FullName), "Restaurar na pasta de origem");
        }

        private static void KeepsFindingsIfPdfFails(DirectoryInfo root)
        {
            var store = new SettingsStore(root.CreateSubdirectory("bad-output").FullName);
            File.WriteAllText(Path.Combine(store.DataDirectory, "Relatorios"), "preservar");
            var options = new ManualScanOptions { Target = root.CreateSubdirectory("first").FullName };
            var result = new ManualScan(new Settings(), store).Run(options, CancellationToken.None);
            Check.True(result.PdfFailed && result.PdfPath == null && result.Alerts.Count == 1,
                "Falha no PDF não deve ocultar os alertas da varredura");
        }
    }
}

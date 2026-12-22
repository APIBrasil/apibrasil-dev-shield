using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Threading;

namespace DevShield
{
    internal static class ResultPerformanceTests
    {
        public static void Run()
        {
            SourceFiles();
            ReevaluatePackages();
            CompareSpellings();
            var root = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "shield-result-" + Guid.NewGuid().ToString("N")));
            try
            {
                PackageInventory(root.CreateSubdirectory("versions").FullName);
                UpdatedPolicy(root.CreateSubdirectory("policy").FullName);
                CancelAfterPreview(root.CreateSubdirectory("cancel").FullName);
            }
            finally { root.Delete(true); }
        }

        // O mesmo inventário volta a ser consultado quando chega outra lista local.
        private static void ReevaluatePackages()
        {
            var index = new FolderIndex(Path.GetTempPath());
            var report = new FileReport();
            for (int i = 0; i < 1000; i++) report.Packages.Add(new Package("PyPI", "demopackage" + i, "1.2.3"));
            index.Files.Add(index.Root + "requirements.txt", report);
            ScanResult.Create(index, null, null);

            long start = GC.GetAllocatedBytesForCurrentThread();
            var result = ScanResult.Create(index, null, null);
            long bytes = GC.GetAllocatedBytesForCurrentThread() - start;
            Check.Equal(1000, result.PackageCount, "Preservar todas as versões na reavaliação");
            Check.True(bytes < 220 * 1024, "Evitar remontar as chaves de cada versão. Bytes alocados " + bytes);
        }

        // Nomes comuns em locks devem passar por todas as comparações sem copiar os sufixos.
        private static void CompareSpellings()
        {
            var scan = new FileScan();
            var names = new string[1000];
            for (int i = 0; i < names.Length; i++) names[i] = "lib" + (100 + i % 900);
            PackageSpelling.Check(scan, "npm", names[0]);
            long start = GC.GetAllocatedBytesForCurrentThread();
            foreach (string name in names) PackageSpelling.Check(scan, "npm", name);
            long bytes = GC.GetAllocatedBytesForCurrentThread() - start;
            Check.Equal(0, scan.Report.Findings.Count, "Não sinalizar nomes sem semelhança");
            Check.True(bytes < 256 * 1024, "Evitar cópias na comparação de grafia. Bytes alocados " + bytes);
            foreach (string name in new[] { "lodahs", "lodxash", "lodsh", "lodasz" })
                PackageSpelling.Check(scan, "npm", name);
            Check.Equal(4, scan.Report.Findings.Count, "Manter troca, inclusão, omissão e substituição de letras");
        }

        // Reavaliar as fontes não deve alocar um novo caminho por arquivo já classificado.
        private static void SourceFiles()
        {
            var index = new FolderIndex(Path.GetTempPath());
            PopulateSources(index, 1000);
            index.Files.Add(index.Root + "package.json", new FileReport());
            var progress = new ScanProgress();
            progress.Begin();
            var installed = new FileReport();
            string dependency = @"node_modules\demo\package.json";
            progress.Record(dependency, installed);
            index.Files.Add(index.Root + dependency, installed);
            progress.End();

            ScanResult.Create(index, null, null);
            long start = GC.GetAllocatedBytesForCurrentThread();
            var result = ScanResult.Create(index, null, null);
            long bytes = GC.GetAllocatedBytesForCurrentThread() - start;
            Check.Equal(1000, result.Covered(Protection.Credentials), "Contar arquivos sem alertas");
            Check.Equal(1, result.Manifests, "Contar só o manifesto do projeto, mesmo sem progresso");
            Check.True(bytes < 32 * 1024, "Evitar reconstruir os caminhos de todas as fontes. Bytes alocados " + bytes);
        }

        private static void PopulateSources(FolderIndex index, int count)
        {
            var progress = new ScanProgress();
            progress.Begin();
            for (int i = 0; i < count; i++)
            {
                string relative = @"src\subpasta\arquivo-" + i + ".ts";
                var report = new FileReport { Area = Protection.Credentials, CredentialsChecked = true };
                progress.Record(relative, report);
                index.Files.Add(index.Root + relative, report);
            }
            progress.End();
        }

        // Uma resposta sem avisos não exige reconstruir o inventário entregue à janela.
        private static void PackageInventory(string folder)
        {
            var requirements = new StringBuilder();
            for (int i = 0; i < 1000; i++) requirements.AppendLine("demopackage" + i + "==1.2.3");
            File.WriteAllText(Path.Combine(folder, "requirements.txt"), requirements.ToString());
            var options = new Settings { Folder = folder, Osv = true };
            var clear = new Dictionary<string,string[]>();
            var scan = new Inspection(options, new SettingsStore(folder), (items, token) => clear);
            var packages = scan.Run(null, CancellationToken.None).Result.Packages;
            var empty = new string[0];
            foreach (var package in packages) clear.Add(package.Key, empty);
            Snapshot preview = null;
            long before = GC.GetAllocatedBytesForCurrentThread();
            var result = scan.Run(new string[0], CancellationToken.None, local => preview = local).Result;
            long bytes = GC.GetAllocatedBytesForCurrentThread() - before;
            Check.Equal(1000, preview.Result.PackageCount, "Mostrar as versões antes da consulta");
            Check.Equal(1000, result.PackageCount, "Manter todas as versões após a consulta");
            Check.True(bytes < 384 * 1024, "Evitar recriar o inventário após o OSV. Bytes alocados " + bytes);

            var feeds = new AdvisoryFeeds(folder);
            VulnerabilityReport.Read(packages, clear, feeds, false, CancellationToken.None);
            before = GC.GetAllocatedBytesForCurrentThread();
            var report = VulnerabilityReport.Read(packages, clear, feeds, true, CancellationToken.None);
            bytes = GC.GetAllocatedBytesForCurrentThread() - before;
            Check.True(report.Previous && report.Partial, "Manter cobertura parcial mesmo quando o cache não tem avisos");
            Check.True(bytes < 288 * 1024, "Evitar recalcular chaves ao consultar os avisos. Bytes alocados " + bytes);
        }

        // A referência e a política podem mudar durante a consulta. A prévia já publicada precisa ficar intacta.
        private static void UpdatedPolicy(string folder)
        {
            File.WriteAllText(Path.Combine(folder, "requirements.txt"), "example==1.2.3");
            File.WriteAllText(Path.Combine(folder, "requirements-dev.txt"), "example==1.2.3");
            File.WriteAllText(Path.Combine(folder, "example.ts"), "const token = '" + "v9DPz8WQn2Ac7kMt" + "'");
            var store = new SettingsStore(folder);
            var options = new Settings { Folder = folder, Osv = true, PolicyPath = Path.Combine(folder, "policy.txt") };
            File.WriteAllText(options.PolicyPath, "PyPI/other@1.2.3");
            var ids = new Dictionary<string,string[]> { { "PyPI/example@1.2.3", new[] { "MAL-2026-10" } } };
            var scan = new Inspection(options, store, (packages, token) => ids);
            ScanResult preview = null;
            var result = scan.Run(null, CancellationToken.None, local => {
                preview = local.Result;
                store.Approve(folder, preview);
                File.WriteAllText(options.PolicyPath, "PyPI/example@1.2.3");
            }).Result;
            Check.True(preview.Alerts.Count == 1 && preview.Alerts[0].Issue.Area == Protection.Credentials,
                "Manter apenas os alertas locais na prévia publicada");
            Check.True(preview.TrustStatus != result.TrustStatus && !result.SourceFailed,
                "Usar a referência aprovada após a prévia");
            Check.Equal(4, result.Alerts.Count, "Manter um alerta por arquivo e um por proibição");
            Check.True(result.Alerts[0].RelativePath == "requirements-dev.txt" &&
                result.Alerts[1].RelativePath == "requirements.txt" && result.Alerts[2].Issue.Area == Protection.Team &&
                result.Alerts[3].Issue.Area == Protection.Credentials,
                "Ordenar avisos e política atualizada por gravidade e identidade");
        }

        private static void CancelAfterPreview(string folder)
        {
            File.WriteAllText(Path.Combine(folder, "requirements.txt"), "example==1.2.3");
            var options = new Settings { Folder = folder, Osv = true };
            int queries = 0;
            var scan = new Inspection(options, new SettingsStore(folder), (packages, token) => {
                queries++;
                return new Dictionary<string,string[]>();
            });
            using (var cancel = new CancellationTokenSource())
            {
                try
                {
                    scan.Run(null, cancel.Token, local => cancel.Cancel());
                    throw new InvalidOperationException("A consulta cancelada deveria ter parado");
                }
                catch (OperationCanceledException) { }
                Check.Equal(0, queries, "Não enviar os pacotes após cancelamento na prévia");
            }
        }
    }
}

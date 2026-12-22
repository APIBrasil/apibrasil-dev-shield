using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;

namespace DevShield
{
    internal static class IndexPerformanceTests
    {
        public static void Run()
        {
            CompactSourceReports();
            OrdinaryAssignments();
            var root = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "shield-index-" + Guid.NewGuid()));
            try
            {
                ReadSource(root.FullName);
                CacheSources(root.FullName);
                CacheLargeManifest(root.FullName);
                ReconcileCache(root.FullName);
            }
            finally { root.Delete(true); }
        }

        private static void CompactSourceReports()
        {
            var reports = new FileReport[1000];
            var package = new FileReport { Owner = "npm/demo@1", InstallDigest = "script" };
            var before = GC.GetAllocatedBytesForCurrentThread();
            int empty = 0;
            for (int i = 0; i < reports.Length; i++)
            {
                var report = reports[i] = new FileReport { Area = Protection.Credentials };
                if (report.Owner == "" && report.InstallDigest == "" && report.Pins == null && report.Ranges == null)
                    empty++;
            }
            long bytes = (GC.GetAllocatedBytesForCurrentThread() - before) / reports.Length;
            Check.True(empty == reports.Length && package.Owner == "npm/demo@1" && package.InstallDigest == "script",
                "Não compartilhar dados de instalação entre arquivos do índice");
            Check.True(bytes <= 104, "Não reservar campos de pacote em cada fonte. Bytes por relatório " + bytes);
            GC.KeepAlive(reports);
        }

        private static void OrdinaryAssignments()
        {
            const string source = "const item = { positionX: 123, value: 'texto da aplicação' };\n";
            var scan = new FileScan();
            CredentialSignals.Read(source, scan);
            long start = GC.GetAllocatedBytesForCurrentThread();
            for (int i = 0; i < 1000; i++) CredentialSignals.Read(source, scan);
            long bytes = GC.GetAllocatedBytesForCurrentThread() - start;
            Check.True(bytes < 8192 && scan.Report.Findings.Count == 0,
                "Descartar atribuições comuns sem criar coleções de correspondências. Bytes " + bytes);

            foreach (string name in new[] { "AWS_SECRET_ACCESS_KEY", "api-key", "CLIENT_SECRET", "secret",
                "DeviceToken", "access_token", "APIBRASIL_BEARER_TOKEN", "password", "PASSWD", "Authorization" })
            {
                string text = source + "'" + name + "' \t => 'SinalPrivado94vYU3'";
                var report = FileAnalyzer.Analyze("app.ts", text);
                Check.True(report.Findings.Any(f => f.Area == Protection.Credentials),
                    "Reconhecer a atribuição sensível após as comuns em " + name);
            }
        }

        private static void ReadSource(string root)
        {
            var index = new FolderIndex(root);
            string path = Path.Combine(root, "app.js");
            string source = "// " + new string('x', 3072) + "\nconst n = 1;";
            File.WriteAllText(path, source);
            var input = new FileAnalyzer.Classification(path);
            using (var file = File.OpenRead(path))
            {
                index.ReadOpened(path, file, input);
                long start = GC.GetAllocatedBytesForCurrentThread();
                for (int i = 0; i < 32; i++)
                {
                    file.Position = 0;
                    index.ReadOpened(path, file, input);
                }
                long bytes = (GC.GetAllocatedBytesForCurrentThread() - start) / 32;
                Check.True(bytes < 12 * 1024 && index.Files[path].CredentialsChecked,
                    "Reutilizar o espaço de leitura de fontes pequenas. Bytes por leitura " + bytes);
            }
            foreach (var encoding in new Encoding[] { Encoding.UTF8, Encoding.Unicode, Encoding.BigEndianUnicode,
                Encoding.UTF32, new UTF32Encoding(true, true), new UTF8Encoding(false) })
            {
                File.WriteAllText(path, "// ação\npassword = 'SinalPrivado94vYU3'", encoding);
                index.Update(new[] { path }, CancellationToken.None);
                Check.Equal(1, index.Files[path].Findings.Count, "Preservar a detecção com " + encoding.WebName);
            }
            File.WriteAllText(path, "x");
            index.Update(new[] { path }, CancellationToken.None);
            Check.Equal(0, index.Files[path].Findings.Count, "Não reutilizar sobras do texto anterior");
        }

        private static void CacheSources(string root)
        {
            string path = Path.Combine(root, "cache.js");
            var input = new FileAnalyzer.Classification(path);
            string source = new string('x', 4096);
            bool reused;
            using (var cache = AnalysisCache.Open(root, root, null))
            {
                cache.Analyze(path, source, false, input, out reused);
                cache.Finish();
            }
            using (var reopened = AnalysisCache.Open(root, root, null))
            {
                var first = reopened.Analyze(path, source, false, input, out reused);
                Check.True(reused && first.CredentialsChecked && first.Digest == "", "Restituir a cobertura sem expor o resumo");
                long start = GC.GetAllocatedBytesForCurrentThread();
                for (int i = 0; i < 64; i++) reopened.Analyze(path, source, false, input, out reused);
                long bytes = (GC.GetAllocatedBytesForCurrentThread() - start) / 64;
                Check.True(reused && bytes < 4096, "Evitar cópia UTF-8 e serializações por acerto de cache. Bytes " + bytes);
            }
        }

        private static void CacheLargeManifest(string root)
        {
            string path = Path.Combine(root, "requirements.txt");
            string source = "#" + String.Concat(Enumerable.Repeat("ação🚀", 20000)) + "\nsample==1.0";
            var input = new FileAnalyzer.Classification(path);
            string digest = FileAnalyzer.Fingerprint(source);
            bool reused;
            using (var cache = AnalysisCache.Open(root, root, null))
            {
                cache.Analyze(path, source, false, input, out reused);
                cache.Finish();
            }
            using (var reopened = AnalysisCache.Open(root, root, null))
            {
                long start = GC.GetAllocatedBytesForCurrentThread();
                var report = reopened.Analyze(path, source, false, input, out reused);
                long bytes = GC.GetAllocatedBytesForCurrentThread() - start;
                Check.True(reused && digest == report.Digest && report.Packages.Single().Version == "1.0",
                    "Preservar a impressão do manifesto com caracteres multibyte entre blocos");
                Check.True(bytes < 64 * 1024, "Não duplicar o manifesto inteiro para consultar o cache. Bytes " + bytes);
            }
        }

        private static void ReconcileCache(string root)
        {
            var input = new FileAnalyzer.Classification("app.js");
            var paths = Enumerable.Range(0, 1000).Select(i => Path.Combine(root, i + ".js")).ToArray();
            bool reused;
            using (var cache = AnalysisCache.Open(root, root, null))
            {
                foreach (string path in paths) cache.Analyze(path, "x", false, input, out reused);
                long start = GC.GetAllocatedBytesForCurrentThread();
                cache.Finish();
                long bytes = GC.GetAllocatedBytesForCurrentThread() - start;
                Check.True(bytes < 250 * 1024, "Evitar uma segunda cópia inteira do cache antes da proteção. Bytes " + bytes);
            }
            using (var cache = AnalysisCache.Open(root, root, null))
            {
                cache.Analyze(paths[0], "x", false, input, out reused);
                Check.True(reused, "Reaproveitar a entrada mantida");
                cache.Analyze(paths[1], "y", false, input, out reused);
                Check.True(!reused, "Reanalisar o novo conteúdo");
                cache.Finish();
            }
            using (var cache = AnalysisCache.Open(root, root, null))
            {
                cache.Analyze(paths[1], "y", false, input, out reused);
                Check.True(reused, "Reaproveitar o conteúdo da última leitura");
                cache.Analyze(paths[1], "x", false, input, out reused);
                Check.True(!reused, "Descartar a versão substituída");
                cache.Analyze(paths[2], "x", false, input, out reused);
                Check.True(!reused, "Descartar o arquivo removido");
            }
        }
    }
}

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
                ManualCacheAndParallelOrder(root.CreateSubdirectory("projects"), root.CreateSubdirectory("storage"));
                RecheckCertificates(root.CreateSubdirectory("certs"), root.CreateSubdirectory("cert-data"));
            }
            finally { root.Delete(true); }
        }

        private static void RecheckCertificates(DirectoryInfo folder, DirectoryInfo data)
        {
            string path = Path.Combine(folder.FullName, "public.der");
            int reads = 0, reused = 0;
            var scan = new Inspection(new Settings { Folder = folder.FullName }, new SettingsStore(data.FullName), null,
                (kind, name, detail) => {
                    if (kind == "Leitura" && name == "public.der") reads++;
                    if (detail.Contains("reaproveitada")) reused++;
                });
            scan.EnableCache();
            using (var key = System.Security.Cryptography.RSA.Create())
            {
                key.KeySize = 2048;
                var request = new System.Security.Cryptography.X509Certificates.CertificateRequest("CN=fixture.invalid",
                    key, System.Security.Cryptography.HashAlgorithmName.SHA256, System.Security.Cryptography.RSASignaturePadding.Pkcs1);
                var now = DateTimeOffset.UtcNow;
                using (var valid = request.CreateSelfSigned(now.AddDays(-1), now.AddDays(90)))
                    File.WriteAllBytes(path, valid.RawData);
                Check.Equal(0, scan.Run(null, CancellationToken.None).Result.Incomplete, "Ler DER como certificado público");
                scan.Run(null, CancellationToken.None);
                Check.True(reads == 2 && reused == 0, "A validade precisa ser calculada novamente com o cache quente");
                using (var expired = request.CreateSelfSigned(now.AddDays(-90), now.AddDays(-1)))
                    File.WriteAllBytes(path, expired.RawData);
                var result = scan.Run(new string[0], CancellationToken.None).Result;
                Check.True(reads == 3 && result.Alerts.Any(a => a.Issue.Title.Contains("vencido")),
                    "Reavaliar a validade na leitura incremental mesmo sem um evento do Windows");
            }
        }

        private static void ManualCacheAndParallelOrder(DirectoryInfo folder, DirectoryInfo data)
        {
            for (int i = 0; i < 32; i++)
            {
                var app = folder.CreateSubdirectory("project-" + i);
                File.WriteAllText(Path.Combine(app.FullName, "package.json"),
                    @"{""dependencies"":{""sample"":""^1.2.0""},""scripts"":{""install"":""node ./start.js""}}");
                File.WriteAllText(Path.Combine(app.FullName, "package-lock.json"),
                    @"{""packages"":{""node_modules/sample"":{""version"":""1.3.0""}}}");
                File.WriteAllText(Path.Combine(app.FullName, "start.js"), "eval(atob(input))");
            }
            var store = new SettingsStore(data.FullName);
            var settings = new Settings { Folder = folder.FullName, Parallelism = 1 };
            var first = new Inspection(settings, store, null);
            first.EnableCache();
            var baseline = first.Run(null, CancellationToken.None).Result;
            int hits = 0;
            settings.Parallelism = 4;
            var concurrent = new Inspection(settings, store, null, (kind, path, detail) => {
                if (detail.Contains("reaproveitada")) hits++;
            });
            concurrent.EnableCache();
            var batches = new System.Collections.Generic.List<ScanResult>();
            concurrent.RunBatches(CancellationToken.None, snapshot => batches.Add(snapshot.Result), 5);
            Check.True(hits >= 64, "Reutilizar manifestos e locks do monitor durante a varredura por lotes");
            Check.True(baseline.FileCount == batches.Sum(batch => batch.FileCount) &&
                baseline.Unresolved == 0 && batches.All(batch => batch.Unresolved == 0) &&
                baseline.Alerts.Count == 32 && baseline.Alerts.Select(a => a.Identity).OrderBy(a => a)
                    .SequenceEqual(batches.SelectMany(batch => batch.Alerts).Select(a => a.Identity).OrderBy(a => a)),
                "Preservar scripts, alertas e versões entre os dois modos de leitura");
            var parallel = concurrent.Run(null, CancellationToken.None).Result;
            Check.True(baseline.Alerts.Select(a => a.Identity).SequenceEqual(parallel.Alerts.Select(a => a.Identity)) &&
                baseline.Packages.Select(p => p.Key).SequenceEqual(parallel.Packages.Select(p => p.Key)),
                "Consolidar resultados na mesma ordem com um ou vários leitores");
            settings.ExcludedFolders = new[] { Path.Combine(folder.FullName, "project-1") };
            var changed = new Inspection(settings, store, null, (kind, path, detail) => {
                if (detail.Contains("reaproveitada")) hits++;
            });
            hits = 0;
            changed.EnableCache();
            changed.Run(null, CancellationToken.None);
            Check.Equal(0, hits, "Uma mudança de escopo invalida a leitura anterior");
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

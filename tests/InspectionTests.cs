using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;

namespace DevShield
{
    internal static class InspectionTests
    {
        public static void Run()
        {
            var root = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "shield-run-" + Guid.NewGuid().ToString("N")));
            try
            {
                File.WriteAllText(Path.Combine(root.FullName, "requirements.txt"), "example==1.2.3");
                File.WriteAllText(Path.Combine(root.FullName, "package.json"), "{\"homepage\":\"https://unit.invalid/path\"}");
                var store = new SettingsStore(root.FullName);
                File.WriteAllText(store.ListPath, "https://unit.invalid/path");
                File.SetLastWriteTimeUtc(store.ListPath, DateTime.UtcNow.AddDays(-3));
                var settings = new Settings { Folder = root.FullName };
                int calls = 0;
                var scan = new Inspection(settings, store, (items,token) => {
                    calls++;
                    throw new InvalidDataException("SECRET");
                });
                var local = scan.Run(null, CancellationToken.None);
                Check.Equal(0, calls, "Modo local não chama OSV");
                Check.Equal(1, local.Result.Alerts.Count, "Comparar com URLhaus sem rede");
                Check.True(local.UrlStatus.Contains("desatualizada"), "Exibir idade da lista");
                settings.Osv = true;
                var partial = scan.Run(null, CancellationToken.None);
                Check.Equal(1, calls, "Consulta somente com permissão");
                Check.True(partial.OsvStatus.Contains("indisponível") && !partial.OsvStatus.Contains("SECRET"),
                    "Erro de consulta seguro");
                Check.Equal(1, partial.Result.Alerts.Count, "Falha de rede preserva alerta local");
                var notices = new AlertChanges();
                Check.Equal(1, notices.Update(local.Result), "Avisar sobre nova ocorrência");
                Check.Equal(0, notices.Update(partial.Result), "Não repetir alerta");
                File.Delete(Path.Combine(root.FullName, "package.json"));
                var next = scan.Run(null, CancellationToken.None);
                Check.Equal(0, notices.Update(next.Result), "Reconciliar alterações após pausa");
                Check.Equal(1, notices.Update(local.Result), "Avisar novamente após reaparecer");
                bool online = true;
                var retry = new Inspection(settings, store, (items,token) => {
                    if (!online) throw new InvalidDataException();
                    var known = new Dictionary<string,string[]>();
                    foreach (var item in items) known[item.Key] = new[] {"MAL-2026-10"};
                    return known;
                });
                Check.Equal(1, retry.Run(null, CancellationToken.None).Result.Alerts.Count, "Alerta confirmado pelo OSV");
                online = false;
                var stale = retry.Run(null, CancellationToken.None, preview =>
                    Check.Equal(0, preview.Result.Alerts.Count, "Não atribuir à prévia local uma confirmação do OSV anterior"));
                Check.Equal(1, stale.Result.Alerts.Count, "Preservar avisos conhecidos durante falha");
                Check.True(stale.OsvStatus.Contains("anterior"), "Sinalizar dados antigos");
                Check.True(stale.UsingPrevious, "Marcar dados anteriores também para exportação");
                Check.True(ActivityEntry.FromAlert(stale.Result.Alerts[0], true).Detail.Contains("anterior"),
                    "O alerta copiado precisa identificar o uso do cache");
                var notified = new AlertChanges();
                notified.Update(stale.Result);
                notified.Update(new ScanResult(), null, true);
                Check.Equal(0, notified.Update(stale.Result), "A prévia não reativa alertas do OSV já notificados");
                File.Delete(Path.Combine(root.FullName, "requirements.txt"));
                Check.Equal(0, retry.Run(null, CancellationToken.None).Result.Alerts.Count, "Remover alerta de pacote ausente");
                VerifyResolvedLinks(root.FullName);
                RevalidateLists(root.CreateSubdirectory("lists").FullName);
                ReuseUnchangedList(root.CreateSubdirectory("large-list").FullName);
                RejectLinkedList(root.CreateSubdirectory("links").FullName);
            }
            finally { root.Delete(true); }
        }

        // A importação pode preservar o horário e o tamanho da lista anterior.
        private static void RevalidateLists(string folder)
        {
            var store = new SettingsStore(folder);
            var scan = new Inspection(new Settings { Folder = folder }, store, null);
            File.WriteAllText(Path.Combine(folder, "package.json"), @"{""homepage"":""https://unit.invalid/new""}");
            File.WriteAllText(store.ListPath, "https://unit.invalid/old");
            DateTime time = File.GetLastWriteTimeUtc(store.ListPath);
            Check.Equal(0, scan.Run(null, CancellationToken.None).Result.ExitCode, "A lista anterior não contém a URL");
            File.WriteAllText(store.ListPath, "https://unit.invalid/new");
            File.SetLastWriteTimeUtc(store.ListPath, time);
            var changed = scan.Run(null, CancellationToken.None).Result;
            Check.True(changed.ExitCode == 1 && changed.Alerts[0].Issue.Title.Contains("URLhaus"),
                "Uma lista substituída sem mudar a data deve bloquear a instalação");
            File.WriteAllText(store.ListPath, new string('x', "https://unit.invalid/new".Length));
            File.SetLastWriteTimeUtc(store.ListPath, time);
            var broken = scan.Run(null, CancellationToken.None).Result;
            Check.True(broken.SourceFailed && broken.Alerts.Count == 0 && broken.ExitCode == 2,
                "Uma lista inválida não pode manter o resultado anterior");
        }

        // Uma renovação pode publicar os mesmos endereços com data nova.
        private static void ReuseUnchangedList(string folder)
        {
            var store = new SettingsStore(folder);
            var feeds = new LocalFeeds(store, (kind, detail) => { });
            using (var writer = File.CreateText(store.ListPath))
                for (int i = 0; i < 2500; i++) writer.WriteLine("https://unit.invalid/" + i);
            feeds.Refresh(true, CancellationToken.None);
            File.SetLastWriteTimeUtc(store.ListPath, DateTime.UtcNow.AddDays(-3));
            long start = GC.GetAllocatedBytesForCurrentThread();
            string status = feeds.Refresh(true, CancellationToken.None);
            long bytes = GC.GetAllocatedBytesForCurrentThread() - start;
            Check.True(status.Contains("desatualizada") && feeds.Match("https://unit.invalid/2499") == FeedSource.URLhaus,
                "Manter os endereços e atualizar a idade da lista");
            Check.True(bytes < 256 * 1024, "Evitar reconstruir uma lista sem alterações. Bytes alocados " + bytes);
            feeds.Invalidate();
            start = GC.GetAllocatedBytesForCurrentThread();
            feeds.Refresh(false, CancellationToken.None);
            bytes = GC.GetAllocatedBytesForCurrentThread() - start;
            Check.True(bytes < 256 * 1024, "Revalidar as outras listas sem refazer os índices. Bytes alocados " + bytes);
        }

        private static void RejectLinkedList(string folder)
        {
            var store = new SettingsStore(folder);
            var feeds = new LocalFeeds(store, (kind, detail) => { });
            const string url = "https://unit.invalid/list";
            File.WriteAllText(store.ListPath, url);
            feeds.Refresh(true, CancellationToken.None);
            Check.Equal(FeedSource.URLhaus, feeds.Match(url), "Carregar a lista antes do vínculo");
            if (!CreateHardLinkW(Path.Combine(folder, "copy.txt"), store.ListPath, IntPtr.Zero))
            {
                int error = Marshal.GetLastWin32Error();
                if (error == 1 || error == 5 || error == 50 || error == 1314) return;
                throw new IOException("Erro ao criar hardlink de teste " + error);
            }
            feeds.Refresh(false, CancellationToken.None);
            Check.True(feeds.Failed && feeds.Match(url) == FeedSource.None,
                "Recusar uma lista com hardlink mesmo na verificação incremental");
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern bool CreateHardLinkW(string link, string existing, IntPtr security);

        private static void VerifyResolvedLinks(string folder)
        {
            var index = new FolderIndex(folder);
            var path = Path.Combine(folder, "package-lock.json");
            var template = @"{""packages"":{
                ""node_modules/pkg-a"":{""version"":""1.2.3"",""resolved"":""https://unit.invalid/one?key=hidden""},
                ""node_modules/pkg-b"":{""version"":""4.5.6"",""resolved"":""https://unit.invalid/two""}}}";
            index.Files[path] = FileAnalyzer.Analyze(path, template);
            var before = ScanResult.Create(index, u => FeedSource.URLhaus, null);
            Check.Equal(2, before.Alerts.Count, "Distinguir links de pacotes diferentes no mesmo lockfile");
            Check.True(before.Alerts.Exists(a => a.Issue.Package.Contains("pkg-a@1.2.3")), "Mostrar o pacote afetado");
            Check.True(!before.Alerts.Exists(a => a.Identity.Contains("hidden")), "Omitir parâmetros na identidade");
            var notices = new AlertChanges();
            notices.Update(before);
            index.Files[path] = FileAnalyzer.Analyze(path, template.Replace("hidden", "changed"));
            Check.Equal(1, notices.Update(ScanResult.Create(index, u => FeedSource.URLhaus, null)), "Avisar se o link detectado mudar");
        }
    }
}

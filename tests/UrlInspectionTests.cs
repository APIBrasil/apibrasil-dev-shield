using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;

namespace DevShield
{
    internal static class UrlInspectionTests
    {
        private const string Address = "https://unit.invalid/Path?key=hidden";

        public static void Run()
        {
            var root = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "shield-urls-" + Guid.NewGuid().ToString("N")));
            try
            {
                CheckOrigins(root.CreateSubdirectory("sources").FullName);
                CheckPartialCoverage(root.CreateSubdirectory("partial").FullName);
                CheckRefresh(root.CreateSubdirectory("refresh").FullName);
                CheckLiteralAddress(root.CreateSubdirectory("literal").FullName);
            }
            finally { root.Delete(true); }
        }

        // Um link compartilhado por vários pacotes precisa apontar cada responsável uma única vez.
        private static void CheckOrigins(string folder)
        {
            var store = new SettingsStore(folder);
            var settings = new Settings { Folder = folder };
            File.WriteAllText(Path.Combine(folder, "package-lock.json"), @"{""packages"":{
                ""node_modules/pkg-a"":{""version"":""1.2.3"",""resolved"":""https://unit.invalid/Path?key=hidden""},
                ""node_modules/pkg-b"":{""version"":""4.5.6"",""resolved"":""https://unit.invalid/Path?key=hidden""}}}");
            File.WriteAllText(Path.Combine(folder, "package.json"), "{\"homepage\":\"" + Address + "\"}");
            var log = new List<string>();
            var scan = new Inspection(settings, store, null, (kind, path, detail) => log.Add(kind + " " + path + " " + detail));
            var empty = scan.Run(null, CancellationToken.None);
            Check.Equal(0, empty.Result.ExitCode, "Listas opcionais ausentes não reduzem a cobertura");
            File.WriteAllText(Path.Combine(folder, "phishunt.txt"), Address);
            var notices = new AlertChanges();
            Check.Equal(3, notices.Update(scan.Run(new string[0], CancellationToken.None).Result),
                "Notificar a primeira ocorrência em cada arquivo e pacote");
            var tweet = Path.Combine(folder, "tweetfeed.txt");
            File.WriteAllText(tweet, Address);
            File.SetLastWriteTimeUtc(tweet, DateTime.UtcNow.AddHours(-25));
            log.Clear();
            var review = scan.RunTracked(new string[0], CancellationToken.None);
            Check.Equal(3, review.Result.Alerts.Count, "Consolidar duas fontes por arquivo e proprietário");
            Check.Equal(0, notices.Update(review.Result), "Acrescentar uma fonte sem repetir a notificação de revisão");
            Check.Equal(1, Preflight.Run(folder, store), "Respeitar a regra da pré-instalação para alertas de revisão");
            Check.True(review.Result.Alerts.All(a => a.Issue.Level == "Revisar" &&
                a.Issue.Title.Contains("Phishunt") && a.Issue.Title.Contains("TweetFeed") &&
                !a.Issue.Title.Contains("URLhaus")), "Duas fontes comunitárias juntas ainda exigem revisão");
            Check.True(review.Result.Alerts.Any(a => a.Issue.Package == "npm/pkg-a@1.2.3") &&
                review.Result.Alerts.Any(a => a.Issue.Package == "npm/pkg-b@4.5.6"), "Identificar ambos os pacotes");
            Check.True(review.UrlStatus.Contains("Phishunt 1") && review.UrlStatus.Contains("TweetFeed 1")
                && review.UrlStatus.Contains("desatualizada"), "Indicar o tamanho e a idade das listas locais");
            Check.True(log.Any(e => e.StartsWith("Phishunt ")) && log.Any(e => e.StartsWith("TweetFeed ")),
                "Registrar as comparações de cada fonte");
            File.WriteAllText(store.ListPath, Address);
            var blocked = scan.RunTracked(new string[0], CancellationToken.None);
            Check.Equal(3, blocked.Result.Alerts.Count, "URLhaus não duplica alertas das outras listas");
            Check.Equal(3, notices.Update(blocked.Result), "Avisar quando o nível passar a crítico");
            Check.True(blocked.Result.Alerts.All(a => a.Issue.Level == "Crítico" && a.Issue.Title.Contains("URLhaus")
                && a.Issue.Title.Contains("Phishunt") && a.Issue.Title.Contains("TweetFeed")),
                "Manter o nível crítico e todas as origens na pré-instalação");
            Check.True(blocked.History.Alerts.Length == 3 && blocked.History.Alerts.All(a =>
                a.Detail.Contains("URLhaus") && a.Detail.Contains("Phishunt") && a.Detail.Contains("TweetFeed")),
                "Preservar as origens no histórico");
            var visible = log.Concat(blocked.History.Alerts.Select(a => a.ToString()))
                .Concat(blocked.Result.Alerts.Select(a => a.Identity)).Concat(new[] { blocked.UrlStatus });
            Check.True(!visible.Any(s => s.Contains("unit.invalid") || s.Contains("hidden")),
                "Não revelar o endereço em logs, histórico, status ou alertas");
        }

        // Em campos JSON, apóstrofo e parêntese podem fazer parte do caminho ou da consulta.
        private static void CheckLiteralAddress(string folder)
        {
            var store = new SettingsStore(folder);
            File.WriteAllText(Path.Combine(folder, "package-lock.json"), @"{""packages"":{
                ""node_modules/pkg-a"":{""version"":""1.2.3"",""resolved"":""https://unit.invalid/a?x=ok)""},
                ""node_modules/pkg-b"":{""version"":""4.5.6"",""resolved"":""https://unit.invalid/b'c""}}}");
            File.WriteAllText(Path.Combine(folder, "phishunt.txt"), "https://unit.invalid/a?x=ok\nhttps://unit.invalid/b");
            File.WriteAllText(Path.Combine(folder, "tweetfeed.txt"), "https://unit.invalid/a?x=ok)\nhttps://unit.invalid/b'c");
            var scan = new Inspection(new Settings { Folder = folder }, store, null);
            var result = scan.Run(null, CancellationToken.None).Result;
            Check.True(result.Alerts.Count == 2 && result.Alerts.All(a => a.Issue.Title.Contains("TweetFeed")
                && !a.Issue.Title.Contains("Phishunt")), "Comparar o valor inteiro de resolved, sem aceitar um prefixo");
            Check.True(result.Alerts.Any(a => a.Issue.Package == "npm/pkg-a@1.2.3") &&
                result.Alerts.Any(a => a.Issue.Package == "npm/pkg-b@4.5.6"), "Manter o pacote de cada URL literal");
        }

        // Uma fonte quebrada precisa manter o código de cobertura parcial mesmo após a consulta ao OSV.
        private static void CheckPartialCoverage(string folder)
        {
            var store = new SettingsStore(folder);
            File.WriteAllText(Path.Combine(folder, "package.json"), "{\"homepage\":\"" + Address + "\"}");
            File.WriteAllText(Path.Combine(folder, "requirements.txt"), "example==1.2.3");
            File.WriteAllText(Path.Combine(folder, "phishunt.txt"), "inválida");
            File.WriteAllText(Path.Combine(folder, "tweetfeed.txt"), Address);
            var settings = new Settings { Folder = folder, Osv = true };
            var scan = new Inspection(settings, store, (packages, token) => new Dictionary<string,string[]>());
            var partial = scan.Run(null, CancellationToken.None);
            Check.True(partial.Result.SourceFailed && partial.Result.ExitCode == 2,
                "Lista existente inválida impede a liberação pela CLI");
            Check.True(partial.Result.Alerts.Count == 1 && partial.Result.Alerts[0].Issue.Title.Contains("TweetFeed")
                && partial.Result.Alerts[0].Issue.Level == "Revisar", "Comparar com TweetFeed apesar da falha no Phishunt");
            Check.True(partial.UrlStatus.Contains("Phishunt indisponível"), "Identificar a lista com falha");
            File.WriteAllText(Path.Combine(folder, "phishunt.txt"), Address.Replace("Path", "path"));
            var recovered = scan.Run(new string[0], CancellationToken.None);
            Check.True(!recovered.Result.SourceFailed && !recovered.Result.Alerts.Single().Issue.Title.Contains("Phishunt"),
                "Uma lista corrigida volta a contar sem confundir maiúsculas e minúsculas");
        }

        // A troca atômica pode preservar a data do arquivo anterior.
        private static void CheckRefresh(string folder)
        {
            var store = new SettingsStore(folder);
            var path = Path.Combine(folder, "phishunt.txt");
            File.WriteAllText(Path.Combine(folder, "package.json"), "{\"homepage\":\"" + Address + "\"}");
            File.WriteAllText(path, Address);
            var scan = new Inspection(new Settings { Folder = folder }, store, null);
            var first = scan.Run(null, CancellationToken.None);
            Check.True(first.Result.Alerts.Count == 1 && first.Result.Alerts[0].Issue.Level == "Revisar",
                "Phishunt isolado indica revisão");
            using (File.Open(path, FileMode.Open, FileAccess.Read, FileShare.None))
                Check.Equal(1, scan.Run(new string[0], CancellationToken.None).Result.Alerts.Count,
                    "Reutilizar a lista durante uma leitura incremental sem alteração de data");
            var changed = DateTime.UtcNow.AddHours(-2);
            File.WriteAllText(path, Address.Replace("hidden", "public"));
            File.SetLastWriteTimeUtc(path, changed);
            Check.Equal(0, scan.Run(new string[0], CancellationToken.None).Result.Alerts.Count,
                "Recarregar uma lista modificada e comparar também os parâmetros");
            File.WriteAllText(path, Address);
            File.SetLastWriteTimeUtc(path, changed);
            scan.InvalidateList();
            Check.Equal(1, scan.Run(new string[0], CancellationToken.None).Result.Alerts.Count,
                "Reavaliar a lista atualizada mesmo com data idêntica");
            File.Delete(path);
            var removed = scan.Run(new string[0], CancellationToken.None);
            Check.True(removed.Result.ExitCode == 0 && removed.Result.Alerts.Count == 0,
                "Descartar o cache quando uma lista opcional é removida");
        }
    }
}

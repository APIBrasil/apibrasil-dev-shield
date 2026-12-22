using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;

namespace DevShield
{
    internal static class PublicFeedTests
    {
        public static void Run()
        {
            var root = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "shield-feeds-" + Guid.NewGuid()));
            try
            {
                var store = new SettingsStore(root.CreateSubdirectory("data").FullName);
                var project = root.CreateSubdirectory("app").FullName;
                CheckPackages(project, store);
                CheckPhishing(project, store);
            }
            finally { root.Delete(true); }
        }

        // Os catálogos precisam bloquear a pré-instalação mesmo sem rede ou se a consulta ao OSV falhar.
        private static void CheckPackages(string project, SettingsStore store)
        {
            string npm = Path.Combine(store.DataDirectory, "datadog-npm.json");
            string python = Path.Combine(store.DataDirectory, "datadog-pypi.json");
            File.WriteAllText(Path.Combine(project, "package.json"),
                @"{""dependencies"":{""@demo/tool"":""1.2.3"",""other"":""2.0.0"",""python-lib"":""3.0.0""}}");
            File.WriteAllText(Path.Combine(project, "requirements.txt"), "python_lib==3.0.0\nother==1.0.0");
            File.WriteAllText(npm, @"{""@demo/tool"":[""1.2.3""],""other"":[""1.0.0""]}");
            File.WriteAllText(python, @"{""Python.Lib"":null}");
            var settings = new Settings { Folder = project };
            var log = new List<string>();
            var worker = new Inspection(settings, store, (packages, token) => {
                throw new InvalidOperationException("Não consultar pacotes quando o OSV estiver desligado");
            }, (kind, path, detail) => log.Add(kind + " " + detail));
            var result = worker.RunTracked(null, CancellationToken.None);
            Check.Equal(2, result.Result.Alerts.Count, "Cruzar os manifestos locais por ecossistema, nome e versão");
            Check.True(result.Result.Alerts.All(a => a.Issue.Level == "Crítico" && a.Issue.Detail.Contains("Datadog") &&
                !a.FromOsv && a.Fix == null && a.MalwareId == ""), "Uma lista local não pode se passar por um aviso MAL do OSV");
            Check.True(result.Result.Alerts.Any(a => a.Issue.Package == "npm/@demo/tool@1.2.3") &&
                result.Result.Alerts.Any(a => a.Issue.Package == "PyPI/python-lib@3.0.0"), "Respeitar nomes com escopo e aliases do PyPI");
            Check.True(result.History.Alerts.All(a => a.Detail.Contains("Datadog")) &&
                log.Any(s => s.Contains("Datadog npm")) && result.UrlStatus.Contains("Datadog PyPI 1"),
                "Mostrar origem e contagem dos pacotes no monitor e no histórico");
            Check.Equal(1, Preflight.Run(project, store), "Detectar o pacote na pré-instalação offline");

            settings.Osv = true;
            var notices = new AlertChanges();
            var overlap = new Inspection(settings, store, (packages, token) => new Dictionary<string, string[]> {
                { "npm/@demo/tool@1.2.3", new[] { "MAL-2026-517", "CVE-2026-1234" } }
            }).Run(null, CancellationToken.None, preview => {
                Check.Equal(2, notices.Update(preview.Result, preview: true), "Avisar antes da consulta ao OSV");
            });
            Check.Equal(3, overlap.Result.Alerts.Count, "Combinar o relato de malware e manter a CVE separada");
            Check.Equal(1, notices.Update(overlap.Result), "A confirmação do OSV não repete o alerta local, só a CVE é nova");
            var malware = overlap.Result.Alerts.Single(a => a.MalwareId == "MAL-2026-517");
            Check.True(malware.FromOsv && malware.Issue.Detail.Contains("Datadog"), "Preservar as duas fontes do alerta de malware");
            var offline = new Inspection(settings, store, (packages, token) => { throw new InvalidDataException(); })
                .Run(null, CancellationToken.None);
            Check.True(offline.Result.SourceFailed && offline.Result.Alerts.Count == 2, "Falha no OSV preserva a comparação local");

            settings.Osv = false;
            File.Delete(npm);
            File.WriteAllText(python, "{}");
            worker.InvalidateList();
            var broken = worker.Run(new string[0], CancellationToken.None);
            Check.True(broken.Result.ExitCode == 2 && broken.Result.Alerts.Count == 0 &&
                broken.UrlStatus.Contains("Datadog PyPI indisponível"), "Uma lista danificada invalida o cache e impede a liberação");
            File.Delete(python);
            Check.Equal(0, worker.Run(new string[0], CancellationToken.None).Result.ExitCode, "Remover listas desativa as comparações");
        }

        // Ignorar URLs incompatíveis da publicação sem criar correspondências por prefixo ou expor o caminho.
        private static void CheckPhishing(string project, SettingsStore store)
        {
            const string address = "https://exemplo.invalid/app?q=privado";
            File.WriteAllText(Path.Combine(project, "package.json"), "{\"homepage\":\"" + address +
                "\",\"bugs\":\"https://outro.invalid/inicio\"}");
            string list = Path.Combine(store.DataDirectory, "phishing-database.txt");
            File.WriteAllText(list, address + "\nhttps://outro.invalid/inicio|fim\n" + address);
            var scan = new Inspection(new Settings { Folder = project }, store, null);
            var result = scan.Run(null, CancellationToken.None);
            var issue = result.Result.Alerts.Single().Issue;
            Check.True(issue.Level == "Revisar" && issue.Title.Contains("Phishing.Database") &&
                !issue.Detail.Contains("privado") && result.UrlStatus.Contains("Phishing.Database 1"),
                "Conferir a URL literal do Phishing.Database e descartar a linha incompatível por inteiro");
            File.WriteAllText(store.ListPath, address);
            var merged = scan.Run(null, CancellationToken.None).Result.Alerts.Single().Issue;
            Check.True(merged.Level == "Crítico" && merged.Title.Contains("URLhaus") && merged.Title.Contains("Phishing.Database"),
                "Consolidar URL compartilhada e preservar a gravidade do URLhaus");
        }
    }
}

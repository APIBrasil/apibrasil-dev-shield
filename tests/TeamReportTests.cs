using System;
using System.IO;
using System.Linq;
using System.Text;

namespace DevShield
{
    internal static class TeamReportTests
    {
        public static void Run()
        {
            var root = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "shield-team-" + Guid.NewGuid())).FullName;
            try
            {
                ChecksExactNormalizedPackageKeys(Path.Combine(root, "policy.txt"));
                RejectsBrokenPolicies(Path.Combine(root, "invalid.txt"));
                SharesCountsOnly(root);
                ReadsPreviousReportFormat(root);
                RejectsInventedOrDamagedReports(root);
            }
            finally { Directory.Delete(root, true); }
        }

        // A equipe bloqueia versões exatas. Semelhança de nome não autoriza um bloqueio.
        private static void ChecksExactNormalizedPackageKeys(string path)
        {
            File.WriteAllText(path, "# aprovado pela equipe\nnpm/@scope/tool@1.2.3\nnpm/@scope/tool@1.2.3\n" +
                "PyPI/lib-py@1.0\nPackagist/acme/pkg@2.0.0\nNuGet/Example.Core@1.2.3\n" +
                "Go/example.org/lib/mod@1.0.0\ncrates.io/pkg@1.2.0\n", Encoding.UTF8);
            var scan = new ScanResult { Manifests = 1, Packages = new[] {
                new Package("npm", "@scope/tool", "1.2.3"),
                new Package("npm", "@scope/tool", "1.2.4"),
                new Package("PyPI", "lib-py", "1.0"),
                new Package("Packagist", "acme/pkg", "2.0.0"),
                new Package("NuGet", "Example.Core", "1.2.3"),
                new Package("Go", "example.org/lib/mod", "1.0.0"),
                new Package("crates.io", "pkg", "1.2.0")
            }};
            TeamReports.Apply("", scan);
            Check.Equal(0, scan.ExitCode, "Política opcional desativada");
            TeamReports.Apply(path, scan);
            Check.Equal(6, scan.Alerts.Count, "Uma ocorrência por chave proibida");
            Check.True(scan.Alerts.All(a => a.Issue.Area == Protection.Team && !a.Identity.Contains("aprovado")),
                "Alertas de equipe não repetem texto da política");
            Check.True(scan.Alerts.Any(a => a.Issue.Package == "npm/@scope/tool@1.2.3"), "Pacote npm com escopo");
            Check.True(!scan.Alerts.Any(a => a.Issue.Package.EndsWith("@1.2.4")), "Versão diferente passa");
            Check.Equal(1, scan.ExitCode, "Pacote proibido bloqueia a pré-instalação");
            Check.True(!scan.SourceFailed, "Política lida por inteiro");
        }

        private static void RejectsBrokenPolicies(string path)
        {
            foreach (string invalid in new[] { "", "# vazio", "npm/pkg@latest", "PyPI/a@*", "npm/pkg@1.2.3\nprivado",
                "desconhecido/nome@1.0.0", "npm/pkg@1.2.3\n#" + new string('x', 1024 * 1024) })
            {
                File.WriteAllText(path, invalid);
                ExpectPolicyFailure(path);
            }
            ExpectPolicyFailure(path + ".missing");
            ExpectPolicyFailure(@"\\server.invalid\privado.txt");
            ExpectPolicyFailure("privado.txt");
        }

        private static void ExpectPolicyFailure(string path)
        {
            var scan = new ScanResult { Manifests = 1, Packages = new[] { new Package("npm", "pkg", "1.2.3") } };
            TeamReports.Apply(path, scan);
            Check.True(scan.SourceFailed && scan.ExitCode == 2, "Política inválida deixa o resultado incompleto");
            var alert = scan.Alerts.Single();
            Check.True(alert.Issue.Area == Protection.Team && !alert.Identity.Contains("privado"),
                "Falha da política sem conteúdo livre");
        }

        // Um anexo compartilhável não deve expor caminhos, pacotes, conteúdo, credenciais ou máquina.
        private static void SharesCountsOnly(string root)
        {
            string first = Path.Combine(root, "privado-1.json");
            string second = Path.Combine(root, "privado-2.json");
            var scan = new ScanResult { FileCount = 2, Root = @"D:\privado",
                Packages = new[] { new Package("npm", "privado", "1.2.3") } };
            scan.Fingerprints["privado"] = "privado";
            scan.Alerts.Add(new Alert("privado", new Finding("Crítico", "privado", "privado", "privado", Protection.Composer)));
            scan.Alerts.Add(new Alert("privado", new Finding("Alto", "privado", "privado", "privado", Protection.Scripts)));
            TeamReports.Export(first, scan);
            string json = File.ReadAllText(first);
            Check.True(!json.Contains("privado") && !json.Contains("1.2.3"), "Excluir dados identificáveis");
            Check.True(!json.Contains("Binários") && !json.Contains("Ransomware"), "Exportar só áreas ativas");
            Check.True(json.Contains("\"data\"") && json.Contains("\"arquivos\":2"), "Data e total de arquivos");
            scan = new ScanResult { FileCount = 5 };
            scan.Alerts.Add(new Alert("privado", new Finding("Revisar", "privado", "", "", Protection.Ecosystems)));
            TeamReports.Export(second, scan);
            string totals = TeamReports.Summarize(new[] { first, second });
            Check.True(totals.Contains("2 relatórios") && totals.Contains("7 arquivos") && totals.Contains("3 alertas"),
                "Somar dados de arquivos separados");
            Check.True(totals.Contains("Dependências · 2") && totals.Contains("Scripts externos · 1"),
                "A mesma área de dependências reúne todos os ecossistemas");
            Check.True(totals.Contains("Crítico · 1") && totals.Contains("Alto · 1") && totals.Contains("Revisar · 1"),
                "Totais por gravidade");
            Check.True(!totals.Contains("privado"), "Não identificar origem nem pacote no painel");
            ExpectFailure(() => TeamReports.Export(first, scan));
            Check.Equal(json, File.ReadAllText(first), "Não sobrescrever exportações");
            ExpectFailure(() => TeamReports.Export("relativo.json", scan));
            ExpectFailure(() => TeamReports.Export(@"\\server.invalid\privado.json", scan));
            ExpectFailure(() => TeamReports.Export(first + ":privado", scan));
        }

        // Um relatório anterior conserva as gravidades originais sem reativar áreas ausentes.
        private static void ReadsPreviousReportFormat(string root)
        {
            string current = Path.Combine(root, "current.json");
            string previous = Path.Combine(root, "previous.json");
            TeamReports.Export(current, new ScanResult { FileCount = 1 });
            string json = File.ReadAllText(current).Replace("\"Alto\":0", "\"Alto\":3")
                .Replace("\"Docker\":0", "\"Docker\":1,\"Binários\":1,\"Ransomware\":1");
            File.WriteAllText(previous, json);
            string summary = TeamReports.Summarize(new[] { current, previous });
            Check.True(summary.Contains("3 alertas") && summary.Contains("Alto · 3") && summary.Contains("Docker · 1"),
                "Preservar totais do relatório original");
            Check.True(!summary.Contains("Binários") && !summary.Contains("Ransomware"), "Exibir apenas as áreas atuais");
            foreach (string malformed in new[] {
                json.Replace(",\"Binários\":1", ""), json.Replace("Ransomware", "privado"),
                json.Replace("\"Binários\":1", "\"Binários\":-1"), json.Replace("\"Alto\":3", "\"Alto\":2") })
            {
                File.WriteAllText(previous, malformed);
                ExpectFailure(() => TeamReports.Summarize(new[] { previous }));
            }
        }

        private static void RejectsInventedOrDamagedReports(string root)
        {
            string path = Path.Combine(root, "report.json");
            string bad = Path.Combine(root, "invalid.json");
            var scan = new ScanResult { FileCount = 5 };
            TeamReports.Export(path, scan);
            string json = File.ReadAllText(path);
            foreach (string malformed in new[] { "", "{", "{}", "<html>privado</html>", json + "privado",
                "{\"privado\":\"texto livre\"," + json.Substring(1),
                "{\"arquivos\":9," + json.Substring(1),
                json.Replace("\"arquivos\":5", "\"arquivos\":-1"),
                json.Replace("\"arquivos\":5", "\"arquivos\":\"5\""),
                json.Replace("\"Crítico\":0", "\"Crítico\":1"),
                json.Replace("\"data\":\"", "\"data\":\"privado"),
                new string('x', 65537) })
            {
                File.WriteAllText(bad, malformed);
                ExpectFailure(() => TeamReports.Summarize(new[] { path, bad }));
            }
            ExpectFailure(() => TeamReports.Summarize(new string[0]));
            ExpectFailure(() => TeamReports.Summarize(new[] { path, path }));
            ExpectFailure(() => TeamReports.Summarize(new[] { @"\\server.invalid\privado.json" }));
            ExpectFailure(() => TeamReports.Summarize(new[] { path + ":privado" }));
        }

        private static void ExpectFailure(Action action)
        {
            try { action(); }
            catch (InvalidDataException error)
            {
                Check.True(!error.Message.Contains("privado"), "Não repetir conteúdo nem caminho no erro");
                return;
            }
            throw new InvalidOperationException("Arquivo ou destino inválido aceito");
        }
    }
}

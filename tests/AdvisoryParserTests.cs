using System;
using System.IO;
using System.Linq;

namespace DevShield
{
    internal static class AdvisoryParserTests
    {
        private const string Ghsa = "GHSA-abcd-1234-efgh";
        private const string Pysec = "PYSEC-2026-12";
        private static readonly Package Npm = new Package("npm", "a-package", "1.0.2");

        public static void Run()
        {
            GitHubMetadata();
            OsvMetadata();
            SelectOsvRange();
            SelectGitHubRange();
            RejectAmbiguousFixes();
            ScoreFallbacks();
            ScorePublishedVectors();
            RejectMalformedVectors();
            WithdrawalsAndErrors();
        }

        // Mesmo com os vários identificadores e endereços do registro, só os IDs públicos válidos saem do leitor.
        private static void GitHubMetadata()
        {
            var info = AdvisoryParser.GitHub(@"{
                ""ghsa_id"":""GHSA-abcd-1234-efgh"", ""cve_id"":""CVE-2050-00000"",
                ""identifiers"":[{""type"":""GHSA"",""value"":""GHSA-ABCD-1234-EFGH""},
                    {""type"":""CVE"",""value"":""CVE-2025-12345""},{""type"":""CVE"",""value"":""CVE-2025-1""},
                    {""type"":""OTHER"",""value"":""CVE-2026-9000""}],
                ""summary"":""SQL injection private-text"", ""references"":[""https://private.invalid/CVE-2000-2222""],
                ""cwes"":[{""cwe_id"":""CWE-400""}], ""severity"":""high"", ""withdrawn_at"":null,
                ""cvss_severities"":{""cvss_v3"":{""score"":7.6},""cvss_v4"":{""score"":9.3}},
                ""vulnerabilities"":[{""package"":{""ecosystem"":""npm"",""name"":""a-package""},
                  ""first_patched_version"":""1.0.3"", ""vulnerable_version_range"":""<=1.0.2""}]}",
                Ghsa.ToUpperInvariant(), Npm);
            Check.Equal(Ghsa + ",CVE-2050-00000,CVE-2025-12345", String.Join(",", info.Ids),
                "Normalizar GHSA, deduplicar e restringir aliases declarados");
            Check.Equal("Negação de serviço", info.Category, "O CWE prevalece sobre o resumo");
            Check.Equal("HIGH", info.Severity, "Preservar a classificação publicada");
            Check.Equal<double?>(9.3, info.Score, "Usar CVSS v4 quando disponível");
            Check.Equal("1.0.3", info.Fixed, "Incluir a versão no limite superior fechado");
        }

        private static void OsvMetadata()
        {
            var info = AdvisoryParser.Osv(@"{
                ""id"":""PYSEC-2026-12"", ""aliases"":[""CVE-2026-7654"",""GHSA-ABCD-1234-EFGH"",
                    ""CVE-2026-7654"", ""GHSA-bad"", ""https://private.invalid/"",""PYSEC-2025-9""],
                ""related"":[""CVE-2026-4444""], ""database_specific"":{""severity"":""medium""},
                ""severity"":[{""type"":""CVSS_V3"",""score"":""8.7""}],
                ""summary"":""SQL injection in private-text https://private.invalid/""}", Pysec, Npm);
            Check.Equal(Pysec + ",CVE-2026-7654," + Ghsa, String.Join(",", info.Ids),
                "Não confundir avisos relacionados, URLs ou IDs inválidos com aliases");
            Check.Equal("Injeção SQL", info.Category, "Traduzir o tipo sem ecoar o texto remoto");
            Check.Equal("MODERATE", info.Severity, "Normalizar a severidade média");
            Check.Equal<double?>(8.7, info.Score, "Ler decimais do OSV com ponto");
            var alias = AdvisoryParser.Osv(@"{""id"":""GHSA-ABCD-1234-EFGH"",
                ""database_specific"":{""cwe_ids"":[""CWE-79""]}}", Ghsa, Npm);
            Check.Equal(Ghsa, alias.Ids.Single(), "Aceitar a diferença de caixa do GHSA no OSV");
            Check.True(alias.Category.Contains("XSS"), "Traduzir CWE do OSV");
            var url = AdvisoryParser.Osv(@"{""id"":""PYSEC-2026-12"",
                ""summary"":""See https://private.invalid/sql-injection""}", Pysec, Npm);
            Check.Equal("", url.Category, "Não deduzir a categoria pelo endereço de uma referência");
        }

        private static void SelectOsvRange()
        {
            const string json = @"{""id"":""PYSEC-2026-12"",""affected"":[
                {""package"":{""ecosystem"":""PyPI"",""name"":""My_Package""},
                 ""ranges"":[{""type"":""ECOSYSTEM"",""events"":[{""introduced"":""0""},{""fixed"":""1.0.2""},
                    {""introduced"":""3.0.0""},{""fixed"":""3.2.5""}]}]},
                {""package"":{""ecosystem"":""PyPI"",""name"":""unrelated""},
                 ""ranges"":[{""type"":""ECOSYSTEM"",""events"":[{""introduced"":""0""},{""fixed"":""9.9.9""}]}]}]}";
            foreach (var item in new[] { new[] {"0.9", "1.0.2"}, new[] {"1.0.2", ""}, new[] {"2.9", ""},
                new[] {"3.0", "3.2.5"}, new[] {"3.2.4", "3.2.5"}, new[] {"3.2.5", ""}, new[] {"3.2.4rc1", ""} })
                Check.Equal(item[1], AdvisoryParser.Osv(json, Pysec, new Package("PyPI", "my-package", item[0])).Fixed,
                    "Escolher somente a faixa numérica afetada do PyPI para " + item[0]);
            Check.Equal("", AdvisoryParser.Osv(json, Pysec, new Package("npm", "My_Package", "3.2.4")).Fixed,
                "Não recomendar a correção de outro ecossistema");
        }

        private static string GitHubRows(params string[] entries)
        {
            return "{\"ghsa_id\":\"" + Ghsa + "\",\"vulnerabilities\":[" + String.Join(",", entries) + "]}";
        }

        private static string Row(string range, string patch, string ecosystem = "npm", string name = "a-package")
        {
            return "{\"package\":{\"ecosystem\":\"" + ecosystem + "\",\"name\":\"" + name +
                "\"},\"vulnerable_version_range\":\"" + range + "\",\"first_patched_version\":\"" + patch + "\"}";
        }

        private static void SelectGitHubRange()
        {
            string rows = GitHubRows(Row(">= 2.0.0, < 2.1.0", "2.1.0"), Row(">= 1.0.2 < 1.0.10", "1.0.10"),
                Row("< 9.0.0", "9.0.0", "pip"), Row("< 7.0.0", "7.0.0", "npm", "another"));
            Check.Equal("1.0.10", AdvisoryParser.GitHub(rows, Ghsa, Npm).Fixed, "Comparar componentes numéricos e não texto");
            Check.Equal("2.1.0", AdvisoryParser.GitHub(rows, Ghsa, new Package("npm", "a-package", "2.0.1")).Fixed,
                "Outra linha para a segunda faixa de npm");
            Check.Equal("9.0.0", AdvisoryParser.GitHub(rows, Ghsa, new Package("PyPI", "a-package", "1.0.2")).Fixed,
                "Mapear o ecossistema pip para PyPI");
            var php = new Package("Packagist", "vendor/name", "1.2.3");
            Check.Equal("1.2.4", AdvisoryParser.GitHub(GitHubRows(Row("> 1.2, < 1.2.4", "1.2.4", "composer", php.Name)),
                Ghsa, php).Fixed, "Mapear o ecossistema composer para Packagist");
        }

        private static void RejectAmbiguousFixes()
        {
            var valid = Row("< 1.0.4", "1.0.4");
            foreach (var rows in new[] { GitHubRows(valid, Row("< 1.0.5", "1.0.5")),
                GitHubRows(valid, Row(">= 1.0.4, < 1.0.8", "1.0.8")), GitHubRows(Row("< 1.0.9", "1.0.4")),
                GitHubRows(Row("> 1.0.2", "2.0.0")), GitHubRows(Row("< 1.0.3", "private-text")),
                GitHubRows(Row("^1.0", "2.0")), GitHubRows(Row(">= 1.0.2, <= 1.0.3", "1.0.1")),
                GitHubRows(Row("< 2.0.0", "2")), GitHubRows(Row("< 2.0.0", "2.0.0.1")) })
                Check.Equal("", AdvisoryParser.GitHub(rows, Ghsa, Npm).Fixed, "Não sugerir versão ambígua ou também afetada");
            const string osv = @"{""id"":""PYSEC-2026-12"",""affected"":[{""package"":{""ecosystem"":""npm"",""name"":""a-package""},
                ""ranges"":[{""type"":""SEMVER"",""events"":[{""introduced"":""0""},{""fixed"":""1.0.5""}]}]}]}";
            Check.Equal("1.0.5", AdvisoryParser.Osv(osv, Pysec, Npm).Fixed, "Correção SEMVER explícita");
            foreach (var json in new[] { osv.Replace("fixed", "last_affected"), osv.Replace("SEMVER", "GIT"),
                osv.Replace("fixed", "limit"), osv.Replace("1.0.5", "1.0.5-rc.1"), osv.Replace("1.0.5", "https://private.invalid/"),
                osv.Replace("\"ranges\":", "\"versions\":[\"1.0.5\"],\"ranges\":") })
                Check.Equal("", AdvisoryParser.Osv(json, Pysec, Npm).Fixed, "Não inventar correção no OSV");
        }

        private static void ScoreFallbacks()
        {
            const string github = @"{""ghsa_id"":""GHSA-abcd-1234-efgh"",""cvss_severities"":{
                ""cvss_v4"":{""score"":19},""cvss_v3"":{""score"":7.1}},""cvss"":{""score"":6.5}}";
            Check.Equal<double?>(7.1, AdvisoryParser.GitHub(github, Ghsa, Npm).Score, "Recusar CVSS v4 acima de 10");
            Check.Equal<double?>(6.5, AdvisoryParser.GitHub(github.Replace("7.1", "-1"), Ghsa, Npm).Score,
                "Tentar CVSS legado sem uma nota recente válida");
            var osv = AdvisoryParser.Osv(@"{""id"":""PYSEC-2026-12"", ""database_specific"":{""severity"":""private-text""},
                ""severity"":[{""type"":""CVSS_V3"",""score"":""CVSS:3.1/AV:N""}],""summary"":""private-text""}", Pysec, Npm);
            Check.True(!osv.Score.HasValue && osv.Category == "" && osv.Severity == "",
                "Um vetor incompleto não gera nota e campos livres não vão ao painel");
        }

        private static double? Vector(string value, string type = "CVSS_V3")
        {
            var json = "{\"id\":\"PYSEC-2026-12\",\"severity\":[{\"type\":\"" + type + "\",\"score\":\"" + value + "\"}]}";
            return AdvisoryParser.Osv(json, Pysec, Npm).Score;
        }

        // Notas de referência da FIRST para escopos e níveis de privilégios distintos.
        private static void ScorePublishedVectors()
        {
            // https://www.first.org/cvss/v3.1/examples · exemplos 4, 5, 6 e 12
            Check.Equal<double?>(3.1, Vector("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N"), "CVE-2014-3566");
            Check.Equal<double?>(9.9, Vector("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H"), "CVE-2012-1516");
            Check.Equal<double?>(4.2, Vector("CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:U/C:L/I:L/A:L"), "CVE-2009-0783");
            Check.Equal<double?>(6.8, Vector("CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), "CVE-2014-2005");
            // https://www.first.org/cvss/v3.0/examples · exemplos 16 e 17
            Check.Equal<double?>(7.8, Vector("CVSS:3.0/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"), "CVE-2009-0658");
            Check.Equal<double?>(8.8, Vector("CVSS:3.0/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), "CVE-2011-1265");
            Check.Equal<double?>(9.9, Vector("CVSS:3.1/S:C/PR:L/AV:N/AC:L/UI:N/C:H/I:H/A:H/E:P/RL:O/CR:H/MS:U"),
                "A ordem e os ajustes temporais e ambientais não alteram a nota base");
            Check.Equal<double?>(0.0, Vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"), "Sem impacto");
            Check.Equal<double?>(10.0, Vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"), "Limitar a nota a dez");
        }

        private static void RejectMalformedVectors()
        {
            const string valid = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H";
            foreach (var value in new[] { valid + "/AV:N", valid + "/FAKE:N", valid + "/E:Z", valid + "/E:P/E:H",
                valid + "/", valid.Replace("AV:N", "AV:X"), valid.Replace("PR:L", "PR:LL"), valid.Replace("/S:C", ""),
                valid.Replace("3.1", "3.2"), valid.Replace("3.1", "4.0"), valid.Replace("CVSS:3.1/", "") })
                Check.True(!Vector(value).HasValue, "Não atribuir nota a um vetor inválido ou não suportado");
            Check.True(!Vector(valid, "CVSS_V4").HasValue, "A versão do vetor deve corresponder ao tipo informado");
        }

        private static void WithdrawalsAndErrors()
        {
            var withdrawn = GitHubRows(Row("< 1.0.5", "1.0.5")).Insert(1, "\"withdrawn_at\":\"2026-03-01T09:10:12Z\",");
            var record = AdvisoryParser.GitHub(withdrawn, Ghsa, Npm);
            Check.True(record.Withdrawn && record.Fixed == "", "Não recomendar a correção de um aviso retirado");
            Check.True(AdvisoryParser.Osv(@"{""id"":""PYSEC-2026-12"",""withdrawn"":""2026-03-01T09:10:12Z""}", Pysec, Npm)
                .Withdrawn, "Reconhecer retirada pelo OSV");
            foreach (var invalid in new Action[] {
                () => AdvisoryParser.GitHub("{\"ghsa_id\":\"GHSA-aaaa-bbbb-cccc\"}", Ghsa, Npm),
                () => AdvisoryParser.GitHub("[]", Ghsa, Npm),
                () => AdvisoryParser.GitHub("{\"ghsa_id\":\"private-text\"}", "private-text", Npm),
                () => AdvisoryParser.Osv("{\"id\":\"private-text\"", Pysec, Npm),
                () => AdvisoryParser.Osv("{\"id\":\"PYSEC-2026-13\"}", Pysec, Npm),
                () => AdvisoryParser.Osv("{\"id\":\"PYSEC-2026-12\",\"withdrawn\":\"12:00\"}", Pysec, Npm),
                () => AdvisoryParser.Osv("{\"id\":\"PYSEC-2026-12\",\"error\":\"private-text\"}", Pysec, Npm),
                () => AdvisoryParser.Osv("{\"id\":\"PYSEC-2026-12\",\"affected\":false}", Pysec, Npm) })
            {
                try { invalid(); }
                catch (InvalidDataException e)
                {
                    Check.True(!e.ToString().Contains("private-text"), "Não reproduzir dados da resposta na falha");
                    continue;
                }
                throw new InvalidOperationException("Documento trocado ou malformado foi aceito");
            }
        }
    }
}

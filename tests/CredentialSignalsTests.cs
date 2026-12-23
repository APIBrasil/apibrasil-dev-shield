using System;
using System.Linq;

namespace DevShield
{
    // Montar os valores sintéticos em memória evita alertas no próprio código dos testes.
    internal static class CredentialSignalsTests
    {
        private const string Fragment = "N4wK7qTf92mX5Ra8Ys";

        public static void Run()
        {
            IgnoreNamesAndReferences();
            IgnorePlaceholders();
            DetectServiceFormats();
            CheckGenericLiterals();
            KeepDistinctCredentialTypes();
            DetectQuotedAuthorizationHeaders();
            IgnoreEnvironmentReferencesAndExamples();
            DistinguishProviderReferencesFromLiterals();
            SkipRepeatedCodeReferences();
            SkipRepeatedLiterals();
            CheckJwtInSourceAndWorkflow();
            LocateLiteralsAndDistinguishConfidence();
            ReopenCredentialAfterReplacement();
            KeepPasswordAndGenericToken();
            LocatePrivateKeysAndGitCredentials();
        }

        private static void LocateLiteralsAndDistinguishConfidence()
        {
            var report = FileAnalyzer.Analyze("client.ts", "// exemplo\r\nconst token = process.env.API_TOKEN;\n" +
                "const password = '" + Fragment + "';\r// ghp_" + Fragment + Fragment);
            var known = report.Findings.Single(f => f.Title.Contains("GitHub"));
            var probable = report.Findings.Single(f => !f.Title.Contains("GitHub"));
            Check.True(known.Detail.Contains("Linha 4.") && known.Detail.Contains("Confiança alta"),
                "O formato do provedor indica alta confiança na linha exata");
            Check.True(probable.Detail.Contains("Linha 3.") && probable.Detail.Contains("Confiança média") &&
                probable.Level == known.Level && probable.Title.Contains("senha"),
                "Distinguir senha provável do formato conhecido sem baixar a gravidade");
            Check.True(FileAnalyzer.Analyze("client.ts", "// JWT\n" + JwtSignalsTests.Sample()).Findings.Single()
                .Detail.Contains("Linha 2."), "Localizar o JWT sem copiar o conteúdo para o relatório");
        }

        private static void ReopenCredentialAfterReplacement()
        {
            foreach (string path in new[] { "client.ts", ".github/workflows/task.yml" })
            {
                string line = "token: '" + Fragment + "'\n";
                var first = FileAnalyzer.Analyze(path, line + line).Findings.Single();
                var same = FileAnalyzer.Analyze(path, line + line).Findings.Single();
                var next = FileAnalyzer.Analyze(path, line + line.Replace("92", "93")).Findings.Single();
                Check.True(first.Evidence.Length > 0 && first.Evidence == same.Evidence &&
                    first.Evidence != next.Evidence && !first.Evidence.Contains(Fragment),
                    "Uma segunda credencial trocada exige revisão, mesmo com indicação na mesma linha");
            }
        }

        private static void KeepPasswordAndGenericToken()
        {
            var report = FileAnalyzer.Analyze("app.ts", "token = '" + Fragment + "'\npassword = '" + Fragment + "'\n");
            Check.True(report.Findings.Count == 2 && report.Findings.Any(f =>
                f.Title.Contains("senha") && f.Detail.Contains("Linha 2.")),
                "Um token provável não pode ocultar a senha gravada em outro campo");
        }

        private static void LocatePrivateKeysAndGitCredentials()
        {
            foreach (string path in new[] { "id_ecdsa", "id_dsa", "id_ed25519", "id_rsa" })
                Check.True(FileAnalyzer.Analyze(path, "\n-----BEGIN " + "OPENSSH PRIVATE KEY-----\n").Findings.Any(f =>
                    f.Level == "Alto" && f.Detail.Contains("Linha 2.")), "Reconhecer chaves SSH sem extensão");
            Check.True(FileAnalyzer.Analyze("local.ppk", "PuTTY-User-" + "Key-File-3: ssh-ed25519\n" +
                "Private-" + "Lines: 1\n" + Fragment).Findings.Any(f => f.Title.Contains("chave privada")),
                "Distinguir um arquivo privado PuTTY de texto comum");
            Check.Equal(0, FileAnalyzer.Analyze("public.ppk", "ssh-ed25519 " + Fragment).Findings.Count,
                "A extensão sozinha não prova uma chave exposta");
            string remote = "[remote]\nurl=https://user:" + Fragment + "@example.invalid/repo";
            var first = FileAnalyzer.Analyze(".git/config", remote).Findings.Single();
            var second = FileAnalyzer.Analyze(".git/config", remote.Replace("92", "93")).Findings.Single();
            Check.True(first.Detail.Contains("Linha 2.") && first.Detail.Contains("Confiança") &&
                !first.Detail.Contains(Fragment) && first.Evidence != second.Evidence,
                "A troca de senha da URL Git também invalida a decisão anterior");
        }

        private static void IgnoreNamesAndReferences()
        {
            foreach (string line in new[] {
                "const token = 'refresh_token';", "token: 'authenticationToken'",
                "password = 'password_confirmation'", "deviceToken = currentUser.deviceToken;",
                "token = getCurrentTokenV2;", "token = client.session.tokenV2;",
                "const token = process.env.PROJECT_TOKEN_2026", "secret = config('API_TOKEN_2026')",
                "Authorization: Bearer $" + "{ACCESS_TOKEN}", "token: '$" + "{{ secrets.MY_TOKEN }}'",
                "const token = 'https://service.invalid/oauth2/token';", "API_KEY = 'MY_APP_API_KEY_V2'",
                "token = 'config.auth.accessTokenV2'", "access_token: 'jwt.header.signature'",
                "token = 'eyJhbGciOiJIUzI1NiJ9.not_json.signature'",
                "token = 'token-expiration-in-seconds'", "refresh_token = 'Bearer access_token'",
                "token = 'OAuth2AccessToken'", "password = 'PasswordResetToken2026'",
                "token = 'MyAccessToken123456'", "token = 'RefreshTokenExpiresIn2026'",
                "password = 'DatabasePasswordV2'", "token = 'BearerTokenValue123'",
                "secret = 'public-client-id-1234567890'",
                "const id = '" + Fragment + "';" })
                Check.Equal(0, FileAnalyzer.Analyze("client.ts", line).Findings.Count,
                    "Ignorar nomes, referências e valores fora de contexto em " + line.Split(' ')[0]);
        }

        private static void IgnorePlaceholders()
        {
            foreach (string value in new[] { "exemplo1234567890", "oculto1234567890", "YOUR_TOKEN_HERE",
                    "abcdef1234567890", "abcdefghijklmnopqrstuvwxyz12345", "12345678901234567890",
                    "Ab1!Ab1!Ab1!Ab1!", "my-secret-token-123", "sk-proj-" + new string('x', 48),
                    "ghp_" + new string('a', 36), "pk_live_" + Fragment + Fragment,
                    "sb_publishable_" + Fragment + Fragment, "ghp_" + Fragment, "AIza" + Fragment,
                    "sk-proj-" + Fragment + "C5a8DEf9Z" })
                Check.Equal(0, FileAnalyzer.Analyze("config.py", "token = '" + value + "'").Findings.Count,
                    "Ignorar exemplos, chaves públicas e prefixos truncados");
        }

        private static void ExpectFormat(string provider, string value)
        {
            var report = FileAnalyzer.Analyze("config.ts", "// " + value + "\nconst token = '" + value + "';");
            Check.Equal(1, report.Findings.Count, "Uma ocorrência por formato de " + provider);
            var issue = report.Findings.Single();
            Check.True(issue.Area == Protection.Credentials && issue.Level == "Alto" && issue.Title.Contains(provider),
                "Priorizar o formato de " + provider + " sobre o nome do campo");
            Check.True(!(issue.Title + issue.Detail + issue.Package).Contains(Fragment) &&
                !issue.Detail.Contains(value) && report.Urls.Count == 0 && report.Warning == "",
                "Não copiar a credencial de " + provider + " para o relatório");
            Check.Equal(1, FileAnalyzer.Analyze("config.ts", "const data = '" + value + "';").Findings.Count,
                "Localizar " + provider + " sem depender do nome de campo");
        }

        private static void DetectServiceFormats()
        {
            string body = Fragment + Fragment;
            ExpectFormat("GitHub", "ghp_" + body);
            ExpectFormat("GitLab", "glpat-" + body.Substring(0, 20));
            ExpectFormat("Google", "AIza" + body.Substring(0, 35));
            ExpectFormat("OpenAI", "sk-proj-" + body);
            ExpectFormat("Anthropic", "sk-ant-api03-" + body + body);
            ExpectFormat("Stripe", "sk_live_" + body);
            ExpectFormat("Stripe", "rk_test_" + body);
            ExpectFormat("Slack", "xoxb-" + "12345678901-98765432109-" + body.Substring(0, 24));
            ExpectFormat("npm", "npm_" + body);
            ExpectFormat("PyPI", "pypi-" + body + body);
            ExpectFormat("Supabase", "sb_secret_" + body);
            ExpectFormat("SendGrid", "SG." + body.Substring(0, 22) + "." + body + "Ab24IfU");
            ExpectFormat("Hugging Face", "hf_" + body.Substring(0, 34));
            ExpectFormat("AWS", "ASIA" + "Q9F3U2D5A7B8Y1V0");
            string mixed = "key: 'token'\n# glpat-" + body + "\n# npm_" + body;
            Check.Equal(2, FileAnalyzer.Analyze("settings.yaml", mixed).Findings.Count,
                "Dois provedores distintos no mesmo arquivo");
        }

        private static void CheckGenericLiterals()
        {
            foreach (string line in new[] {
                    "token = '" + Fragment + "'", "password = '" + "Vento!8#MarAzul" + "'",
                    "refresh_token: '" + Fragment + "'", "const apiKey = 'b17f2a9e" + "5d208c47ea72b8d1344fb960';",
                    "API_SECRET: " + Fragment, "Authorization: Bearer " + Fragment,
                    "token = 'access_token'\nclient_secret = '" + Fragment + "'" })
                Check.Equal(1, FileAnalyzer.Analyze("settings.yml", line).Findings.Count,
                    "Manter o alerta quando há um literal forte em campo sensível");
        }

        private static void KeepDistinctCredentialTypes()
        {
            string password = "password = '" + Fragment + "'\n";
            string api = "APIBRASIL_TOKEN = '" + Fragment + "'\n";
            string aws = "AWS_SECRET_ACCESS_KEY = '" + Fragment + Fragment + "f9jd'\n";
            foreach (string text in new[] { password + password + api + aws, aws + aws + password + api,
                    api + api + aws + password })
            {
                var report = FileAnalyzer.Analyze("client.ts", text);
                Check.Equal(3, report.Findings.Count, "Manter um alerta por tipo, em qualquer ordem");
                Check.True(report.Findings.Any(f => f.Title.Contains("APIBrasil")) &&
                    report.Findings.Any(f => f.Title.Contains("AWS")) &&
                    report.Findings.Select(f => f.Title).Distinct().Count() == 3,
                    "Uma senha não oculta a chave AWS nem o token da APIBrasil");
                Check.True(report.Findings.All(f => f.Area == Protection.Credentials &&
                    !(f.Title + f.Detail + f.Package).Contains(Fragment)) && report.Warning == "",
                    "Nenhum dos alertas mistos deve conter o valor detectado");
            }
        }

        private static void DetectQuotedAuthorizationHeaders()
        {
            foreach (string quote in new[] { "'", "\"", "`" })
            {
                string header = quote + "Authorization: Bearer " + Fragment + quote;
                var report = FileAnalyzer.Analyze("request.sh", "curl -H " + header);
                Check.Equal(1, report.Findings.Count, "Detectar Bearer dentro de aspas externas");
            }
            Check.Equal(0, FileAnalyzer.Analyze("request.sh", "curl -H 'Authorization: Bearer ${ACCESS_TOKEN}'")
                .Findings.Count, "Referência em cabeçalho não expõe uma credencial");
        }

        private static void IgnoreEnvironmentReferencesAndExamples()
        {
            foreach (string value in new[] { "%TEAM_TOKEN_V2%", "%ACCESS_TOKEN_1234%", "%TEAM-API-TOKEN-V2%", "<YOUR-PASSWORD-123>",
                    "<SUA_SENHA_2026>" })
                Check.Equal(0, FileAnalyzer.Analyze("settings.ini", "password = \"" + value + "\"").Findings.Count,
                    "Ignorar variáveis de ambiente e exemplos delimitados");
            foreach (string value in new[] { "x%TEAM_TOKEN_V2%!", "<" + Fragment + ">", "%" + Fragment + "%!" })
                Check.Equal(1, FileAnalyzer.Analyze("settings.ini", "password = \"" + value + "\"").Findings.Count,
                    "Não descartar senhas só por conterem sinais de porcentagem ou de comparação");
        }

        private static void DistinguishProviderReferencesFromLiterals()
        {
            foreach (string line in new[] { "APIBRASIL_TOKEN = userTokenV2ForTeam3;",
                    "AWS_SECRET_ACCESS_KEY = myAwsV2SecretForTeam3  ;", "deviceToken = userTokenV2ForTeam3;",
                    "const APIBRASIL_TOKEN = userTokenV2ForTeam3", "export const AWS_SECRET_ACCESS_KEY=myAwsV2SecretForTeam3",
                    "let deviceToken = userTokenV2ForTeam3", "var apiBrasilToken = userTokenV2ForTeam3" })
                Check.Equal(0, FileAnalyzer.Analyze("client.js", line).Findings.Count,
                    "Não tratar identificadores em declarações ou atribuições como chaves de serviços");

            foreach (string name in new[] { "APIBRASIL_TOKEN", "AWS_SECRET_ACCESS_KEY" })
            {
                foreach (string literal in new[] { name + "=" + Fragment, "const " + name + " = '" + Fragment + "';",
                        name + " = '" + Fragment + "';", name + " = " + Fragment + "!;" })
                    Check.Equal(1, FileAnalyzer.Analyze("client.js", literal).Findings.Count,
                        "Preservar valores literais e linhas isoladas de configuração");
                Check.Equal(1, FileAnalyzer.Analyze("settings.ini", name + "=" + Fragment + ";").Findings.Count,
                    "Uma atribuição terminada em ponto e vírgula pode ser um valor de configuração");
            }
        }

        private static void SkipRepeatedCodeReferences()
        {
            const string reference = "token = userTokenV2ForTeam3;\n";
            string code = String.Concat(Enumerable.Repeat(reference, 1000)) + "token = '" + Fragment + "';";
            FileAnalyzer.Analyze("client.ts", code);
            long start = GC.GetAllocatedBytesForCurrentThread();
            var report = FileAnalyzer.Analyze("client.ts", code);
            long bytes = GC.GetAllocatedBytesForCurrentThread() - start;
            Check.Equal(1, report.Findings.Count, "Analisar o literal após referências em código");
            Check.True(bytes < 65536, "Evitar capturas para cada referência de código. Bytes " + bytes);
        }

        private static void SkipRepeatedLiterals()
        {
            foreach (string name in new[] { "token", "APIBRASIL_TOKEN", "AWS_SECRET_ACCESS_KEY" })
            {
                string code = String.Concat(Enumerable.Repeat(name + " = '" + Fragment + "';\n", 1000));
                FileAnalyzer.Analyze("client.ts", code);
                long start = GC.GetAllocatedBytesForCurrentThread();
                var report = FileAnalyzer.Analyze("client.ts", code);
                long bytes = GC.GetAllocatedBytesForCurrentThread() - start;
                Check.Equal(1, report.Findings.Count, "Repetições do mesmo tipo geram um alerta");
                Check.True(bytes < 65536, "Não alocar capturas de alertas já emitidos. Bytes " + bytes);
            }
        }

        private static void CheckJwtInSourceAndWorkflow()
        {
            string sample = JwtSignalsTests.Sample();
            ExpectFormat("JWT", sample);
            var report = FileAnalyzer.Analyze(".github/workflows/test.yml", "env:\n  VALUE: '" + sample + "'");
            var issue = report.Findings.Single();
            Check.True(issue.Title.Contains("JWT") && issue.Detail.Contains("Linha 2.") &&
                !(issue.Title + issue.Detail + issue.Package).Contains(sample.Split('.')[1]),
                "Identificar a linha do JWT no workflow sem mostrar o conteúdo");
        }
    }
}

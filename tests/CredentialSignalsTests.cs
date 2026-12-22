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
            CheckJwtInSourceAndWorkflow();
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

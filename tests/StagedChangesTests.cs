using System;
using System.IO;
using System.Text;

namespace DevShield
{
    internal static class StagedChangesTests
    {
        private const string Header = "diff --git a/src.js b/src.js\nindex abc0000..def0000 100644\n--- a/src.js\n+++ b/src.js\n";
        private const string Sensitive = "APIBRASIL_BEARER_TOKEN=" + "'oculto-92xVuY2mz'";

        public static void Run()
        {
            InspectsOnlyAddedLines();
            DistinguishesBearerLiteralsFromReferences();
            HandlesEnvironmentPathsWithoutReadingThem();
            RejectsIncompleteOrUnsupportedDiffs();
        }

        private static int CheckDiff(string diff)
        {
            using (var stream = new MemoryStream(Encoding.UTF8.GetBytes(diff)))
                return StagedChanges.Check(stream);
        }

        private static void InspectsOnlyAddedLines()
        {
            Check.Equal(0, CheckDiff(""), "Nada preparado para commit");
            Check.Equal(0, CheckDiff(Header + "@@ -0,0 +1 @@\n+token = 'refresh_token';\n"),
                "Nome de campo não deve bloquear o commit");
            Check.Equal(1, CheckDiff(Header + "@@ -0,0 +1 @@\n+const v = '" + JwtSignalsTests.Sample() + "';\n"),
                "Bloquear um JWT literal mesmo sem nome de campo sensível");
            string yaml = Header.Replace("src.js", "config.yml");
            string addition = "@@ -0,0 +1 @@\n+API_SECRET: " + "N4wK7qTf92mX5Ra8Ys" + "\n";
            Check.Equal(1, CheckDiff(yaml + addition + Header + "@@ -0,0 +1 @@\n+let n = 0;\n"),
                "Manter o contexto do YAML ao ler o próximo arquivo");
            Check.Equal(0, CheckDiff(Header + "@@ -0,0 +1 @@\n+token = userTokenV2ForTeam3;\n" +
                yaml + "@@ -0,0 +1 @@\n+active: true\n"), "Uma referência de código não pertence ao YAML seguinte");
            Check.Equal(0, CheckDiff(Header + "@@ -3 +3 @@\n-" + Sensitive + "\n+token = process.env.APIBRASIL_TOKEN\n"),
                "Remover um segredo deve ser permitido");
            Check.Equal(0, CheckDiff(Header + "@@ -7 +7,2 @@\n " + Sensitive + "\n+let n = 4;\n"),
                "Não bloquear linhas de contexto");
            Check.Equal(1, CheckDiff(Header + "@@ -3,0 +4 @@\n+" + Sensitive + "\n\\ No newline at end of file\n"),
                "Segredo adicionado sem quebra de linha final");
            Check.Equal(1, CheckDiff(Header + "@@ -2 +2 @@ função\n-a\n+b\n@@ -5,0 +6 @@\n+++ " + Sensitive + "\n"),
                "Conteúdo começando com dois sinais de adição não é cabeçalho");
        }

        private static void DistinguishesBearerLiteralsFromReferences()
        {
            string diff = Header + "@@ -0,0 +1 @@\n+";
            Check.Equal(1, CheckDiff(diff + "curl -H \"Authorization: Bearer " + "N4wK7qTf92mX5Ra8Ys\"\n"),
                "Bloquear o cabeçalho entre aspas com credencial literal");
            Check.Equal(0, CheckDiff(diff + "curl -H \"Authorization: Bearer %ACCESS_TOKEN_1234%\"\n"),
                "Permitir o cabeçalho que só referencia uma variável de ambiente");
            Check.Equal(0, CheckDiff(diff + "curl -H \"Authorization: Bearer %TEAM-API-TOKEN-V2%\"\n"),
                "Permitir variáveis de ambiente que usam hífen");
        }

        private static void HandlesEnvironmentPathsWithoutReadingThem()
        {
            Check.Equal(1, CheckDiff("diff --git a/.env b/.env\nnew file mode 100644\nindex 0000000..e69de29\n"),
                "Arquivo .env novo, mesmo vazio");
            Check.Equal(1, CheckDiff("diff --git a/old b/app/.env.local\nsimilarity index 100%\nrename from old\nrename to app/.env.local\n"),
                "Renomeação para .env.local");
            Check.Equal(1, CheckDiff("diff --git a/.env b/.env\n--- a/.env\n+++ b/.env\n@@ -1 +1 @@\n-a\n+b\n"),
                "Alteração de .env já rastreado");
            Check.Equal(0, CheckDiff("diff --git a/.env b/.env\ndeleted file mode 100644\n--- a/.env\n+++ /dev/null\n@@ -1 +0,0 @@\n-a\n"),
                "Permitir remoção de .env");
            Check.Equal(0, CheckDiff("diff --git a/.env.example b/.env.example\nnew file mode 100644\n--- /dev/null\n+++ b/.env.example\n@@ -0,0 +1 @@\n+TOKEN=\n"),
                "Modelo de variáveis vazio");
        }

        private static void RejectsIncompleteOrUnsupportedDiffs()
        {
            Check.Equal(2, CheckDiff(Header + "@@ -4 +4,2 @@\n-a\n+b\n"), "Dados truncados");
            Check.Equal(2, CheckDiff("diff --git a/new b/new\nnew file mode 100644\n"), "Cabeçalho truncado");
            Check.Equal(2, CheckDiff("diff --git a/b b/b\nBinary files a/b and b/b differ\n"), "Binário sem conteúdo textual");
            Check.Equal(2, CheckDiff("diff --combined foo\n"), "Diff combinado");
            Check.Equal(2, CheckDiff(Header + "@@ -0,0 +1 @@\n+" + new string('x', 1024 * 1024) + "\n"),
                "Linha maior que o limite");
            using (var stream = new MemoryStream(new byte[] { 0xff, 0xff }))
                Check.Equal(2, StagedChanges.Check(stream), "Dados com codificação inválida");
        }
    }
}

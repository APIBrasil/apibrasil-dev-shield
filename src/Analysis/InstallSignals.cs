using System.Linq;
using System.Text.RegularExpressions;

namespace DevShield
{
    // Os indicadores devem coexistir no mesmo script ou na mesma instrução de inicialização.
    internal static class InstallSignals
    {
        private static readonly Regex Download = FileScan.Pattern(
            @"\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring|downloadfile|" +
            @"fetch|urlretrieve|urlopen|(?:requests|https?|axios)\.get)\b");
        private static readonly Regex Run = FileScan.Pattern(
            @"(?:[|;&]\s*(?:/bin/)?(?:bash|sh|zsh|powershell|pwsh|cmd|node|python[0-9.]*|source|call)\b" +
            @"|[;&]\s*(?:\.[\\/])?[\w.-]+\.(?:exe|cmd|bat|ps1)\b" +
            @"|\b(?:start-process|spawn(?:sync)?|execfile(?:sync)?|execsync|subprocess\.run|os\.system)\b)");
        private static readonly Regex Dynamic = FileScan.Pattern(
            @"(?:\b(?:iex|invoke-expression)\b|\b(?:eval|exec|function|runinthiscontext)\s*\()");
        private static readonly Regex Encoded = FileScan.Pattern(
            @"\b(?:base64|base64_decode|b64decode|frombase64string|atob|fromcharcode|unhexlify|fromhex)\b");
        private static readonly Regex Credentials = FileScan.Pattern(
            @"(?:\.(?:npmrc|pypirc|ssh|aws|netrc|env)\b|\b(?:npm_token|node_auth_token|github_token|" +
            @"gh_token|pypi_token|twine_password|aws_secret_access_key|id_rsa|id_ed25519)\b)");
        private static readonly Regex Upload = FileScan.Pattern(
            @"(?:\b(?:post|put|uploadfile|uploadstring|sendbeacon|sendall)\b|" +
            @"\bcurl(?:\.exe)?\b[^\r\n]*?\s(?-i:-d\b|-F\b|-T\b|--data\b|--upload-file\b))");

        public static void Examine(string script, string phase, string label, FileScan scan,
                                   Protection area = Protection.Dependencies, string evidence = "")
        {
            bool dynamicExecution = Dynamic.IsMatch(script);
            if (Download.IsMatch(script) && (dynamicExecution || Run.IsMatch(script)))
                Report(scan, area, phase, label, "Download com indício de execução",
                    "Confirme a origem e o conteúdo do download antes de rodar o projeto.", evidence);
            if (dynamicExecution && Encoded.IsMatch(script))
                Report(scan, area, phase, label, "Decodificação com execução dinâmica",
                    "Revise a origem do conteúdo decodificado antes de executar o projeto.", evidence);
            if (Credentials.IsMatch(script) && Upload.IsMatch(script))
                Report(scan, area, phase, label, "Possível envio de credenciais",
                    "Revise os dados transmitidos e o destino. Se houve exposição, revogue as credenciais.", evidence);
        }

        private static void Report(FileScan scan, Protection area, string phase, string label, string title, string advice, string evidence)
        {
            // O texto pode conter chaves ou parâmetros privados. Só a fase predefinida vai para a tela.
            string detail = "Indícios em " + phase + ". " + advice;
            if (!scan.Report.Findings.Any(f => f.Area == area && f.Title == title && f.Detail == detail))
                scan.Report.Findings.Add(new Finding("Alto", title, detail, label, area, evidence));
        }
    }
}

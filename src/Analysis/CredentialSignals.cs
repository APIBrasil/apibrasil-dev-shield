using System;
using System.Text.RegularExpressions;

namespace DevShield
{
    // Só nomes fixos de tipos de credencial chegam ao relatório. Não copiar trechos, URLs nem capturas.
    internal static class CredentialSignals
    {
        private static readonly Regex PrivateKey = FileScan.Pattern(
            @"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----");
        private static readonly Regex Aws = FileScan.Pattern(@"(?-i:\b(?:AKIA|ASIA)[A-Z0-9]{16}\b)");
        private static readonly Regex GitHub = FileScan.Pattern(
            @"\b(?:gh[pousr]_[a-z0-9]{30,255}|github_pat_[a-z0-9_]{60,255})\b");
        private static readonly Regex OpenAI = FileScan.Pattern(
            @"\bsk-(?:(?:proj|svcacct|admin)-)?[a-z0-9_-]{32,256}(?![a-z0-9_-])");
        private static readonly Regex Assignment = FileScan.Pattern(
            @"(?:\b|_)(?:(?<api>apibrasil[_-]?(?:(?:device|bearer)[_-]?token|token|(?:api|secret)[_-]?key)|" +
            @"device[_-]?token)|(?<aws>aws_secret_access_key)|(?:api|secret)[_-]?key|client[_-]?secret|" +
            @"(?:access[_-]?|bearer[_-]?|auth[_-]?)?token|password|passwd|secret|authorization)" +
            @"['""]?[ \t]{0,20}(?:=>|:|=)[ \t]{0,20}(?<quote>['""\x60])?(?:bearer[ \t]+)?" +
            @"(?<value>[a-z0-9_./+=@!%:-]{12,512})(?=['""\x60\s;,}\]]|\z)", RegexOptions.Compiled);
        private static readonly Regex Placeholder = FileScan.Pattern(
            @"\A(?:x+$|0+$|(?:seu|sua|your|example|exemplo|insira|replace|dummy|placeholder|changeme|redacted)[_-]|" +
            @"(?:process|os|config|settings|env|this|self|options)\.)");
        private static readonly Regex Identifier = FileScan.Pattern(@"\A[a-z_]+(?:\.[a-z_]+)*\z");

        public static void Read(string text, FileScan scan)
        {
            if (text.Contains("PRIVATE KEY-----") && PrivateKey.IsMatch(text))
                Report(scan, "Possível chave privada no projeto");
            if ((text.Contains("AKIA") || text.Contains("ASIA")) && Aws.IsMatch(text))
                Report(scan, "Possível identificador de chave AWS no projeto");
            if ((text.Contains("gh") || text.Contains("github_pat_")) && GitHub.IsMatch(text))
                Report(scan, "Possível token do GitHub no projeto");
            if (text.Contains("sk-") && OpenAI.IsMatch(text))
                Report(scan, "Possível chave da OpenAI no projeto");

            if (!MayAssignCredential(text)) return;
            for (var match = Assignment.Match(text); match.Success; match = match.NextMatch())
            {
                string value = match.Groups["value"].Value;
                if (Placeholder.IsMatch(value) || GitHub.IsMatch(value) || OpenAI.IsMatch(value)) continue;
                if (!match.Groups["quote"].Success && !match.Groups["api"].Success &&
                    !match.Groups["aws"].Success && Identifier.IsMatch(value)) continue;
                if (match.Groups["api"].Success)
                    Report(scan, "Possível token ou chave da APIBrasil no projeto");
                else if (match.Groups["aws"].Success)
                    Report(scan, "Possível chave secreta AWS no projeto");
                else Report(scan, "Possível credencial gravada no projeto");
                break;
            }
        }

        private static bool MayAssignCredential(string text)
        {
            // Antes de executar a expressão sobre todo o arquivo, procurar o fim de um nome de
            // Assignment (token, authorization, key, secret, password ou passwd). A regex decide o caso Unicode.
            for (int i = 1; i < text.Length; i++)
            {
                if (text[i] != '=' && text[i] != ':') continue;
                int end = i - 1;
                while (end >= 0 && (text[end] == ' ' || text[end] == '\t')) end--;
                if (end >= 0 && (text[end] == '\'' || text[end] == '"')) end--;
                if (end < 0) continue;
                char c = text[end];
                if (c > 127 || c == 'n' || c == 'N' || c == 'y' || c == 'Y' ||
                    c == 't' || c == 'T' || c == 'd' || c == 'D') return true;
            }
            return false;
        }

        private static void Report(FileScan scan, string title)
        {
            scan.Report.Findings.Add(new Finding("Alto", title,
                "Confira o arquivo localmente. Remova credenciais do código e revogue as que foram expostas.",
                "", Protection.Credentials));
        }
    }
}

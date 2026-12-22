using System;
using System.Linq;
using System.Text.RegularExpressions;

namespace DevShield
{
    // Só nomes fixos de tipos de credencial chegam ao relatório. Não copiar trechos, URLs nem capturas.
    internal static class CredentialSignals
    {
        private static readonly Regex PrivateKey = FileScan.Pattern(
            @"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----");
        private static readonly Regex Assignment = FileScan.Pattern(
            @"(?:\b|_)(?:(?<api>apibrasil[_-]?(?:(?:device|bearer)[_-]?token|token|(?:api|secret)[_-]?key)|" +
            @"device[_-]?token)|(?<aws>aws_secret_access_key)|(?:api|secret|private)[_-]?key|(?:client|api)[_-]?secret|" +
            @"(?:(?:access|bearer|auth|refresh)[_-]?)?token|password|passwd|secret|authorization)" +
            @"['""]?[ \t]{0,20}(?:=>|:|=)[ \t]{0,20}(?<quote>['""\x60])?(?<bearer>bearer[ \t]+)?" +
            @"(?(quote)(?<value>[^'""\x60\s\\]{12,512})\k<quote>|" +
            @"(?<value>[a-z0-9_./+=@!%:#^-]{12,512})(?=[\s;,}\]]|\z))", RegexOptions.Compiled);
        private static readonly Regex Placeholder = FileScan.Pattern(
            @"\A(?:(?:seu|sua|your|example|exemplo|insira|replace|dummy|placeholder|changeme|redacted|sample)(?:[_-]|\d)|" +
            @"(?:process|os|config|settings|env|this|self|options)\.|(?:https?|file)://|\$[a-z_{]|\{\{)|" +
            @"(?:token|password|passwd|secret|api[_-]?key)(?:[_-]?(?:here|aqui|v?\d+))?\z|\$\{");
        private static readonly Regex Identifier = FileScan.Pattern(@"\A[a-z_][a-z_0-9]*(?:\.[a-z_][a-z_0-9]*)*\z");
        private static readonly Regex HexKey = FileScan.Pattern(@"\A[0-9a-f]{32,128}\z");

        // Em código, um identificador sem aspas costuma ser uma referência a outra variável.
        internal static bool AllowsBareValues(string path)
        {
            return path.EndsWith(".yml", StringComparison.OrdinalIgnoreCase) ||
                path.EndsWith(".yaml", StringComparison.OrdinalIgnoreCase) ||
                path.EndsWith(".ini", StringComparison.OrdinalIgnoreCase) ||
                path.EndsWith(".properties", StringComparison.OrdinalIgnoreCase) ||
                path.EndsWith(".npmrc", StringComparison.OrdinalIgnoreCase) ||
                path.EndsWith(".pypirc", StringComparison.OrdinalIgnoreCase);
        }

        public static void Read(string text, FileScan scan, bool configuration = false)
        {
            if (text.Contains("PRIVATE KEY-----") && PrivateKey.IsMatch(text))
                Report(scan, "Possível chave privada no projeto");
            if (JwtSignals.Contains(text)) Report(scan, "Possível JWT exposto no projeto");
            foreach (var format in CredentialFormat.All)
                if (format.Contains(text)) Report(scan, format.Title);

            if (!MayAssignCredential(text)) return;
            for (var match = Assignment.Match(text); match.Success; match = match.NextMatch())
            {
                string value = match.Groups["value"].Value;
                if (Placeholder.IsMatch(value) || CredentialFormat.ReservedPrefix.IsMatch(value)) continue;
                if (!configuration && !match.Groups["quote"].Success && !match.Groups["bearer"].Success &&
                    !match.Groups["api"].Success && !match.Groups["aws"].Success && Identifier.IsMatch(value)) continue;
                if (!LooksLikeSecret(value)) continue;
                if (match.Groups["api"].Success)
                    Report(scan, "Possível token ou chave da APIBrasil no projeto");
                else if (match.Groups["aws"].Success)
                    Report(scan, "Possível chave secreta AWS no projeto");
                else Report(scan, "Possível credencial gravada no projeto");
                break;
            }
        }

        private static bool LooksLikeSecret(string value)
        {
            int dot = value.IndexOf('.');
            if (dot >= 0 && (Identifier.IsMatch(value) || value.IndexOf('.', dot + 1) >= 0)) return false;

            bool lower = false, upper = false, symbol = false, inDigits = false;
            int digitGroups = 0;
            foreach (char c in value)
            {
                if (Char.IsDigit(c))
                {
                    if (!inDigits) digitGroups++;
                    inDigits = true;
                    continue;
                }
                inDigits = false;
                if (Char.IsLower(c)) lower = true;
                else if (Char.IsUpper(c)) upper = true;
                else if (c != '_' && c != '-') symbol = true;
            }
            // Um sufixo numérico é comum em nomes de campos, versões e exemplos.
            bool password = symbol && (lower && upper || digitGroups > 0 && (lower || upper));
            bool key = lower && upper && digitGroups >= 2 ||
                value.Length >= 24 && digitGroups >= 3 && (lower || upper);
            if (!password && !key && !(digitGroups >= 2 && HexKey.IsMatch(value))) return false;
            return value.Distinct().Take(8).Count() == 8;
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
            if (scan.Report.Findings.Any(f => f.Title == title)) return;
            scan.Report.Findings.Add(new Finding("Alto", title,
                "Confira o arquivo localmente. Remova credenciais do código e revogue as que foram expostas.",
                "", Protection.Credentials));
        }
    }
}

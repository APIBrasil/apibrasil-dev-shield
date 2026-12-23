using System;
using System.Linq;
using System.Text.RegularExpressions;

namespace DevShield
{
    // Só nomes fixos de tipos de credencial chegam ao relatório. Não copiar trechos, URLs nem capturas.
    internal static class CredentialSignals
    {
        [Flags]
        private enum Field { None = 0, Generic = 1, ApiBrasil = 2, Aws = 4, Password = 8, All = Generic | ApiBrasil | Aws | Password }

        private const int MaxSpacing = 20;
        private static readonly Regex PrivateKey = FileScan.Pattern(
            @"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----");
        private static readonly Regex PuttyKey = FileScan.Pattern(@"(?m)^PuTTY-User-Key-File-[123]:[ \t]*[\w-]+");
        private static readonly Regex PuttyMaterial = FileScan.Pattern(@"(?m)^Private-Lines:[ \t]*[1-9]\d*");
        private const RegexOptions FromEnd = RegexOptions.RightToLeft | RegexOptions.Compiled;
        private static readonly Regex ApiBrasil = FileScan.Pattern(
            @"(?:\b|_)(?:apibrasil[_-]?(?:(?:device|bearer)[_-]?token|token|(?:api|secret)[_-]?key)|device[_-]?token)\G", FromEnd);
        private static readonly Regex Aws = FileScan.Pattern(@"(?:\b|_)aws_secret_access_key\G", FromEnd);
        private static readonly Regex Generic = FileScan.Pattern(
            @"(?:\b|_)(?:(?:api|secret|private)[_-]?key|(?:client|api)[_-]?secret|" +
            @"(?:(?:access|bearer|auth|refresh)[_-]?)?token|password|passwd|secret|authorization)\G", FromEnd);
        private static readonly Regex Declaration = FileScan.Pattern(
            @"\b(?:const|let|var)[ \t]+[a-z_$][a-z_0-9$]*[ \t]*\G", FromEnd);
        private static readonly Regex TerminatedReference = FileScan.Pattern(
            @"\G=[ \t]*[a-z_][a-z_0-9]{11,511}[ \t]*;", RegexOptions.Compiled);
        private static readonly string Assignment = @"\G(?:=>|:|=)[ \t]{0," + MaxSpacing + "}";
        private const string Quoted =
            @"(?<quote>['""\x60])(?:bearer[ \t]+)?(?<value>[^'""\x60\s\\]{12,512})\k<quote>";
        private const string Literal = @"(?<value>[a-z0-9_./+=@!%:#^-]{12,512})";
        private const string Header = @"bearer[ \t]+" + Literal + @"(?=['""\x60\s;,}\]]|\z)";
        private const string Delimiter = @"(?=[\s;,}\]]|\z)";
        private const string Bare = Literal + Delimiter;
        // No código, rejeitar um identificador simples antes de alocar a captura.
        private const string SkipReference = @"(?![a-z_][a-z_0-9]{11,511}" + Delimiter + ")";
        private static readonly Regex Code = FileScan.Pattern(
            Assignment + "(?:" + Quoted + "|" + Header + "|" + SkipReference + Bare + ")", RegexOptions.Compiled);
        private static readonly Regex Configuration = FileScan.Pattern(
            Assignment + "(?:" + Quoted + "|" + Header + "|" + Bare + ")", RegexOptions.Compiled);
        private const string Example = @"(?:seu|sua|your|example|exemplo|insira|replace|dummy|placeholder|changeme|redacted|sample)(?:[_-]|\d)";
        private static readonly Regex Placeholder = FileScan.Pattern(
            @"\A(?:" + Example + @"|<" + Example + @"[a-z0-9_-]*>\z|%[a-z_][a-z_0-9-]*%\z|" +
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

        public static void Read(string text, FileScan scan, bool configuration = false, int line = 1)
        {
            if (text.Contains("PRIVATE KEY-----"))
            {
                var key = PrivateKey.Match(text);
                if (key.Success) Report(scan, "Possível chave privada no projeto", text, key.Index, line);
            }
            if (text.Contains("PuTTY-User-Key-File-"))
            {
                var key = PuttyKey.Match(text);
                if (key.Success && PuttyMaterial.IsMatch(text, key.Index + key.Length))
                    Report(scan, "Possível chave privada no projeto", text, key.Index, line);
            }
            Report(scan, "Possível JWT exposto no projeto", text, JwtSignals.Position(text), line);
            foreach (var format in CredentialFormat.All)
                Report(scan, format.Title, text, format.Position(text), line);

            Field reported = Field.None;
            for (int i = 1; i < text.Length; i++)
            {
                if (text[i] != '=' && text[i] != ':') continue;
                Field field = IdentifyField(text, i, reported);
                if (field == Field.None || (reported & field) != 0) continue;
                var pattern = configuration || !IsCodeAssignment(text, i, field) ? Configuration : Code;
                var match = pattern.Match(text, i);
                if (!match.Success) continue;
                i += match.Length - 1;
                string value = match.Groups["value"].Value;
                if (Placeholder.IsMatch(value) || CredentialFormat.ReservedPrefix.IsMatch(value)) continue;
                if (!LooksLikeSecret(value)) continue;
                string title = field == Field.ApiBrasil ? "Possível token ou chave da APIBrasil no projeto" :
                    field == Field.Aws ? "Possível chave secreta AWS no projeto" :
                    field == Field.Password ? "Possível senha gravada no projeto" :
                    "Possível credencial gravada no projeto";
                Report(scan, title, text, match.Index, line, "média");
                reported |= field;
                if (reported == Field.All) break;
            }
        }

        // Um arquivo de código pode conter linhas de configuração de serviços sem aspas.
        private static bool IsCodeAssignment(string text, int separator, Field field)
        {
            if (field == Field.Generic || field == Field.Password) return true;
            return text[separator] == '=' &&
                (Declaration.IsMatch(text, separator) || TerminatedReference.IsMatch(text, separator));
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

        // \G limita cada regra ao nome imediatamente anterior ao separador ou ao valor que o segue.
        private static Field IdentifyField(string text, int separator, Field reported)
        {
            int end = separator - 1;
            while (end >= 0 && (text[end] == ' ' || text[end] == '\t')) end--;
            if (separator - end - 1 > MaxSpacing) return Field.None;
            if (end >= 0 && (text[end] == '\'' || text[end] == '"')) end--;
            if (end < 0) return Field.None;
            char c = text[end];
            bool key = c == 'y' || c == 'Y' || c > 127;
            bool token = c == 'n' || c == 'N' || c > 127;
            if (key && Aws.IsMatch(text, end + 1)) return Field.Aws;
            if ((key || token) && HasPrefix(text, end, key ? "key" : "token") &&
                ApiBrasil.IsMatch(text, end + 1)) return Field.ApiBrasil;
            bool password = c == 'd' || c == 'D';
            Field type = password ? Field.Password : Field.Generic;
            if ((reported & type) != 0) return Field.None;
            if ((key || token || c == 't' || c == 'T' || password) &&
                Generic.IsMatch(text, end + 1)) return type;
            return Field.None;
        }

        private static bool HasPrefix(string text, int end, string suffix)
        {
            int index = end - suffix.Length;
            return index >= 0 && (text[index] == '_' || text[index] == '-' || Char.IsLetter(text[index]));
        }

        internal static int LineAt(string text, int position)
        {
            int number = 1;
            for (int i = 0; i < position; i++)
                if (text[i] == '\n' || text[i] == '\r' && (i + 1 == position || text[i + 1] != '\n')) number++;
            return number;
        }

        private static void Report(FileScan scan, string title, string text, int position, int line, string confidence = "alta")
        {
            if (position < 0) return;
            foreach (var issue in scan.Report.Findings)
                if (issue.Title == title) return;
            line += LineAt(text, position) - 1;
            // A regra agrupa repetições. Trocar até a segunda ocorrência deve invalidar o silêncio anterior.
            if (scan.CredentialEvidence == null) scan.CredentialEvidence = FileAnalyzer.Fingerprint(text);
            scan.Report.Findings.Add(new Finding("Alto", title,
                "Linha " + line + ". Confiança " + confidence + ". " +
                "Confira o arquivo localmente. Remova credenciais do código e revogue as que foram expostas.",
                "", Protection.Credentials, scan.CredentialEvidence));
        }
    }
}

using System;
using System.Linq;
using System.Text.RegularExpressions;

namespace DevShield
{
    // O prefixo identifica a família. Só o formato completo, com limites dos dois lados, gera um alerta.
    internal sealed class CredentialFormat
    {
        private const string AlphaNumeric = "[A-Za-z0-9]";
        private const string UrlSafe = "[A-Za-z0-9_-]";

        internal static readonly CredentialFormat[] All = {
            new CredentialFormat("AKIA", "AKIA", "[A-Z0-9]{16}", "identificador de chave AWS"),
            new CredentialFormat("ASIA", "ASIA", "[A-Z0-9]{16}", "identificador de chave AWS"),
            new CredentialFormat("gh", "gh[pousr]_", AlphaNumeric + "{36,255}", "token do GitHub"),
            new CredentialFormat("github_pat_", "github_pat_", "[A-Za-z0-9_]{60,255}", "token do GitHub"),
            new CredentialFormat("gl", "gl(?:pat|dt|rt|ptt|cbt|oas)-", UrlSafe + "{20,255}", "token do GitLab"),
            new CredentialFormat("sk-", "sk-(?!ant-)(?>(?:(?:proj|svcacct|admin)-)?)", UrlSafe + "{32,256}", "chave da OpenAI"),
            new CredentialFormat("sk-ant-", "sk-ant-(?:api|admin)[0-9]{2}-", UrlSafe + "{40,256}", "chave da Anthropic"),
            new CredentialFormat("AIza", "AIza", UrlSafe + "{35}", "chave do Google"),
            new CredentialFormat("k_", "[sr]k_(?:live|test)_", AlphaNumeric + "{24,128}", "chave da Stripe"),
            new CredentialFormat("whsec_", "whsec_", AlphaNumeric + "{24,128}", "segredo de webhook da Stripe"),
            new CredentialFormat("xox", "xox[baprs]-", "(?:[0-9]{6,20}-){1,3}[A-Za-z0-9]{16,128}", "token do Slack"),
            new CredentialFormat("npm_", "npm_", AlphaNumeric + "{36,128}", "token do npm"),
            new CredentialFormat("pypi-", "pypi-", UrlSafe + "{60,512}", "token do PyPI"),
            new CredentialFormat("sb_secret_", "sb_secret_", UrlSafe + "{24,128}", "chave do Supabase"),
            new CredentialFormat("SG.", @"SG\.", UrlSafe + @"{22}\." + UrlSafe + "{43}", "chave do SendGrid"),
            new CredentialFormat("hf_", "hf_", AlphaNumeric + "{34,64}", "token do Hugging Face")
        };

        // Um formato truncado ou publicável não deve voltar como segredo genérico.
        internal static readonly Regex ReservedPrefix = FileScan.Pattern(
            @"\A(?:" + String.Join("|", All.Select(format => format.prefix)) +
            @"|pk_(?:live|test)_|sb_publishable_|eyJ[A-Za-z0-9_-]*\.)");

        private readonly string marker, prefix;
        private readonly Regex pattern;
        internal readonly string Title;

        private CredentialFormat(string marker, string prefix, string body, string title)
        {
            this.marker = marker;
            this.prefix = prefix;
            Title = "Possível " + title + " no projeto";
            pattern = FileScan.Pattern(@"(?-i:(?<![A-Za-z0-9_-])" + prefix + "(?<body>" + body + @")(?![A-Za-z0-9_-]))");
        }

        internal int Position(string text)
        {
            if (!text.Contains(marker)) return -1;
            for (var match = pattern.Match(text); match.Success; match = match.NextMatch())
            {
                string body = match.Groups["body"].Value;
                if (!body.EndsWith("EXAMPLE", StringComparison.Ordinal) && body.Distinct().Take(8).Count() == 8)
                    return match.Index;
            }
            return -1;
        }
    }
}

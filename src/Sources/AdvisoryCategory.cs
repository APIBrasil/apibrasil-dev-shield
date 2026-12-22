using System;
using System.Text.RegularExpressions;

namespace DevShield
{
    internal static class AdvisoryCategory
    {
        public static string Cwe(string code)
        {
            switch (code)
            {
                case "CWE-22": case "CWE-23": case "CWE-36": return "Travessia de diretórios";
                case "CWE-77": case "CWE-78": return "Injeção de comandos";
                case "CWE-79": case "CWE-80": return "Injeção de scripts (XSS)";
                case "CWE-89": return "Injeção SQL";
                case "CWE-94": case "CWE-95": return "Injeção de código";
                case "CWE-200": case "CWE-201": case "CWE-209": return "Exposição de dados";
                case "CWE-287": case "CWE-306": return "Falha de autenticação";
                case "CWE-352": return "Falsificação de requisições (CSRF)";
                case "CWE-400": case "CWE-770": case "CWE-1333": return "Negação de serviço";
                case "CWE-502": return "Desserialização insegura";
                case "CWE-601": return "Redirecionamento indevido";
                case "CWE-611": return "Entidades XML externas (XXE)";
                case "CWE-284": case "CWE-639": case "CWE-862": case "CWE-863": return "Falha de autorização";
                case "CWE-918": return "Requisições indevidas pelo servidor (SSRF)";
                case "CWE-1321": return "Poluição de protótipo";
                default: return "";
            }
        }

        public static string Summary(string value)
        {
            if (String.IsNullOrWhiteSpace(value) || value.Length > 2048) return "";
            string text = Regex.Replace(value.ToLowerInvariant(), @"https?://\S+", " ");
            text = " " + text.Replace('-', ' ').Replace('(', ' ').Replace(')', ' ') + " ";
            if (text.Contains("remote code execution") || text.Contains(" rce ")) return "Execução remota de código";
            if (text.Contains("prototype pollution")) return Cwe("CWE-1321");
            if (text.Contains("sql injection")) return Cwe("CWE-89");
            if (text.Contains("cross site scripting") || text.Contains(" xss ")) return Cwe("CWE-79");
            if (text.Contains("denial of service") || text.Contains(" redos ")) return Cwe("CWE-400");
            if (text.Contains("command injection")) return Cwe("CWE-78");
            if (text.Contains("code injection")) return Cwe("CWE-94");
            if (text.Contains("path traversal") || text.Contains("directory traversal")) return Cwe("CWE-22");
            if (text.Contains("server side request forgery") || text.Contains(" ssrf ")) return Cwe("CWE-918");
            if (text.Contains("cross site request forgery") || text.Contains(" csrf ")) return Cwe("CWE-352");
            if (text.Contains("authentication bypass")) return Cwe("CWE-287");
            if (text.Contains("authorization bypass") || text.Contains("access control")) return Cwe("CWE-284");
            if (text.Contains("information disclosure") || text.Contains("data exposure")) return Cwe("CWE-200");
            if (text.Contains("deserialization")) return Cwe("CWE-502");
            return "";
        }
    }
}

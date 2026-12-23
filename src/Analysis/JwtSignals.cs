using System;
using System.Runtime.Serialization.Json;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml;

namespace DevShield
{
    // Reconhece a estrutura local do JWT. Não verifica a assinatura nem expõe os campos.
    internal static class JwtSignals
    {
        private const int MaxHeader = 8192;
        private const int MaxPayload = 65536;
        private const int MaxSignature = 4096;
        private const int MinSignature = 16;
        private const int MinHeader = 15; // {"alg":"x"} em Base64URL.
        private static readonly UTF8Encoding Utf8 = new UTF8Encoding(false, true);
        private static readonly Regex Number = new Regex(
            @"\A-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[Ee][+-]?[0-9]+)?\z");

        public static bool Contains(string text)
        {
            return Position(text) >= 0;
        }

        internal static int Position(string text)
        {
            for (int dot = text.IndexOf('.'); dot >= 0; dot = text.IndexOf('.', dot + 1))
            {
                if (dot + 1 >= text.Length || !MayStartObject(text[dot + 1])) continue;
                int start = dot;
                while (start > 0 && IsBase64Url(text[start - 1])) start--;
                if (start > 0 && text[start - 1] == '.') continue;
                if (dot - start < MinHeader || dot - start > MaxHeader || !MayStartObject(text[start])) continue;

                int next = SegmentEnd(text, dot + 1);
                if (next == text.Length || text[next] != '.' || next - dot - 1 > MaxPayload) continue;
                int end = SegmentEnd(text, next + 1);
                if (end < text.Length && "=+/".IndexOf(text[end]) >= 0) continue;
                if (end + 1 < text.Length && text[end] == '.' && !Char.IsWhiteSpace(text[end + 1])) continue;
                int length = end - next - 1;
                if (length != 0 && (length < MinSignature || length > MaxSignature || length % 4 == 1)) continue;

                if (ReadObject(text, start, dot, length != 0) && ReadObject(text, dot + 1, next))
                    return start;
            }
            return -1;
        }

        private static bool MayStartObject(char c)
        {
            // Primeiro sexteto de '{' ou de espaço, tabulação, CR e LF em UTF-8.
            return c == 'e' || c == 'I' || c == 'C' || c == 'D';
        }

        private static int SegmentEnd(string text, int start)
        {
            while (start < text.Length && IsBase64Url(text[start])) start++;
            return start;
        }

        private static bool IsBase64Url(char c)
        {
            return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_';
        }

        private static bool ReadObject(string text, int start, int end, bool? signed = null)
        {
            int length = end - start;
            if (length % 4 == 1) return false;
            // Convert ignora os bits de preenchimento. Só o último sexteto pode tê-los.
            if (length % 4 == 2 && "AQgw".IndexOf(text[end - 1]) < 0) return false;
            if (length % 4 == 3 && "AEIMQUYcgkosw048".IndexOf(text[end - 1]) < 0) return false;
            string encoded = text.Substring(start, length).Replace('-', '+').Replace('_', '/');
            byte[] bytes = Convert.FromBase64String(encoded.PadRight((length + 3) / 4 * 4, '='));
            try
            {
                if (!HasObjectShape(Utf8.GetString(bytes))) return false;
                var quotas = new XmlDictionaryReaderQuotas { MaxDepth = 48, MaxStringContentLength = MaxPayload };
                using (var json = JsonReaderWriterFactory.CreateJsonReader(bytes, 0, bytes.Length, Utf8, quotas, null))
                    return MatchesObject(json, signed);
            }
            catch (XmlException) { return false; }
            catch (FormatException) { return false; }
            catch (ArgumentException) { return false; }
            catch (InvalidOperationException) { return false; }
            catch (OverflowException) { return false; }
            // XmlJsonReader do .NET Framework pode sair da pilha interna ao ler um ']' solto.
            catch (IndexOutOfRangeException) { return false; }
        }

        private static bool HasObjectShape(string text)
        {
            // O leitor do Framework une objetos consecutivos e tolera vírgula final.
            bool quoted = false;
            char previous = '\0';
            for (int i = 0; i < text.Length; i++)
            {
                char c = text[i];
                if (quoted && c == '\\') { i++; continue; }
                if (c == '"') quoted = !quoted;
                if (quoted || Char.IsWhiteSpace(c)) continue;
                if (previous == '\0' && c != '{' || previous == '}' && c == '{') return false;
                if (previous == ',' && (c == '}' || c == ']')) return false;
                previous = c;
            }
            return !quoted && previous == '}';
        }

        private static bool MatchesObject(XmlDictionaryReader json, bool? signed)
        {
            if (!json.Read() || json.GetAttribute("type") != "object") return false;
            string algorithm = null;
            while (json.Read())
            {
                if (json.NodeType != XmlNodeType.Element) continue;
                string type = json.GetAttribute("type");
                if (signed.HasValue && json.Depth == 1 && json.LocalName == "alg")
                {
                    if (type != "string" || algorithm != null) return false;
                    algorithm = json.ReadString();
                }
                // O leitor aceita texto como "12x" em campos numéricos.
                else if (type == "number" && !Number.IsMatch(json.ReadString())) return false;
            }
            if (!signed.HasValue) return true;
            return !String.IsNullOrWhiteSpace(algorithm) && (algorithm != "none") == signed.Value;
        }
    }
}

using System;
using System.Text;

namespace DevShield
{
    internal static class JwtSignalsTests
    {
        private const string Header = "{\"alg\":\"HS256\"}";
        private const string Claims = "{\"sub\":\"teste\"}";
        private static readonly string Signature = Encode(new string('?', 32));

        internal static string Sample()
        {
            return Token(Header, Claims);
        }

        public static void Run()
        {
            FindsCompactTokensInArbitraryText();
            RequiresTwoJsonObjectsAndAnAlgorithm();
            RejectsPartialTokens();
            ContinuesAfterInvalidCandidates();
        }

        private static void FindsCompactTokensInArbitraryText()
        {
            string header = "{ \"typ\": \"JWT\", \"alg\": \"HS256\" }";
            string claims = "{\"aud\":[\"ação\"],\"app\":{\"enabled\":true},\"exp\":1234567890}";
            Check.True(JwtSignals.Contains("const v = '" + Token(header, claims) + "';"),
                "Reconhecer o formato mesmo com outra ordem, espaços e campos aninhados");
            Check.True(JwtSignals.Contains("Bearer " + Sample()),
                "Reconhecer JWT sem typ e sem atribuição");
            Check.True(JwtSignals.Contains("// " + Sample() + ". Mais texto"),
                "Separar a pontuação no final de uma frase do JWT exposto");
            Check.True(JwtSignals.Contains(Token(" \n" + Header, "{\"alg\":false,\"x\":-1.2E+2}")),
                "Exigir algoritmo só no cabeçalho");
            Check.True(JwtSignals.Contains(Token(Header, "{\"x\":\"\\\"}{\",\"y\":{}}")),
                "Não tratar chaves internas de uma string como objetos");
            Check.True(JwtSignals.Contains(Encode("{\"alg\":\"none\"}") + "." + Encode("{}") + "."),
                "Reconhecer JWT sem assinatura quando o algoritmo é none");
        }

        private static void RequiresTwoJsonObjectsAndAnAlgorithm()
        {
            foreach (string header in new[] { "{}", "{\"x\":{\"alg\":\"HS256\"}}", "{\"alg\":42}",
                    "{\"alg\":\"  \"}", "{\"alg\":\"none\"}", "{alg:'HS256'}", Header + "{}" })
                Check.True(!JwtSignals.Contains(Token(header, Claims)), "Recusar cabeçalho inválido");
            foreach (string claims in new[] { "[]", "null", "{x}", "{\"sub\":}", "{\"x\":12x}",
                    "{\"x\":\"\n\"}", "{\"x\":01}", "{\"x\":1,}", Claims + "{}" })
                Check.True(!JwtSignals.Contains(Token(Header, claims)), "Recusar conteúdo inválido");
            Check.True(!JwtSignals.Contains("eyJabc.def.ghi config.usuario.credencial"),
                "Pontos e prefixos não bastam para identificar um JWT");
            Check.True(!JwtSignals.Contains(Encode(Header) + ".e31." + Signature),
                "Recusar bits residuais na codificação Base64URL de um objeto vazio");
        }

        private static void RejectsPartialTokens()
        {
            string prefix = Encode(Header) + "." + Encode(Claims) + ".";
            foreach (string signature in new[] { "", "abc", new string('A', 17), Signature + "=", Signature + ".more" })
                Check.True(!JwtSignals.Contains(prefix + signature), "Recusar assinatura ausente ou incompleta");
            Check.True(!JwtSignals.Contains("config." + prefix + Signature), "Ignorar trecho de expressão pontuada");
            Check.True(!JwtSignals.Contains("_" + prefix + Signature), "Não extrair parte de um identificador");
        }

        private static void ContinuesAfterInvalidCandidates()
        {
            string large = Token(Header, "{\"x\":\"" + new string('x', 100000) + "\"}");
            string malformed = Token(Header, "{\"abc\":0,0] , -u}");
            Check.True(JwtSignals.Contains(large + "\n" + malformed + "\n" + Sample()),
                "Continuar a procurar após conteúdos excessivos ou inválidos");
        }

        private static string Token(string header, string claims)
        {
            return Encode(header) + "." + Encode(claims) + "." + Signature;
        }

        private static string Encode(string text)
        {
            return Convert.ToBase64String(Encoding.UTF8.GetBytes(text)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        }
    }
}

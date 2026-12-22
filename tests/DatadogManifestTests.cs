using System;
using System.IO;
using System.Text;
using System.Threading;

namespace DevShield
{
    internal static class DatadogManifestTests
    {
        public static void Run()
        {
            ComparePythonVersions();
            var npm = Parse(@"{""@demo/sample"":null,""demo"":[""1.2.3"",""1.0.0-BETA""]}", "npm");
            Check.True(npm.Contains(new Package("npm", "@demo/sample", "2.1.0")), "intenção maliciosa em qualquer versão");
            Check.True(npm.Contains(new Package("npm", "demo", "1.2.3")), "versão comprometida");
            Check.True(!npm.Contains(new Package("npm", "demo", "1.0.0-beta")), "versões distintas");
            Check.True(!npm.Contains(new Package("PyPI", "demo", "1.2.3")), "ecossistemas distintos");
            var escaped = Parse(@"{""@sample\/\u0061"":null,""__type"":[""1""]}", "npm");
            Check.True(escaped.Contains(new Package("npm", "@sample/a", "1")), "nome com escapes do JSON");
            Check.True(escaped.Contains(new Package("npm", "__type", "1")), "nomes reservados continuam como dados");
            var python = Parse(@"{""A_b"":[""1""],""a.b"":[""2""],""C_D"":null,""c.d"":[""0""]}", "PyPI");
            Check.Equal(2, python.Count, "nomes equivalentes contam uma vez");
            foreach (var version in new[] { "1", "2" })
                Check.True(python.Contains(new Package("PyPI", "A--b", version)), "versões dos aliases são reunidas");
            Check.True(python.Contains(new Package("PyPI", "c-d", "5")), "null anterior continua valendo");

            foreach (var json in new[] { "", "{}", "[]", "{'a':null}", "{a:null}", "{\"a\":null,}",
                "{\"a\":true}", "{\"a\":[1]}", "{\"a\":[[\"1\"]]}", "{\"a\":null}x", "{\"a\":null",
                "{\"a\":[]}", "{\"\":null}", "{\"bad name\":null}", "{\"bad\\tname\":null}",
                "{\"bad/name\":null}", "{\"a\":[\"\"]}", "{\"a\":[\"1 2\"]}", "{\"a\":[\"v\\u007f\"]}" })
            {
                bool invalid = false;
                try { Parse(json, "npm"); }
                catch (InvalidDataException) { invalid = true; }
                Check.True(invalid, "manifesto inválido rejeitado: " + json);
            }

            using (var stream = new MemoryStream(new byte[DatadogManifest.MaxBytes + 1]))
            {
                bool invalid = false;
                try { DatadogManifest.Read(stream, "npm", CancellationToken.None); }
                catch (InvalidDataException) { invalid = true; }
                Check.True(invalid && stream.Position == 0, "tamanho excedente rejeitado antes da leitura");
            }
        }

        private static void ComparePythonVersions()
        {
            var feed = Parse(@"{""pkg"":[""1.0"", ""v02!03.00Preview_01.rev-dev+Build_001"",
                ""3-alpha"", ""4_beta02"", ""5-02"", ""6+foo0100"", ""LOCAL""]}", "PyPI");
            foreach (string version in new[] { "1.0.0", "V01.00", "2!3rc1.post0.dev0+build.1", "3a0",
                "4b2", "05.post2", "v6.0+FOO0100", "LOCAL" })
                Check.True(feed.Contains(new Package("PyPI", "pkg", version)), "grafias equivalentes no PyPI: " + version);
            foreach (string version in new[] { "1+local", "3", "5", "6+foo100", "6", "local", "3rc1.post0.dev0+build.1" })
                Check.True(!feed.Contains(new Package("PyPI", "pkg", version)), "versões distintas no PyPI: " + version);
            Check.True(!Parse(@"{""pkg"":[""1.0""]}", "npm").Contains(new Package("npm", "pkg", "1.0.0")),
                "versões npm continuam literais");
            Check.Equal("v01.0", PythonPackages.Resolve("pkg", "v01.0").Version, "inventário preserva a versão declarada");
        }

        private static DatadogManifest Parse(string json, string ecosystem)
        {
            using (var stream = new MemoryStream(Encoding.UTF8.GetBytes(json)))
            {
                var result = DatadogManifest.Read(stream, ecosystem, CancellationToken.None);
                Check.True(stream.CanRead, "stream pertence ao chamador");
                return result;
            }
        }
    }
}

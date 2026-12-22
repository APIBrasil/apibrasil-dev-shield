using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Web.Script.Serialization;

namespace DevShield
{
    // O manifesto descreve pacotes inteiros (null) ou versões exatas comprometidas.
    internal sealed class DatadogManifest
    {
        public const int MaxBytes = 8 * 1024 * 1024;
        private const int MaxItems = 250000;
        private static readonly Regex PackageName = new Regex(@"\A(?:@[A-Za-z0-9_.-]+/)?[A-Za-z0-9_.-]+\z");
        private readonly string ecosystem;
        private readonly Dictionary<string, HashSet<string>> packages =
            new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);

        private DatadogManifest(string ecosystem) { this.ecosystem = ecosystem; }

        public int Count { get { return packages.Count; } }

        public bool Contains(Package package)
        {
            if (package == null || package.Ecosystem != ecosystem || String.IsNullOrEmpty(package.Name)) return false;
            HashSet<string> versions;
            return packages.TryGetValue(Name(package.Name), out versions) &&
                (versions == null || versions.Contains(VersionKey(package.Version)));
        }

        private string Name(string value)
        {
            return ecosystem == "PyPI" ? PythonPackages.NormalizeName(value) : value;
        }

        private string VersionKey(string value)
        {
            return ecosystem == "PyPI" ? PythonPackages.VersionKey(value) : value;
        }

        public static DatadogManifest Read(Stream stream, string ecosystem, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            if (ecosystem != "npm" && ecosystem != "PyPI") throw new ArgumentException("Ecossistema desconhecido.", "ecosystem");
            long length = stream.Length;
            if (length <= 0 || length > MaxBytes) throw InvalidManifest();
            string json;
            try
            {
                using (var reader = new BinaryReader(stream, Encoding.UTF8, true))
                {
                    var bytes = reader.ReadBytes((int)length);
                    if (bytes.Length != length || stream.ReadByte() != -1) throw InvalidManifest();
                    json = new UTF8Encoding(false, true).GetString(bytes);
                }
            }
            catch (DecoderFallbackException ex) { throw new InvalidDataException("Manifesto fora do formato UTF-8.", ex); }

            var manifest = new DatadogManifest(ecosystem);
            var document = new Document(json);
            document.Expect('{');
            do
            {
                token.ThrowIfCancellationRequested();
                string rawName = document.StringValue();
                if (!PackageName.IsMatch(rawName) || (ecosystem == "PyPI" && rawName[0] == '@'))
                    throw InvalidManifest();
                string name = manifest.Name(rawName);
                document.Expect(':');
                HashSet<string> versions;
                bool allVersions = manifest.packages.TryGetValue(name, out versions) && versions == null;
                if (document.TakeNull()) manifest.packages[name] = null;
                else
                {
                    document.Expect('[');
                    if (!allVersions && versions == null)
                        manifest.packages[name] = versions = new HashSet<string>(StringComparer.Ordinal);
                    do
                    {
                        token.ThrowIfCancellationRequested();
                        string version = document.StringValue();
                        foreach (char ch in version)
                            if (Char.IsWhiteSpace(ch) || Char.IsControl(ch)) throw InvalidManifest();
                        if (!allVersions) versions.Add(manifest.VersionKey(version));
                    } while (document.Take(','));
                    document.Expect(']');
                }
            } while (document.Take(','));
            document.Expect('}');
            if (!document.AtEnd) throw InvalidManifest();
            return manifest;
        }

        private static InvalidDataException InvalidManifest()
        {
            return new InvalidDataException("Formato inválido no manifesto de pacotes da Datadog.");
        }

        // A gramática aceita só os dois níveis documentados. Chaves como "__type" são nomes de pacote.
        private sealed class Document
        {
            private static readonly Regex JsonString = new Regex(
                @"\G""(?>[^""\\\x00-\x1f]+|\\(?:[""\\/bfnrt]|u[0-9A-Fa-f]{4}))*""");
            private const int MaxLiteralLength = 4096;
            private readonly JavaScriptSerializer strings = new JavaScriptSerializer();
            private readonly string json;
            private int position, items;

            public Document(string json)
            {
                this.json = json;
                if (json.Length > 0 && json[0] == '\uFEFF') position++;
            }

            private void SkipSpace()
            {
                while (position < json.Length)
                {
                    char ch = json[position];
                    if (ch != ' ' && ch != '\t' && ch != '\n' && ch != '\r') break;
                    position++;
                }
            }

            public bool AtEnd { get { SkipSpace(); return position == json.Length; } }

            public bool Take(char ch)
            {
                SkipSpace();
                if (position == json.Length || json[position] != ch) return false;
                position++;
                return true;
            }

            public void Expect(char ch)
            {
                if (!Take(ch)) throw InvalidManifest();
            }

            public bool TakeNull()
            {
                SkipSpace();
                if (String.CompareOrdinal(json, position, "null", 0, 4) != 0) return false;
                position += 4;
                return true;
            }

            public string StringValue()
            {
                SkipSpace();
                var match = JsonString.Match(json, position, Math.Min(MaxLiteralLength, json.Length - position));
                if (!match.Success || match.Length <= 2 || ++items > MaxItems)
                    throw InvalidManifest();
                position += match.Length;
                var raw = match.Value;
                // Apenas literais de texto já validados chegam ao desserializador, nunca objetos do feed.
                return raw.IndexOf('\\') < 0 ? raw.Substring(1, raw.Length - 2) : strings.Deserialize<string>(raw);
            }
        }
    }
}

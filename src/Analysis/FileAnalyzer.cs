using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace DevShield
{
    internal static class FileAnalyzer
    {
        internal enum Kind { Unsupported, Manifest, Lock, Requirements, Metadata, PathFile, Startup }

        // A classificação acompanha uma única leitura. A próxima mudança pode ter outro caminho ou outra função.
        internal struct Classification
        {
            public readonly Kind Type;
            public readonly Protection? Workspace;
            public readonly bool PackageFormat, Supported;

            public Classification(string path)
            {
                this = default(Classification);
                if (String.IsNullOrEmpty(path)) return;
                string fileName = Path.GetFileName(path);
                if (fileName.StartsWith(".env", StringComparison.OrdinalIgnoreCase)) return;
                string name = fileName.ToLowerInvariant();
                Type = Identify(path, name);
                PackageFormat = PackageFormats.SupportsName(fileName);
                bool inGit;
                Workspace = WorkspaceRules.Identify(path, name, out inGit);
                Supported = Workspace.HasValue || (!inGit && (Type != Kind.Unsupported || PackageFormat));
            }
        }

        public static bool IsInstallInput(string path)
        {
            if (String.IsNullOrEmpty(path)) return false;
            string name = Path.GetFileName(path);
            Kind kind = Identify(path, name.ToLowerInvariant());
            if (kind != Kind.Manifest && kind != Kind.Lock && kind != Kind.Requirements && !PackageFormats.SupportsName(name))
                return false;
            string relative = "\\" + path;
            return relative.IndexOf(@"\node_modules\", StringComparison.OrdinalIgnoreCase) < 0 &&
                relative.IndexOf(@"\vendor\", StringComparison.OrdinalIgnoreCase) < 0;
        }

        public static bool Supports(string path)
        {
            return new Classification(path).Supported;
        }

        public static FileReport Analyze(string path, string text, bool externalScript = false)
        {
            return Analyze(path, text, externalScript, null);
        }

        internal static FileReport Analyze(string path, string text, bool externalScript, Classification? classification, string digest = null)
        {
            var scan = new FileScan();
            try
            {
                var input = classification ?? new Classification(path);
                Kind kind = input.Type;
                if (!externalScript && !input.Supported) return scan.Report;
                if (text == null)
                {
                    scan.Report.Warning = "Não foi possível ler o conteúdo do arquivo.";
                    return scan.Report;
                }
                if (text.Length > 0 && text[0] == '\uFEFF') text = text.TrimStart('\uFEFF');
                if (input.Workspace.HasValue)
                {
                    var area = input.Workspace.Value;
                    if (kind == Kind.Unsupported || area == Protection.Extensions) scan.Report.Area = area;
                    if (scan.Report.Area != Protection.Credentials && digest == null) digest = Fingerprint(text);
                    scan.CredentialEvidence = digest;
                    WorkspaceRules.Read(path, text, scan, area);
                    if (area == Protection.Extensions) kind = Kind.Unsupported;
                }
                if (externalScript) ExternalScripts.Read(text, scan);
                if (input.PackageFormat) PackageFormats.Read(path, text, scan);
                switch (kind)
                {
                    case Kind.Manifest:
                    case Kind.Lock:
                        NodeManifest.Read(path, text, kind == Kind.Lock, scan);
                        break;
                    case Kind.Metadata:
                        PythonPackages.ReadMetadata(text, scan);
                        break;
                    case Kind.Requirements:
                        PythonPackages.ReadRequirements(text, scan);
                        break;
                    case Kind.PathFile:
                    case Kind.Startup:
                        PythonPackages.ReadStartup(text, kind == Kind.Startup, scan);
                        break;
                }
                if (scan.Report.Packages.Count > 0) PackageFormats.CheckNames(scan);
                if (scan.Report.Area != Protection.Credentials) scan.Report.Digest = digest ?? Fingerprint(text);
            }
            catch (RegexMatchTimeoutException)
            {
                scan.Report.Warning = "O limite de tempo de uma regra foi atingido. Verificação parcial.";
            }
            return scan.Report;
        }

        internal static string Fingerprint(string value)
        {
            using (var hash = SHA256.Create())
                return HexDigest(hash.ComputeHash(Encoding.UTF8.GetBytes(value)));
        }

        internal static string HexDigest(byte[] digest)
        {
            return BitConverter.ToString(digest).Replace("-", "");
        }

        private static Kind Identify(string path, string name)
        {
            if (name == "package.json") return Kind.Manifest;
            if (name == "package-lock.json" || name == "npm-shrinkwrap.json") return Kind.Lock;
            if (name.EndsWith(".pth", StringComparison.Ordinal)) return Kind.PathFile;
            if (name == "metadata" && Parent(path, name).EndsWith(".dist-info", StringComparison.Ordinal))
                return Kind.Metadata;
            if (name.EndsWith(".start", StringComparison.Ordinal) && Parent(path, name) == "site-packages")
                return Kind.Startup;
            if (name.EndsWith(".txt", StringComparison.Ordinal) &&
                (name == "requirements.txt" || name.StartsWith("requirements-", StringComparison.Ordinal)
                || name.StartsWith("requirements_", StringComparison.Ordinal)
                || name.StartsWith("requirements.", StringComparison.Ordinal)
                || name.EndsWith("-requirements.txt", StringComparison.Ordinal)
                || Parent(path, name) == "requirements"))
                return Kind.Requirements;
            return Kind.Unsupported;
        }

        private static readonly char[] Separators = { '\\', '/', ':' };

        private static string Parent(string path, string name)
        {
            // GetDirectoryName normaliza e copia todo o caminho. Só precisamos da pasta imediatamente anterior.
            int end = path.Length - name.Length - 1;
            if (end > 0 && path[end] != ':' && path[end - 1] != '.' && !Char.IsWhiteSpace(path[end - 1]))
            {
                int start = path.LastIndexOfAny(Separators, end - 1) + 1;
                if (end > start) return path.Substring(start, end - start).ToLowerInvariant();
            }
            return (Path.GetFileName(Path.GetDirectoryName(path)) ?? "").ToLowerInvariant();
        }
    }
}

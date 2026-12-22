using System;
using System.IO;
using System.Text.RegularExpressions;

namespace DevShield
{
    internal static class FileAnalyzer
    {
        private enum Kind { Unsupported, Manifest, Lock, Requirements, Metadata, PathFile, Startup }

        public static bool Supports(string path)
        {
            return Identify(path) != Kind.Unsupported;
        }

        public static FileReport Analyze(string path, string text)
        {
            var scan = new FileScan();
            try
            {
                Kind kind = Identify(path);
                if (kind == Kind.Unsupported) return scan.Report;
                if (text == null)
                {
                    scan.Report.Warning = "Não foi possível ler o conteúdo do arquivo.";
                    return scan.Report;
                }
                text = text.TrimStart('\uFEFF');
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
            }
            catch (RegexMatchTimeoutException)
            {
                scan.Report.Warning = "O limite de tempo de uma regra foi atingido. Verificação parcial.";
            }
            return scan.Report;
        }

        private static Kind Identify(string path)
        {
            if (String.IsNullOrEmpty(path)) return Kind.Unsupported;
            string name = Path.GetFileName(path).ToLowerInvariant();
            if (name == "package.json") return Kind.Manifest;
            if (name == "package-lock.json" || name == "npm-shrinkwrap.json") return Kind.Lock;
            if (name.EndsWith(".pth", StringComparison.Ordinal)) return Kind.PathFile;
            if (name == "metadata" && Parent(path).EndsWith(".dist-info", StringComparison.Ordinal))
                return Kind.Metadata;
            if (name.EndsWith(".start", StringComparison.Ordinal) && Parent(path) == "site-packages")
                return Kind.Startup;
            if (name.EndsWith(".txt", StringComparison.Ordinal) &&
                (name == "requirements.txt" || name.StartsWith("requirements-", StringComparison.Ordinal)
                || name.StartsWith("requirements_", StringComparison.Ordinal)
                || name.StartsWith("requirements.", StringComparison.Ordinal)
                || name.EndsWith("-requirements.txt", StringComparison.Ordinal)
                || Parent(path) == "requirements"))
                return Kind.Requirements;
            return Kind.Unsupported;
        }

        private static string Parent(string path)
        {
            return (Path.GetFileName(Path.GetDirectoryName(path)) ?? "").ToLowerInvariant();
        }
    }
}

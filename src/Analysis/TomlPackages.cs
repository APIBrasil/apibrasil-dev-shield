using System;
using System.IO;
using System.Text.RegularExpressions;

namespace DevShield
{
    // Lê somente a identidade do bloco [[package]]. Subtabelas também podem conter name e version.
    internal sealed class TomlPackages
    {
        private static readonly Regex Field = FileScan.Pattern(
            @"\A(name|version|source)\s*=\s*(['""])([^'""]*)\2\s*(?:#.*)?\z");
        private static readonly Regex PythonRegistry = FileScan.Pattern(
            @"\Asource\s*=\s*\{\s*registry\s*=\s*['""]https?://[^'""]+['""]\s*,?\s*\}\s*(?:#.*)?\z");
        internal static readonly Regex CrateName = FileScan.Pattern(@"\A[a-z0-9][a-z0-9_-]{0,63}\z");
        private string name;
        private string version;
        private string source;
        private bool ambiguous;
        private bool inPackage = true;

        public static void Read(string path, string text, FileScan scan)
        {
            bool cargo = Path.GetFileName(path).Equals("Cargo.lock", StringComparison.OrdinalIgnoreCase);
            TomlPackages current = null;
            foreach (string raw in PackageFormats.Lines(text, scan))
            {
                string line = raw.TrimStart();
                if (line == "[[package]]")
                {
                    if (current != null) current.Record(cargo, scan);
                    current = new TomlPackages();
                }
                else if (current != null) current.ReadLine(line);
            }
            if (current == null) scan.Report.Warning = PackageFormats.Invalid;
            else current.Record(cargo, scan);
        }

        private void ReadLine(string line)
        {
            if (line[0] == '[')
            {
                inPackage = false;
                if (line == "[package.source]") source = "external";
                return;
            }
            if (!inPackage) return;
            Match field = Field.Match(line);
            if (!field.Success)
            {
                if (line.StartsWith("source", StringComparison.Ordinal))
                    source = PythonRegistry.IsMatch(line) ? "registry" : "external";
                return;
            }
            string value = field.Groups[3].Value;
            switch (field.Groups[1].Value)
            {
                case "name": ambiguous |= name != null; name = value; break;
                case "version": ambiguous |= version != null; version = value; break;
                case "source": ambiguous |= source != null; source = value; break;
            }
        }

        private void Record(bool cargo, FileScan scan)
        {
            if (ambiguous || name == null || version == null)
            {
                scan.Report.Warning = PackageFormats.Invalid;
                return;
            }
            if (!cargo)
            {
                // Poetry omite a origem para o PyPI. O uv inclui uma tabela inline até para o projeto local.
                scan.Add(source == null || source == "registry" ? PythonPackages.Resolve(name, version) : null);
                return;
            }
            if (source == null) return;
            if (source != "registry+https://github.com/rust-lang/crates.io-index" &&
                source != "sparse+https://index.crates.io/")
            {
                scan.Report.Unresolved++;
                return;
            }
            var exact = NodeManifest.Resolve(name, version);
            scan.Add(exact != null && CrateName.IsMatch(name) && exact.Version == version
                ? new Package("crates.io", name, version) : null);
        }
    }
}

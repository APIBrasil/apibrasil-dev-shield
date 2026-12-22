using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;

namespace DevShield
{
    // Só editar o manifesto que originou o alerta, sem resolver dependências ou iniciar instaladores.
    internal static class DependencyRepair
    {
        private static readonly Regex Stable = FileScan.Pattern(@"\A(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){0,3}\z");
        private static readonly HashSet<string> Installed = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
            ".git", ".hg", ".svn", "node_modules", "vendor", "site-packages", "dist-packages", "__pypackages__",
            ".venv", "venv", ".tox", ".yarn", ".pnpm", ".cache", ".next"
        };
        private static readonly HashSet<string> Outputs = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
            "dist", "build", "obj", "target"
        };

        public static bool Supports(string relative, Package package, string target)
        {
            if (package == null || String.IsNullOrWhiteSpace(relative) || relative.Length > 260 ||
                relative.IndexOfAny(Path.GetInvalidPathChars()) >= 0 || relative.Contains(":")) return false;
            string[] parts = relative.Split('\\', '/');
            if (parts.Any(p => p.Length == 0 || p.TrimEnd(' ', '.') != p || Installed.Contains(p) || Outputs.Contains(p) ||
                p.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0)) return false;
            Version before, after;
            if (!Release(package.Version, out before) || !Release(target, out after) || after <= before) return false;
            string file = parts.Last().ToLowerInvariant();
            switch (package.Ecosystem)
            {
                case "npm":
                    return file == "package.json" && NodeManifest.Resolve(package.Name, package.Version) != null &&
                        NodeManifest.Resolve(package.Name, target) != null;
                case "Packagist":
                    return file == "composer.json" && ComposerPackages.Resolve(package.Name, package.Version) != null &&
                        ComposerPackages.Resolve(package.Name, target) != null;
                case "PyPI":
                    return file.EndsWith(".txt") && !file.StartsWith(".env", StringComparison.Ordinal) &&
                        !file.Contains("lock") && FileAnalyzer.IsInstallInput(relative) &&
                        PythonPackages.Resolve(package.Name, package.Version) != null;
                default:
                    return false;
            }
        }

        private static bool Release(string value, out Version version)
        {
            version = null;
            if (String.IsNullOrEmpty(value) || value.Length > 39 || !Stable.IsMatch(value)) return false;
            int components = value.Split('.').Length;
            while (components++ < 4) value += ".0";
            return Version.TryParse(value, out version);
        }

        private const int MaxBytes = 1024 * 1024;
        private static readonly UTF8Encoding Utf8 = new UTF8Encoding(false, true);
        private static readonly string[] NodeLocks = {
            "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb", "deno.lock"
        };
        private static readonly string[] PythonLocks = {
            "poetry.lock", "uv.lock", "Pipfile.lock", "pdm.lock", "pylock.toml", "requirements.lock", "constraints.txt"
        };
        private static readonly string[] ComposerLocks = { "composer.lock" };

        public static bool CanApply(string root, string relative, Package package, string target)
        {
            try
            {
                string path = Destination(root, relative, package, target);
                using (var file = Open(path, false)) return file.Length > 0 && file.Length <= MaxBytes;
            }
            catch (Exception error)
            {
                if (!LocalSource.Unavailable(error)) throw;
                return false;
            }
        }

        public static void Apply(string root, string relative, Package package, string target, string fingerprint)
        {
            try
            {
                string path = Destination(root, relative, package, target);
                using (var file = Open(path, true))
                {
                    if (file.Length == 0 || file.Length > MaxBytes) throw Refused();
                    byte[] original;
                    using (var reader = new BinaryReader(file, Utf8, true))
                        original = reader.ReadBytes((int)file.Length);
                    if (original.Length != file.Length) throw Refused();
                    string text = Utf8.GetString(original);
                    if (text.IndexOf('\0') >= 0) throw Refused();
                    bool bom = text[0] == '\uFEFF';
                    if (bom) text = text.Substring(1);
                    var before = Verify(path, text, package);
                    if (before.Digest + ":" + before.InstallDigest != fingerprint) throw Refused();
                    string changed = DependencyPin.Change(text, package, target);
                    var after = Verify(path, changed, new Package(package.Ecosystem, package.Name, target));
                    if (before.InstallDigest != after.InstallDigest) throw Refused();
                    byte[] bytes = Utf8.GetBytes(bom ? "\uFEFF" + changed : changed);
                    if (bytes.Length > MaxBytes || Destination(root, relative, package, target) != path) throw Refused();
                    CheckHandle(file.SafeFileHandle, path);
                    Write(file, original, bytes);
                }
            }
            catch (Exception error)
            {
                if (!LocalSource.Unavailable(error) && !(error is RegexMatchTimeoutException) && !(error is FormatException))
                    throw;
                throw Refused();
            }
        }

        private static FileReport Verify(string path, string text, Package package)
        {
            FileReport report = FileAnalyzer.Analyze(path, text);
            if (report.Warning.Length != 0 || report.Digest.Length != 64 || !report.Packages.Any(p => p.Key == package.Key))
                throw Refused();
            return report;
        }

        private static string Destination(string root, string relative, Package package, string target)
        {
            if (!Supports(relative, package, target) || !FolderIndex.IsLocal(root)) throw Refused();
            string boundary = Path.GetFullPath(root).TrimEnd('\\') + "\\";
            if (boundary.Split('\\').Any(Installed.Contains)) throw Refused();
            string path = Path.GetFullPath(Path.Combine(boundary, relative));
            if (!path.StartsWith(boundary, StringComparison.OrdinalIgnoreCase) ||
                !FolderIndex.IsLocal(Path.GetDirectoryName(path))) throw Refused();
            var locks = package.Ecosystem == "npm" ? NodeLocks : package.Ecosystem == "PyPI" ? PythonLocks : ComposerLocks;
            // Um workspace pode compartilhar o lock do diretório pai.
            for (var dir = new FileInfo(path).Directory; dir != null; dir = dir.Parent)
            {
                foreach (string name in locks) RequireAbsent(Path.Combine(dir.FullName, name));
                if (package.Ecosystem == "PyPI")
                    RequireAbsent(Path.Combine(dir.FullName, Path.GetFileNameWithoutExtension(path) + ".in"));
                if (String.Equals(dir.FullName.TrimEnd('\\') + "\\", boundary, StringComparison.OrdinalIgnoreCase))
                    return path;
            }
            throw Refused();
        }

        private static void RequireAbsent(string path)
        {
            try { File.GetAttributes(path); }
            catch (FileNotFoundException) { return; }
            throw Refused();
        }

        private static FileStream Open(string path, bool edit)
        {
            const uint read = 0x80000000, readWrite = 0xc0000000, openReparsePoint = 0x00200000;
            var handle = CreateFileW(@"\\?\" + path, edit ? readWrite : read, edit ? FileShare.None : FileShare.Read,
                IntPtr.Zero, FileMode.Open, openReparsePoint, IntPtr.Zero);
            try
            {
                CheckHandle(handle, path);
                return new FileStream(handle, edit ? FileAccess.ReadWrite : FileAccess.Read);
            }
            catch { handle.Dispose(); throw; }
        }

        private static void CheckHandle(SafeFileHandle handle, string path)
        {
            FileInformation file;
            if (handle.IsInvalid || !GetFileInformationByHandle(handle, out file) || file.Links != 1 ||
                (file.Attributes & (FileAttributes.Directory | FileAttributes.ReadOnly | FileAttributes.ReparsePoint)) != 0 ||
                !FolderIndex.MatchesPath(handle, path)) throw Refused();
        }

        // O identificador exclusivo impede trocar o arquivo entre validar e gravar, inclusive por renomeação.
        private static void Write(FileStream file, byte[] original, byte[] bytes)
        {
            if (bytes.Length > original.Length) file.SetLength(bytes.Length);
            try
            {
                file.Position = 0;
                file.Write(bytes, 0, bytes.Length);
                file.SetLength(bytes.Length);
                file.Flush(true);
            }
            catch (IOException)
            {
                file.Position = 0;
                file.Write(original, 0, original.Length);
                file.SetLength(original.Length);
                file.Flush(true);
                throw;
            }
        }

        internal static InvalidDataException Refused()
        {
            return new InvalidDataException("Não foi possível atualizar com segurança. Verifique o manifesto e os arquivos de lock.");
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct FileInformation
        {
            public FileAttributes Attributes;
            public System.Runtime.InteropServices.ComTypes.FILETIME Created, Accessed, Written;
            public uint Volume, SizeHigh, SizeLow, Links, IdHigh, IdLow;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern SafeFileHandle CreateFileW(string path, uint access, FileShare share, IntPtr security,
            FileMode mode, uint flags, IntPtr template);

        [DllImport("kernel32.dll")]
        private static extern bool GetFileInformationByHandle(SafeFileHandle handle, out FileInformation info);
    }
}

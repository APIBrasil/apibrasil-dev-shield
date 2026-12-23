using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace DevShield
{
    internal static class GitIgnore
    {
        private const int MaxBytes = 1024 * 1024;
        private static readonly Encoding Utf8 = new UTF8Encoding(false, true);

        // Sem o Git local, reconhecer as formas comuns, respeitando a última regra aplicável.
        public static bool HasRule(string root, string folder, ScanBudget budget = null)
        {
            var directory = new DirectoryInfo(folder);
            while (directory != null && (directory.FullName.TrimEnd('\\') + "\\").StartsWith(root, StringComparison.OrdinalIgnoreCase))
            {
                string path = Path.Combine(directory.FullName, ".gitignore");
                if (budget != null && budget.Excludes(path)) break;
                if (File.Exists(path))
                {
                    using (var stream = LocalSource.Open(path))
                    {
                        string relative = Path.Combine(folder, ".env").Substring(directory.FullName.TrimEnd('\\').Length + 1);
                        var decision = Rule(Read(stream), relative.Replace('\\', '/'));
                        if (decision.HasValue) return decision.Value;
                    }
                }
                var git = Path.Combine(directory.FullName, ".git");
                if (budget != null && budget.Excludes(git)) break;
                if (Directory.Exists(git) || File.Exists(git)) break;
                directory = directory.Parent;
            }
            return false;
        }

        private static bool? Rule(string text, string relative)
        {
            bool? result = null;
            using (var reader = new StringReader(text))
            {
                string line;
                while ((line = reader.ReadLine()) != null)
                {
                    string pattern = line.TrimEnd(' ');
                    bool negate = pattern.StartsWith("!", StringComparison.Ordinal);
                    if (negate) pattern = pattern.Substring(1);
                    if (pattern == ".env" || pattern == ".env*" || pattern == "**/.env" || pattern == "**/.env*" ||
                        pattern == "*" || pattern == ".*" || pattern == "/" + relative || pattern == relative ||
                        (relative == ".env" && pattern == "/.env*")) result = !negate;
                }
            }
            return result;
        }

        private static string Read(FileStream stream)
        {
            if (stream.Length > MaxBytes) throw new InvalidDataException();
            using (var reader = new StreamReader(stream, Utf8, false, 4096, true))
            {
                var text = reader.ReadToEnd();
                if (text.IndexOf('\0') >= 0) throw new InvalidDataException();
                return text.TrimStart('\uFEFF');
            }
        }

        private static string RulesPath(string folder, string relative)
        {
            string root = Path.GetFullPath(folder).TrimEnd('\\') + "\\";
            if (String.IsNullOrWhiteSpace(relative) || Path.IsPathRooted(relative) || relative.Contains(":") ||
                Array.Exists(relative.Split('\\', '/'), part => part == "." || part == ".." || part.Length == 0) ||
                !Path.GetFileName(relative).Equals(".env", StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException();
            string env = Path.GetFullPath(Path.Combine(root, relative));
            string parent = Path.GetDirectoryName(env);
            if (!env.StartsWith(root, StringComparison.OrdinalIgnoreCase) ||
                env.IndexOf(@"\.git\", StringComparison.OrdinalIgnoreCase) >= 0 ||
                !FolderIndex.IsLocal(parent) || !File.Exists(env) ||
                (File.GetAttributes(env) & FileAttributes.ReparsePoint) != 0) throw new InvalidDataException();

            return Path.Combine(parent, ".gitignore");
        }

        internal static string Preview(string folder, string relative)
        {
            string path = RulesPath(folder, relative);
            try
            {
                using (var input = LocalSource.Open(path)) return FileAnalyzer.Fingerprint(Read(input));
            }
            catch (FileNotFoundException) { return ""; }
        }

        public static string Repair(string folder, string relative, string expected = null)
        {
            string path = RulesPath(folder, relative);
            // Se o usuário confirmou a criação, não anexar a regra a um arquivo que surgiu na espera.
            var mode = expected == null ? FileMode.OpenOrCreate : expected == "" ? FileMode.CreateNew : FileMode.Open;
            // Segurar o mesmo arquivo exclusivo da validação até a escrita. Nunca truncar nem seguir links.
            const uint readWrite = 0xc0000000, openReparsePoint = 0x00200000;
            using (var handle = CreateFileW(@"\\?\" + path, readWrite, FileShare.None, IntPtr.Zero,
                mode, openReparsePoint, IntPtr.Zero))
            {
                FileInformation file;
                if (handle.IsInvalid || !GetFileInformationByHandle(handle, out file) || file.Links != 1 ||
                    (file.Attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != 0 ||
                    !FolderIndex.MatchesPath(handle, path)) throw new InvalidDataException();
                using (var stream = new FileStream(handle, FileAccess.ReadWrite))
                {
                    string text = Read(stream);
                    if (!String.IsNullOrEmpty(expected) && FileAnalyzer.Fingerprint(text) != expected)
                        throw new InvalidDataException();
                    // Uma negação com curinga pode desfazer uma regra antiga. Só a última linha é inequívoca.
                    string last = text.TrimEnd('\n', '\r', ' ');
                    last = last.Substring(last.LastIndexOf('\n') + 1);
                    if (last == "/.env" || last == ".env") return path;
                    string newline = text.Contains("\n") && !text.Contains("\r\n") ? "\n" : "\r\n";
                    bool needsBreak = text.Length > 0 && !text.EndsWith("\n", StringComparison.Ordinal);
                    var bytes = Utf8.GetBytes((needsBreak ? newline : "") + "/.env" + newline);
                    if (stream.Length + bytes.Length > MaxBytes) throw new InvalidDataException();
                    stream.Seek(0, SeekOrigin.End);
                    stream.Write(bytes, 0, bytes.Length);
                    stream.Flush(true);
                }
            }
            return path;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct FileInformation
        {
            public FileAttributes Attributes;
            public System.Runtime.InteropServices.ComTypes.FILETIME Created, Accessed, Written;
            public uint Volume, SizeHigh, SizeLow, Links, IdHigh, IdLow;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern SafeFileHandle CreateFileW(string path, uint access, FileShare share,
            IntPtr security, FileMode mode, uint flags, IntPtr template);

        [DllImport("kernel32.dll")]
        private static extern bool GetFileInformationByHandle(SafeFileHandle handle, out FileInformation info);
    }
}

using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Security;
using System.Text;
using System.Threading;
using Microsoft.Win32.SafeHandles;

namespace DevShield
{
    // Só a tarefa de leitura altera o índice. A janela recebe uma cópia dos resultados.
    internal sealed class FolderIndex
    {
        private const int MaxBytes = 8 * 1024 * 1024;
        private const int MaxFiles = 60000;
        private const int MaxDirectories = 350000;
        private const uint FileFlagBackupSemantics = 0x02000000;
        private const string DevicePrefix = @"\\?\";
        private readonly HashSet<string> failures = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        public readonly Dictionary<string, FileReport> Files =
            new Dictionary<string, FileReport>(StringComparer.OrdinalIgnoreCase);
        public readonly string Root;
        private bool truncated;
        public int Incomplete { get { return failures.Count + (truncated ? 1 : 0); } }

        public FolderIndex(string folder)
        {
            Root = Path.GetFullPath(folder).TrimEnd('\\') + "\\";
            if (!IsLocal(Root)) throw new ArgumentException("Escolha uma pasta local sem links ou junções.");
        }

        public static bool IsLocal(string path)
        {
            if (string.IsNullOrWhiteSpace(path) || path.Length < 3 || path[1] != ':' || path[2] != '\\') return false;
            var directory = new DirectoryInfo(path);
            var drive = new DriveInfo(directory.Root.FullName);
            if (drive.DriveType != DriveType.Fixed && drive.DriveType != DriveType.Removable) return false;
            for (; directory != null; directory = directory.Parent)
                if (!directory.Exists || (directory.Attributes & FileAttributes.ReparsePoint) != 0) return false;
            return true;
        }

        public void Update(string[] changes, CancellationToken token)
        {
            if (changes == null)
            {
                Files.Clear();
                failures.Clear();
                truncated = false;
                if (!IsLocal(Root)) throw new IOException("Pasta indisponível.");
                Walk(token);
                return;
            }
            foreach (var change in changes)
            {
                token.ThrowIfCancellationRequested();
                try
                {
                    string path = Path.GetFullPath(change);
                    if (!path.StartsWith(Root, StringComparison.OrdinalIgnoreCase)) continue;
                    Files.Remove(path);
                    failures.Remove(path);
                    if (!FileAnalyzer.Supports(path)) continue;
                    if (!IsLocal(Path.GetDirectoryName(path))) continue;
                    Read(new FileInfo(path));
                }
                catch (FileNotFoundException) { /* A exclusão já retirou o item do índice. */ }
                catch (DirectoryNotFoundException) { /* A instalação removeu o diretório. */ }
                catch (Exception error) { if (!Recoverable(error)) throw; failures.Add(change); }
            }
        }

        private void Walk(CancellationToken token)
        {
            var directories = new Stack<DirectoryInfo>();
            directories.Push(new DirectoryInfo(Root));
            int seen = 1;
            while (directories.Count > 0)
            {
                token.ThrowIfCancellationRequested();
                var current = directories.Pop();
                try
                {
                    if (!CheckDirectory(current)) { failures.Add(current.FullName); continue; }
                    foreach (var entry in current.EnumerateFileSystemInfos())
                    {
                        token.ThrowIfCancellationRequested();
                        if ((entry.Attributes & FileAttributes.ReparsePoint) != 0) continue;
                        var directory = entry as DirectoryInfo;
                        if (directory != null)
                        {
                            if (IgnoredDirectory(directory.Name)) continue;
                            if (++seen > MaxDirectories) { truncated = true; return; }
                            directories.Push(directory);
                        }
                        else if (FileAnalyzer.Supports(entry.FullName))
                        {
                            try { Read((FileInfo)entry); }
                            catch (Exception error) { if (!Recoverable(error)) throw; failures.Add(entry.FullName); }
                            if (Files.Count >= MaxFiles) { truncated = true; return; }
                        }
                    }
                }
                catch (Exception error) { if (!Recoverable(error)) throw; failures.Add(current.FullName); }
            }
        }

        internal static bool IgnoredDirectory(string name)
        {
            return name.Equals(".git", StringComparison.OrdinalIgnoreCase)
                || name.Equals(".hg", StringComparison.OrdinalIgnoreCase)
                || name.Equals(".svn", StringComparison.OrdinalIgnoreCase)
                || name.Equals("__pycache__", StringComparison.OrdinalIgnoreCase);
        }

        private bool CheckDirectory(DirectoryInfo directory)
        {
            // Uma subpasta pode ter sido substituída desde a enumeração do diretório pai.
            directory.Refresh();
            if (!directory.Exists || (directory.Attributes & FileAttributes.ReparsePoint) != 0) return false;
            string path = directory.FullName;
            if (path.Length > 3) path = path.TrimEnd('\\');
            using (var handle = CreateFileW(DevicePrefix + path, 0, FileShare.ReadWrite | FileShare.Delete,
                IntPtr.Zero, FileMode.Open, FileFlagBackupSemantics, IntPtr.Zero))
                return MatchesDestination(handle, path);
        }

        private bool MatchesDestination(SafeFileHandle handle, string path)
        {
            if (handle.IsInvalid) return false;
            string expected = path.TrimEnd('\\');
            if (!(expected + "\\").StartsWith(Root, StringComparison.OrdinalIgnoreCase)) return false;
            // O caminho resolvido deve ser o próprio destino solicitado, inclusive após seguir junções.
            var actual = new StringBuilder(DevicePrefix.Length + expected.Length + 2);
            uint length = GetFinalPathNameByHandleW(handle, actual, (uint)actual.Capacity, 0);
            return length > 0 && length < actual.Capacity &&
                String.Equals(actual.ToString().TrimEnd('\\'), DevicePrefix + expected, StringComparison.OrdinalIgnoreCase);
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern SafeFileHandle CreateFileW(string name, uint access, FileShare share,
            IntPtr security, FileMode mode, uint flags, IntPtr template);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern uint GetFinalPathNameByHandleW(SafeFileHandle handle, StringBuilder path,
            uint capacity, uint flags);

        private void Read(FileInfo file)
        {
            file.Refresh();
            if (file.Attributes == (FileAttributes)(-1))
            {
                File.GetAttributes(file.FullName);
                return;
            }
            if ((file.Attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != 0) return;
            if (Files.Count >= MaxFiles) { truncated = true; return; }
            if (file.Length > MaxBytes) { failures.Add(file.FullName); return; }
            using (var stream = new FileStream(file.FullName, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete))
                ReadOpened(file.FullName, stream);
        }

        internal void ReadOpened(string path, FileStream stream)
        {
            if (!MatchesDestination(stream.SafeFileHandle, path)) { failures.Add(path); return; }
            if (stream.Length > MaxBytes) { failures.Add(path); return; }
            using (var reader = new StreamReader(stream, Encoding.UTF8, true, 4096, true))
            {
                var report = FileAnalyzer.Analyze(path, reader.ReadToEnd());
                Files[path] = report;
                if (!String.IsNullOrEmpty(report.Warning)) failures.Add(path);
            }
        }

        private static bool Recoverable(Exception error)
        {
            return error is IOException || error is UnauthorizedAccessException || error is SecurityException ||
                error is ArgumentException || error is NotSupportedException || error is FormatException ||
                error is System.Text.RegularExpressions.RegexMatchTimeoutException;
        }
    }
}

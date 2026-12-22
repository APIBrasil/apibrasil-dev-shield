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
        private const int MinTextBuffer = 128, DefaultBuffer = 4096;
        private const int SmallFileBytes = 32 * 1024;
        private byte[] readBuffer;
        private const int MaxBytes = 8 * 1024 * 1024;
        private const string TooLarge = "Ignorado por exceder 8 MiB";
        private const string ReadError = "Não foi possível ler o arquivo";
        private readonly Action<string,string,string> log;
        private ScanProgress progress;
        private string cacheDirectory;
        private AnalysisCache cache;
        private HashSet<string> scripts = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private const int MaxFiles = 60000;
        private const int MaxDirectories = 350000;
        private const uint FileFlagBackupSemantics = 0x02000000;
        private const string DevicePrefix = @"\\?\";
        private readonly HashSet<string> failures = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        public readonly Dictionary<string, FileReport> Files =
            new Dictionary<string, FileReport>(StringComparer.OrdinalIgnoreCase);
        public readonly string Root;
        public readonly EnvironmentFiles Environments;
        private bool truncated;
        public int Incomplete { get { return failures.Count + (truncated ? 1 : 0); } }

        public FolderIndex(string folder, Action<string,string,string> log = null)
        {
            this.log = log;
            Root = Path.GetFullPath(folder).TrimEnd('\\') + "\\";
            Environments = new EnvironmentFiles(Root);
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

        public void EnableCache(string directory) { cacheDirectory = directory; }

        internal void ReadBatches(CancellationToken token, ScanProgress batch, int batchSize, Action onBatch)
        {
            token.ThrowIfCancellationRequested();
            if (!IsLocal(Root)) throw new IOException("Pasta indisponível.");
            Reset();
            progress = batch;
            progress.Begin();
            try { Walk(token, batchSize, onBatch); }
            finally
            {
                progress.End();
                progress = null;
                Reset();
            }
        }

        private void Reset()
        {
            Files.Clear();
            Environments.Clear();
            failures.Clear();
            scripts.Clear();
            truncated = false;
        }

        public void Update(string[] changes, CancellationToken token, ScanProgress batch = null)
        {
            progress = batch;
            if (progress != null) progress.Begin();
            try { UpdateFiles(changes, token); }
            finally
            {
                if (progress != null) progress.End();
                progress = null;
                if (cache != null) cache.Dispose();
                cache = null;
            }
        }

        private void UpdateFiles(string[] changes, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            if (changes == null)
            {
                Reset();
                if (!IsLocal(Root)) throw new IOException("Pasta indisponível.");
                if (cacheDirectory != null) cache = AnalysisCache.Open(cacheDirectory, Root, log);
                Walk(token);
                RefreshScripts(token);
                token.ThrowIfCancellationRequested();
                if (cache != null) cache.Finish();
                return;
            }
            bool referencesChanged = false;
            foreach (var change in changes)
            {
                token.ThrowIfCancellationRequested();
                string name = Path.GetFileName(change);
                if (EnvironmentFiles.Related(change))
                {
                    Environments.Changed(Path.GetFullPath(change), token);
                    continue;
                }
                referencesChanged |= String.Equals(name, "package.json", StringComparison.OrdinalIgnoreCase)
                    || String.Equals(name, "composer.json", StringComparison.OrdinalIgnoreCase);
                RefreshFile(change);
            }
            if (referencesChanged) RefreshScripts(token);
        }

        private void RefreshScripts(CancellationToken token, HashSet<string> published = null)
        {
            var next = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var pair in Files)
                foreach (var script in pair.Value.Scripts)
                {
                    token.ThrowIfCancellationRequested();
                    try
                    {
                        var parent = Path.GetDirectoryName(pair.Key).TrimEnd('\\') + "\\";
                        string path = Path.GetFullPath(Path.Combine(parent, script));
                        if (!path.StartsWith(parent, StringComparison.OrdinalIgnoreCase))
                            Fail(pair.Key, "Referência de script fora da pasta do pacote");
                        else if (path.IndexOf("\\" + PackageQuarantine.DirectoryName + "\\", StringComparison.OrdinalIgnoreCase) >= 0)
                            Fail(pair.Key, "Referência de script na quarentena");
                        else if (published == null || !published.Contains(path)) next.Add(path);
                    }
                    catch (Exception error) { if (!Recoverable(error)) throw; Fail(pair.Key, "Referência de script inválida"); }
                    if (next.Count >= MaxFiles) { LimitReached("Limite de scripts atingido"); return; }
                }
            var delta = new HashSet<string>(scripts, StringComparer.OrdinalIgnoreCase);
            delta.SymmetricExceptWith(next);
            scripts = next;
            foreach (var path in delta)
            {
                token.ThrowIfCancellationRequested();
                RefreshFile(path);
            }
        }

        private void RefreshFile(string change)
        {
            string path = change;
            bool known = false;
            try
            {
                path = Path.GetFullPath(change);
                if (!path.StartsWith(Root, StringComparison.OrdinalIgnoreCase)) return;
                known = Files.Remove(path);
                if (failures.Remove(path)) known = true;
                var input = new FileAnalyzer.Classification(path);
                if (!scripts.Contains(path) && !input.Supported)
                {
                    if (known) LogRemoval(path);
                    return;
                }
                if (IsLocal(Path.GetDirectoryName(path))) Read(new FileInfo(path), input);
                else if (known) LogRemoval(path);
                else Log("Atenção", path, "Pasta indisponível ou com link");
            }
            catch (FileNotFoundException) { if (known) LogRemoval(path); }
            catch (DirectoryNotFoundException) { if (known) LogRemoval(path); }
            catch (Exception error) { if (!Recoverable(error)) throw; Fail(path, ReadError); }
            if (scripts.Contains(path) && !Files.ContainsKey(path)) Fail(path, "Script de instalação indisponível");
        }

        private void LogRemoval(string path)
        {
            Log("Remoção", path, "Arquivo retirado do índice");
        }

        private void Fail(string path, string reason)
        {
            if (!failures.Add(path)) return;
            if (progress != null) progress.Incomplete(Relative(path));
            Log("Atenção", path, reason);
        }

        private void LimitReached(string reason)
        {
            if (truncated) return;
            truncated = true;
            if (progress != null) progress.Incomplete("");
            Log("Atenção", Root, reason);
        }

        private string Relative(string path)
        {
            return path != null && path.StartsWith(Root, StringComparison.OrdinalIgnoreCase)
                ? path.Substring(Root.Length) : "";
        }

        private void Log(string kind, string path, string detail)
        {
            if (log != null) log(kind, Relative(path), detail);
        }

        private void Walk(CancellationToken token, int batchSize = MaxFiles, Action onBatch = null)
        {
            var directories = new Stack<DirectoryInfo>();
            var automation = new Stack<DirectoryInfo>();
            var dependencies = new Stack<DirectoryInfo>();
            directories.Push(new DirectoryInfo(Root));
            var publishedScripts = onBatch == null ? null : new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            int seen = 1, environments = 0;
            bool published = false;
            while (automation.Count + directories.Count + dependencies.Count > 0)
            {
                token.ThrowIfCancellationRequested();
                var current = automation.Count > 0 ? automation.Pop() :
                    directories.Count > 0 ? directories.Pop() : dependencies.Pop();
                foreach (var entry in Entries(current))
                {
                    token.ThrowIfCancellationRequested();
                    try
                    {
                        if ((entry.Attributes & FileAttributes.ReparsePoint) != 0)
                        {
                            if (entry is FileInfo && FileAnalyzer.Supports(entry.FullName))
                                Log("Atenção", entry.FullName, "Link ignorado");
                            continue;
                        }
                        var directory = entry as DirectoryInfo;
                        if (directory != null)
                        {
                            if (IgnoredDirectory(directory.Name) ||
                                (current.Name.Equals(".git", StringComparison.OrdinalIgnoreCase) &&
                                 !directory.Name.Equals("hooks", StringComparison.OrdinalIgnoreCase)) ||
                                IsGitHooks(current)) continue;
                            if (onBatch == null && ++seen > MaxDirectories) { LimitReached("Limite de pastas atingido"); return; }
                            // Em raízes grandes, examinar automações e projetos antes das árvores instaladas.
                            if (directory.Name.Equals(".github", StringComparison.OrdinalIgnoreCase) ||
                                directory.Name.Equals(".workflows", StringComparison.OrdinalIgnoreCase) ||
                                current.Name.Equals(".github", StringComparison.OrdinalIgnoreCase))
                                automation.Push(directory);
                            else if (directory.Name.Equals("vendor", StringComparison.OrdinalIgnoreCase) ||
                                directory.Name.Equals("node_modules", StringComparison.OrdinalIgnoreCase) ||
                                directory.Name.Equals(".venv", StringComparison.OrdinalIgnoreCase))
                                dependencies.Push(directory);
                            else directories.Push(directory);
                        }
                        else if (entry.Name.Equals(".env", StringComparison.OrdinalIgnoreCase))
                        {
                            environments++;
                            Environments.Check(entry.FullName, token);
                        }
                        else
                        {
                            var input = new FileAnalyzer.Classification(entry.FullName);
                            if (!input.Supported || (publishedScripts != null && publishedScripts.Contains(entry.FullName))) continue;
                            Read((FileInfo)entry, input);
                        }
                    }
                    catch (Exception error) { if (!Recoverable(error)) throw; Fail(entry.FullName, ReadError); }
                    if (Files.Count < MaxFiles) continue;
                    if (onBatch == null) { LimitReached("Limite de arquivos atingido"); return; }
                    LimitReached("Pasta dividida entre lotes. Algumas relações entre arquivos podem ficar incompletas.");
                    PublishBatch(token, publishedScripts, onBatch);
                    published = true;
                    environments = 0;
                }
                // Manifestos e locks vizinhos precisam chegar juntos à resolução das versões.
                if (onBatch == null || Files.Count + Incomplete + environments < batchSize) continue;
                PublishBatch(token, publishedScripts, onBatch);
                published = true;
                environments = 0;
            }
            if (onBatch != null && (!published || Files.Count + Incomplete + environments > 0))
                PublishBatch(token, publishedScripts, onBatch);
        }

        private void PublishBatch(CancellationToken token, HashSet<string> publishedScripts, Action onBatch)
        {
            token.ThrowIfCancellationRequested();
            RefreshScripts(token, publishedScripts);
            token.ThrowIfCancellationRequested();
            progress.End();
            onBatch();
            token.ThrowIfCancellationRequested();
            // Um manifesto pode ter antecipado a leitura de um script em outra subpasta.
            foreach (var script in scripts)
                if (Files.ContainsKey(script)) publishedScripts.Add(script);
            Reset();
            progress.Begin();
        }

        // Falhas ao abrir a pasta ou obter a próxima entrada não invalidam as outras pastas da fila.
        private IEnumerable<FileSystemInfo> Entries(DirectoryInfo current)
        {
            IEnumerator<FileSystemInfo> reader;
            try
            {
                if (!CheckDirectory(current)) { Fail(current.FullName, "Pasta indisponível ou redirecionada"); yield break; }
                reader = current.EnumerateFileSystemInfos().GetEnumerator();
            }
            catch (Exception error)
            {
                if (!Recoverable(error)) throw;
                Fail(current.FullName, "Não foi possível ler a pasta");
                yield break;
            }
            using (reader)
            {
                while (true)
                {
                    try { if (!reader.MoveNext()) yield break; }
                    catch (Exception error)
                    {
                        if (!Recoverable(error)) throw;
                        Fail(current.FullName, "Não foi possível ler a pasta");
                        yield break;
                    }
                    yield return reader.Current;
                }
            }
        }

        internal static bool IgnoredDirectory(string name)
        {
            return name.Equals(".hg", StringComparison.OrdinalIgnoreCase)
                || name.Equals(PackageQuarantine.DirectoryName, StringComparison.OrdinalIgnoreCase)
                || name.Equals(".svn", StringComparison.OrdinalIgnoreCase)
                || name.Equals("__pycache__", StringComparison.OrdinalIgnoreCase);
        }

        private static bool IsGitHooks(DirectoryInfo current)
        {
            return current.Name.Equals("hooks", StringComparison.OrdinalIgnoreCase) && current.Parent != null &&
                current.Parent.Name.Equals(".git", StringComparison.OrdinalIgnoreCase);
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
            return MatchesPath(handle, expected);
        }

        internal static bool MatchesPath(SafeFileHandle handle, string expected)
        {
            if (handle.IsInvalid) return false;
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

        private static int TextBufferSize(long length)
        {
            return (int)Math.Max(MinTextBuffer, Math.Min(length, DefaultBuffer));
        }

        private void Read(FileInfo file, FileAnalyzer.Classification input)
        {
            file.Refresh();
            if (file.Attributes == (FileAttributes)(-1))
            {
                File.GetAttributes(file.FullName);
                return;
            }
            if ((file.Attributes & FileAttributes.Directory) != 0) return;
            if ((file.Attributes & FileAttributes.ReparsePoint) != 0) { Log("Atenção", file.FullName, "Link ignorado"); return; }
            if (Files.Count >= MaxFiles) { LimitReached("Limite de arquivos atingido"); return; }
            if (file.Length > MaxBytes)
            {
                Fail(file.FullName, TooLarge);
                return;
            }
            int bufferSize = TextBufferSize(file.Length);
            using (var stream = new FileStream(file.FullName, FileMode.Open, FileAccess.Read,
                FileShare.Read | FileShare.Delete, bufferSize))
                ReadOpened(file.FullName, stream, input);
        }

        internal void ReadOpened(string path, FileStream stream, FileAnalyzer.Classification? classification = null)
        {
            if (!MatchesDestination(stream.SafeFileHandle, path)) { Fail(path, "Destino do arquivo não confirmado"); return; }
            var input = classification ?? new FileAnalyzer.Classification(path);
            long length = stream.Length;
            if (length > MaxBytes) { Fail(path, TooLarge); return; }
            string text = ReadText(stream, length);
            bool script = scripts.Contains(path);
            bool reused = false;
            var report = cache == null ? FileAnalyzer.Analyze(path, text, script, input)
                : cache.Analyze(path, text, script, input, out reused);
            Record(path, report, reused);
        }

        private string ReadText(FileStream stream, long length)
        {
            if (length == 0) return "";
            if (length > SmallFileBytes) return DecodeStream(stream, length);
            if (readBuffer == null) readBuffer = new byte[SmallFileBytes];
            try
            {
                int count = 0;
                while (count < length)
                {
                    int read = stream.Read(readBuffer, count, (int)length - count);
                    if (read == 0) throw new EndOfStreamException();
                    count += read;
                }
                // Sem BOM e com fim ASCII, decodificar direto para a string final. O StreamReader
                // continua responsável pelas outras codificações e por sequências finais truncadas.
                if (readBuffer[0] > 0 && readBuffer[0] < 128 && readBuffer[count - 1] < 128)
                    return Encoding.UTF8.GetString(readBuffer, 0, count);
                using (var bytes = new MemoryStream(readBuffer, 0, count, false))
                    return DecodeStream(bytes, length);
            }
            finally { Array.Clear(readBuffer, 0, (int)length); }
        }

        private static string DecodeStream(Stream stream, long length)
        {
            using (var reader = new StreamReader(stream, Encoding.UTF8, true, TextBufferSize(length), true))
                return reader.ReadToEnd();
        }

        private void Record(string path, FileReport report, bool reused)
        {
            Files[path] = report;
            if (progress != null || log != null)
            {
                string relative = Relative(path);
                if (progress != null) progress.Record(relative, report);
                if (log != null) log("Leitura", relative, (reused ? "Análise reaproveitada · " : "") + Describe(report));
            }
            if (!String.IsNullOrEmpty(report.Warning)) Fail(path, "Análise parcial do conteúdo");
        }

        private static string Describe(FileReport report)
        {
            if (report.Area == Protection.Scripts) return "Script analisado";
            int count = report.Packages.Count;
            if (count == 0 && report.Unresolved == 0) return "Arquivo analisado";
            string exact = count == 1 ? "1 versão exata" : count + " versões exatas";
            return report.Unresolved == 0 ? exact : exact + " · " + report.Unresolved + " sem versão exata";
        }

        private static bool Recoverable(Exception error)
        {
            return error is IOException || error is UnauthorizedAccessException || error is SecurityException ||
                error is ArgumentException || error is NotSupportedException || error is FormatException ||
                error is System.Text.RegularExpressions.RegexMatchTimeoutException;
        }
    }
}

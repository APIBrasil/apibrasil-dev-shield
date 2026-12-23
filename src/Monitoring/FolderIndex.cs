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
        [ThreadStatic] private static byte[] readBuffer;
        private const int MaxBytes = 8 * 1024 * 1024;
        private const string TooLarge = "Ignorado por exceder 8 MiB";
        private const string ReadError = "Não foi possível ler o arquivo";
        private readonly Action<string,string,string> log;
        internal readonly ScanBudget Budget;
        private ScanProgress progress;
        private string cacheDirectory;
        private AnalysisCache cache;
        private HashSet<string> scripts = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> certificates = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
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
        public int Incomplete { get { return failures.Count + Environments.Incomplete + (truncated ? 1 : 0); } }

        public FolderIndex(string folder, Action<string,string,string> log = null, Settings settings = null)
        {
            Budget = new ScanBudget(settings);
            this.log = log;
            Root = Path.GetFullPath(folder).TrimEnd('\\') + "\\";
            Environments = new EnvironmentFiles(Root, Budget);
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
            try
            {
                OpenCache();
                Walk(token, batchSize, onBatch);
                token.ThrowIfCancellationRequested();
                if (cache != null) cache.Finish();
            }
            finally
            {
                progress.End();
                progress = null;
                CloseCache();
                Reset();
            }
        }

        private void OpenCache()
        {
            if (cacheDirectory != null) cache = AnalysisCache.Open(cacheDirectory, Root, log, Budget.CacheScope);
        }

        private void CloseCache()
        {
            if (cache != null) cache.Dispose();
            cache = null;
        }

        private void Reset()
        {
            Files.Clear();
            Environments.Clear();
            failures.Clear();
            certificates.Clear();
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
                CloseCache();
            }
        }

        private void UpdateFiles(string[] changes, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            if (changes == null)
            {
                Reset();
                if (!IsLocal(Root)) throw new IOException("Pasta indisponível.");
                OpenCache();
                Walk(token);
                RefreshScripts(token);
                token.ThrowIfCancellationRequested();
                if (cache != null) cache.Finish();
                return;
            }
            bool referencesChanged = false;
            var recheck = new HashSet<string>(certificates, StringComparer.OrdinalIgnoreCase);
            foreach (var change in changes)
            {
                token.ThrowIfCancellationRequested();
                if (Budget.Excludes(change)) continue;
                recheck.Remove(change);
                string name = Path.GetFileName(change);
                if (EnvironmentFiles.Related(change))
                {
                    Environments.Changed(Path.GetFullPath(change), token);
                    continue;
                }
                referencesChanged |= String.Equals(name, "package.json", StringComparison.OrdinalIgnoreCase)
                    || String.Equals(name, "composer.json", StringComparison.OrdinalIgnoreCase);
                RefreshFile(change, token);
            }
            // Uma mudança de validade não gera evento no sistema de arquivos.
            foreach (var path in recheck) RefreshFile(path, token);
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
                        else if (!Budget.Excludes(path) && (published == null || !published.Contains(path))) next.Add(path);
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
                RefreshFile(path, token);
            }
        }

        private void RefreshFile(string change, CancellationToken token)
        {
            string path = change;
            bool known = false;
            try
            {
                path = Path.GetFullPath(change);
                if (!path.StartsWith(Root, StringComparison.OrdinalIgnoreCase) || Budget.Excludes(path)) return;
                known = Files.Remove(path);
                certificates.Remove(path);
                if (failures.Remove(path)) known = true;
                var input = new FileAnalyzer.Classification(path);
                if (!scripts.Contains(path) && !input.Supported)
                {
                    if (known) LogRemoval(path);
                    return;
                }
                if (IsLocal(Path.GetDirectoryName(path)))
                {
                    var item = new FileRead(new FileInfo(path), input);
                    Budget.Run(1, token, i => Read(item));
                    if (known && item.Link) Fail(path, "Arquivo substituído por link");
                    else Publish(item);
                }
                else Fail(path, "Pasta indisponível ou com link");
            }
            catch (FileNotFoundException) { if (known) LogRemoval(path); }
            catch (DirectoryNotFoundException) { Fail(path, "Pasta indisponível durante a leitura"); }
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
            var queue = new List<FileRead>(Budget.QueueLimit);
            long queuedBytes = 0;
            var directories = new Stack<DirectoryInfo>();
            var automation = new Stack<DirectoryInfo>();
            var dependencies = new Stack<DirectoryInfo>();
            if (Budget.Excludes(Root)) Fail(Root, "Pasta inteira ignorada nos ajustes");
            else directories.Push(new DirectoryInfo(Root));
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
                            if (Budget.Excludes(directory.FullName) || IgnoredDirectory(directory.Name) ||
                                (current.Name.Equals(".git", StringComparison.OrdinalIgnoreCase) &&
                                 !directory.Name.Equals("hooks", StringComparison.OrdinalIgnoreCase)) ||
                                IsGitHooks(current)) continue;
                            if (onBatch == null && ++seen > MaxDirectories)
                            {
                                Drain(queue, token);
                                LimitReached("Limite de pastas atingido");
                                return;
                            }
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
                            var file = (FileInfo)entry;
                            queue.Add(new FileRead(file, input));
                            queuedBytes += file.Length;
                        }
                    }
                    catch (Exception error) { if (!Recoverable(error)) throw; Fail(entry.FullName, ReadError); }
                    // A fila só guarda metadados. Limitar também o volume que uma rodada pode materializar.
                    if (queue.Count < Budget.QueueLimit && queuedBytes < 2 * MaxBytes &&
                        Files.Count + queue.Count < MaxFiles) continue;
                    Drain(queue, token);
                    queuedBytes = 0;
                    if (Files.Count < MaxFiles) continue;
                    if (onBatch == null) { LimitReached("Limite de arquivos atingido"); return; }
                    LimitReached("Pasta dividida entre lotes. Algumas relações entre arquivos podem ficar incompletas.");
                    PublishBatch(token, publishedScripts, onBatch);
                    published = true;
                    environments = 0;
                }
                // Manifestos e locks vizinhos precisam chegar juntos à resolução das versões.
                if (onBatch == null || Files.Count + queue.Count + Incomplete + environments < batchSize) continue;
                Drain(queue, token);
                queuedBytes = 0;
                if (Files.Count + Incomplete + environments < batchSize) continue;
                PublishBatch(token, publishedScripts, onBatch);
                published = true;
                environments = 0;
            }
            Drain(queue, token);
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
            progress.Begin(true);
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

        private sealed class FileRead
        {
            public readonly FileInfo File;
            public readonly FileAnalyzer.Classification Input;
            public bool Reused, Link;
            public string Error;
            public FileReport Report;

            public FileRead(FileInfo file, FileAnalyzer.Classification input)
            {
                File = file;
                Input = input;
            }
        }

        private void Drain(List<FileRead> queue, CancellationToken token)
        {
            Budget.Run(queue.Count, token, i => {
                var item = queue[i];
                try { Read(item); }
                catch (Exception error)
                {
                    if (!Recoverable(error)) throw;
                    item.Error = ReadError;
                }
            });
            foreach (var item in queue)
            {
                token.ThrowIfCancellationRequested();
                Publish(item);
            }
            queue.Clear();
        }

        private void Publish(FileRead item)
        {
            string path = item.File.FullName;
            if (item.Link) Log("Atenção", path, "Link ignorado");
            else if (item.Error != null) Fail(path, item.Error);
            else if (item.Report != null)
            {
                if (Files.Count >= MaxFiles) LimitReached("Limite de arquivos atingido");
                else Record(path, item.Report, item.Reused);
            }
        }

        private void Read(FileRead item)
        {
            FileInfo file = item.File;
            file.Refresh();
            if (file.Attributes == (FileAttributes)(-1))
            {
                File.GetAttributes(file.FullName);
                return;
            }
            if ((file.Attributes & FileAttributes.Directory) != 0) return;
            if ((file.Attributes & FileAttributes.ReparsePoint) != 0) { item.Link = true; return; }
            if (file.Length > MaxBytes)
            {
                item.Error = TooLarge;
                return;
            }
            int bufferSize = TextBufferSize(file.Length);
            using (var stream = new FileStream(file.FullName, FileMode.Open, FileAccess.Read,
                FileShare.Read | FileShare.Delete, bufferSize))
                Analyze(item, stream);
        }

        internal void ReadOpened(string path, FileStream stream, FileAnalyzer.Classification? classification = null)
        {
            if (Budget.Excludes(path)) return;
            var item = new FileRead(new FileInfo(path), classification ?? new FileAnalyzer.Classification(path));
            Analyze(item, stream);
            Publish(item);
        }

        private void Analyze(FileRead item, FileStream stream)
        {
            string path = item.File.FullName;
            if (!MatchesDestination(stream.SafeFileHandle, path)) { item.Error = "Destino do arquivo não confirmado"; return; }
            long length = stream.Length;
            if (length > MaxBytes) { item.Error = TooLarge; return; }
            bool certificate = CertificateSignals.IsCertificate(path) || CertificateSignals.IsContainer(path);
            string text = certificate ? CertificateSignals.ReadText(path, stream, (int)length) : ReadText(stream, length);
            bool script = scripts.Contains(path);
            // PKCS#12 é identificado pela extensão. Usar apenas metadados para reativar uma decisão.
            string metadata = CertificateSignals.IsContainer(path)
                ? FileAnalyzer.Fingerprint(length + "|" + item.File.LastWriteTimeUtc.Ticks) : null;
            item.Report = cache == null || certificate ? FileAnalyzer.Analyze(path, text, script, item.Input, metadata)
                : cache.Analyze(path, text, script, item.Input, out item.Reused);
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
            if (CertificateSignals.IsCertificate(path)) certificates.Add(path);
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

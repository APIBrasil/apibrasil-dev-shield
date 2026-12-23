using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;

namespace DevShield
{
    internal sealed class QuarantineEntry
    {
        public readonly string OriginalPath, Package, MalwareId;
        public readonly DateTime Created;
        internal readonly string Id, Fingerprint, Digest;

        internal QuarantineEntry(string id, string original, string package, string malwareId,
                                 DateTime created, string fingerprint, string digest)
        {
            Id = id;
            OriginalPath = original;
            Package = package;
            MalwareId = malwareId;
            Created = created;
            Fingerprint = fingerprint;
            Digest = digest;
        }
    }

    internal sealed class PackageQuarantine
    {
        public const string DirectoryName = ".devshield-quarantine";
        private const int MaxRecordBytes = 65536;
        private const string RecordPrefix = "npm-quarantine-";
        private const string Manifest = "package.json";
        private const string Modules = @"\node_modules\";
        private readonly string data;

        public PackageQuarantine(string dataDirectory)
        {
            data = Path.GetFullPath(dataDirectory);
        }

        public bool Isolate(ScanResult result, Alert alert)
        {
            return IsolateAsync(result, alert, null, null, CancellationToken.None).GetAwaiter().GetResult();
        }

        internal static string Candidate(ScanResult result, Alert alert, string[] excluded = null)
        {
            if (result == null || result.IsSaved || alert == null || alert.MalwareId.Length == 0 || !alert.FromOsv ||
                !result.Alerts.Contains(alert) || String.IsNullOrEmpty(result.Root)) return null;
            try
            {
                string relative = alert.RelativePath;
                if (String.IsNullOrEmpty(relative) || !Path.GetFileName(relative).Equals(Manifest, StringComparison.OrdinalIgnoreCase)
                    || relative.Split('\\').Any(InvalidPart)) return null;
                string boundary = Path.GetFullPath(result.Root).TrimEnd('\\') + "\\";
                string original = Path.GetDirectoryName(Path.GetFullPath(Path.Combine(boundary, relative)));
                if (excluded != null && excluded.Any(folder => ScanBudget.InFolder(original, folder) ||
                    ScanBudget.InFolder(folder, original))) return null;
                return original.StartsWith(boundary, StringComparison.OrdinalIgnoreCase) &&
                    Installed(original, alert.Issue.Package) ? original : null;
            }
            catch (Exception error)
            {
                if (!Unavailable(error)) throw;
                return null;
            }
        }

        internal string Preview(ScanResult result, Alert alert, CancellationToken token)
        {
            try
            {
                string original = Candidate(result, alert);
                string fingerprint;
                if (original == null || !result.Fingerprints.TryGetValue(alert.RelativePath, out fingerprint)) throw Refused();
                using (OpenDirectory(original, false))
                    return VerifyTree(original, original, alert.Issue.Package, fingerprint,
                        VaultPath(original, Guid.NewGuid().ToString("N")), token);
            }
            catch (Exception error)
            {
                if (!Unavailable(error)) throw;
                throw Refused();
            }
        }

        internal async Task<bool> IsolateAsync(ScanResult result, Alert alert, string expected,
                                              Func<bool> authorized, CancellationToken token)
        {
            string original = Candidate(result, alert);
            if (original == null) return false;
            try
            {
                string package = alert.Issue.Package;
                string fingerprint;
                if (!result.Fingerprints.TryGetValue(alert.RelativePath, out fingerprint)) throw Refused();
                string id = Guid.NewGuid().ToString("N");
                string destination = VaultPath(original, id);
                using (var handle = OpenDirectory(original, true))
                {
                    // A varredura manual já roda em segundo plano. No painel, voltar à UI antes de mover.
                    Func<string> verify = () => VerifyTree(original, original, package, fingerprint, destination, token);
                    string digest = authorized == null ? verify() : await Task.Run(verify, token);
                    token.ThrowIfCancellationRequested();
                    if (authorized != null)
                    {
                        if (digest != expected || Candidate(result, alert) != original) throw Refused();
                        if (!authorized()) return false;
                    }
                    EnsureDirectory(data);
                    EnsureDirectory(Path.GetDirectoryName(destination));
                    var item = new QuarantineEntry(id, original, package, alert.MalwareId, DateTime.Now, fingerprint, digest);
                    // Mesmo se o processo terminar logo após a movimentação, a conta já tem o caminho de volta.
                    Save(item);
                    try { Rename(handle, original, destination); }
                    catch (Exception error)
                    {
                        if (!Unavailable(error)) throw;
                        Forget(id);
                        throw;
                    }
                }
                return true;
            }
            catch (Exception error)
            {
                if (!Unavailable(error)) throw;
                throw Refused();
            }
        }

        public QuarantineEntry[] Entries()
        {
            var items = new List<QuarantineEntry>();
            try
            {
                if (!Directory.Exists(data)) return items.ToArray();
                if (!FolderIndex.IsLocal(data)) throw Refused();
                foreach (string path in Directory.EnumerateFiles(data, RecordPrefix + "*.dat"))
                {
                    string name = Path.GetFileNameWithoutExtension(path);
                    if (name.Length != RecordPrefix.Length + 32) continue;
                    try
                    {
                        var item = Load(name.Substring(RecordPrefix.Length));
                        if (FolderIndex.IsLocal(VaultPath(item.OriginalPath, item.Id))) items.Add(item);
                    }
                    catch (Exception error)
                    {
                        // Um registro ilegível não pode impedir a restauração dos demais.
                        if (!Unavailable(error)) throw;
                    }
                }
            }
            catch (Exception error)
            {
                if (!Unavailable(error)) throw;
                throw Refused();
            }
            return items.OrderByDescending(item => item.Created).ToArray();
        }

        public void Restore(QuarantineEntry item)
        {
            try
            {
                if (item == null) throw Refused();
                var saved = Load(item.Id);
                if (saved.OriginalPath != item.OriginalPath || saved.Package != item.Package ||
                    saved.MalwareId != item.MalwareId || saved.Digest != item.Digest) throw Refused();
                string source = VaultPath(saved.OriginalPath, saved.Id);
                using (var handle = OpenDirectory(source, true))
                {
                    if (VerifyTree(source, saved.OriginalPath, saved.Package, saved.Fingerprint) != saved.Digest)
                        throw Refused();
                    Rename(handle, source, saved.OriginalPath);
                }
                Forget(saved.Id);
            }
            catch (Exception error)
            {
                if (!Unavailable(error)) throw;
                throw Refused();
            }
        }

        private static bool InvalidPart(string name)
        {
            return name.Length == 0 || name.TrimEnd(' ', '.') != name ||
                name.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0 ||
                name.Equals(DirectoryName, StringComparison.OrdinalIgnoreCase) ||
                name.Equals(".git", StringComparison.OrdinalIgnoreCase);
        }

        private static bool Installed(string path, string key)
        {
            if (key == null || !key.StartsWith("npm/", StringComparison.Ordinal) || key.LastIndexOf('@') <= 4)
                return false;
            int at = key.LastIndexOf('@');
            var package = NodeManifest.Resolve(key.Substring(4, at - 4), key.Substring(at + 1));
            return package != null && package.Key == key && Path.GetFullPath(path) == path &&
                path.EndsWith(Modules + package.Name.Replace('/', '\\'), StringComparison.OrdinalIgnoreCase) &&
                path.IndexOf("\\" + DirectoryName + "\\", StringComparison.OrdinalIgnoreCase) < 0;
        }

        private string VaultPath(string original, string id)
        {
            // Uma renomeação só é atômica dentro do volume de origem.
            string parent = Path.GetPathRoot(original).Equals(Path.GetPathRoot(data), StringComparison.OrdinalIgnoreCase)
                ? data : original.Substring(0, original.IndexOf(Modules, StringComparison.OrdinalIgnoreCase) + 1);
            if ((parent + "\\").IndexOf(Modules, StringComparison.OrdinalIgnoreCase) >= 0) throw Refused();
            return Path.Combine(parent, DirectoryName, id);
        }

        private static void EnsureDirectory(string path)
        {
            var existing = new DirectoryInfo(path);
            while (existing != null && !existing.Exists) existing = existing.Parent;
            if (existing == null || !FolderIndex.IsLocal(existing.FullName)) throw Refused();
            Directory.CreateDirectory(path);
            if (!FolderIndex.IsLocal(path)) throw Refused();
        }

        private static InvalidDataException Refused()
        {
            return new InvalidDataException("Não foi possível mover o pacote com segurança. Confira o conteúdo e o destino.");
        }

        private static bool Unavailable(Exception error)
        {
            return LocalSource.Unavailable(error) || error is CryptographicException || error is FormatException ||
                error is System.Text.RegularExpressions.RegexMatchTimeoutException;
        }

        // O histórico é descartável. A restauração depende de um registro separado, vinculado à conta e ao item.
        private string RecordPath(string id)
        {
            Guid parsed;
            if (!Guid.TryParseExact(id, "N", out parsed) || parsed.ToString("N") != id) throw Refused();
            return Path.Combine(data, RecordPrefix + id + ".dat");
        }

        private static byte[] Scope(string id)
        {
            return Encoding.UTF8.GetBytes("Dev Shield · Quarentena npm v1 · " + id);
        }

        private void Save(QuarantineEntry item)
        {
            byte[] bytes;
            using (var stream = new MemoryStream())
            using (var writer = new BinaryWriter(stream))
            {
                writer.Write(item.OriginalPath);
                writer.Write(item.Package);
                writer.Write(item.MalwareId);
                writer.Write(item.Created.ToBinary());
                writer.Write(item.Fingerprint);
                writer.Write(item.Digest);
                bytes = ProtectedData.Protect(stream.ToArray(), Scope(item.Id), DataProtectionScope.CurrentUser);
            }
            if (bytes.Length > MaxRecordBytes) throw Refused();
            string path = RecordPath(item.Id);
            using (var output = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                if (!FolderIndex.MatchesPath(output.SafeFileHandle, path)) throw Refused();
                output.Write(bytes, 0, bytes.Length);
                output.Flush(true);
            }
        }

        private QuarantineEntry Load(string id)
        {
            byte[] bytes;
            using (var stream = LocalSource.Open(RecordPath(id)))
            using (var reader = new BinaryReader(stream))
            {
                if (stream.Length <= 0 || stream.Length > MaxRecordBytes) throw Refused();
                bytes = ProtectedData.Unprotect(reader.ReadBytes((int)stream.Length), Scope(id), DataProtectionScope.CurrentUser);
            }
            using (var reader = new BinaryReader(new MemoryStream(bytes)))
            {
                var item = new QuarantineEntry(id, reader.ReadString(), reader.ReadString(), reader.ReadString(),
                    DateTime.FromBinary(reader.ReadInt64()), reader.ReadString(), reader.ReadString());
                if (reader.BaseStream.Position != bytes.Length || !Installed(item.OriginalPath, item.Package) ||
                    !AdvisoryGroup.IsMalwareId(item.MalwareId)) throw Refused();
                return item;
            }
        }

        private void Forget(string id)
        {
            try
            {
                if (FolderIndex.IsLocal(data)) File.Delete(RecordPath(id));
            }
            catch (Exception error)
            {
                // Sem a pasta isolada, a entrada remanescente fica inativa. A movimentação já terminou.
                if (!Unavailable(error)) throw;
            }
        }

        // Conferir toda a árvore antes de recolocar código no caminho de execução do projeto.
        private const int MaxEntries = 10000;
        private const int MaxBytes = 128 * 1024 * 1024;
        private const int MaxManifestBytes = 8 * 1024 * 1024;
        private const int DirectoryPathLimit = 248, FilePathLimit = 260;

        private static string VerifyTree(string root, string original, string package, string fingerprint,
                                         string destination = null, CancellationToken token = default(CancellationToken))
        {
            var hashes = new SortedDictionary<string, string>(StringComparer.Ordinal);
            var pending = new Stack<string>();
            pending.Push(root);
            long remaining = MaxBytes;
            bool found = false;
            using (var sha = SHA256.Create())
            {
                while (pending.Count > 0)
                {
                    token.ThrowIfCancellationRequested();
                    string current = pending.Pop();
                    using (current == root ? null : OpenDirectory(current, false))
                    foreach (var entry in new DirectoryInfo(current).EnumerateFileSystemInfos())
                    {
                        token.ThrowIfCancellationRequested();
                        if (hashes.Count >= MaxEntries || InvalidPart(entry.Name) ||
                            (entry.Attributes & FileAttributes.ReparsePoint) != 0) throw Refused();
                        string relative = entry.FullName.Substring(root.Length + 1);
                        // A renomeação nativa pode criar caminhos que o .NET Framework não conseguiria reabrir.
                        int limit = entry is DirectoryInfo ? DirectoryPathLimit : FilePathLimit;
                        if ((destination ?? original).Length + 1 + relative.Length >= limit) throw Refused();
                        if (entry is DirectoryInfo)
                        {
                            pending.Push(entry.FullName);
                            hashes.Add(relative, "");
                            continue;
                        }
                        using (var stream = LocalSource.Open(entry.FullName))
                        {
                            FileInformation info;
                            if (!GetFileInformationByHandle(stream.SafeFileHandle, out info) || info.Links != 1 ||
                                stream.Length > remaining) throw Refused();
                            remaining -= stream.Length;
                            hashes.Add(relative, Convert.ToBase64String(sha.ComputeHash(stream)));
                            if (!relative.Equals(Manifest, StringComparison.OrdinalIgnoreCase)) continue;
                            if (found) throw Refused();
                            found = true;
                            VerifyManifest(stream, original, package, fingerprint);
                        }
                    }
                }
            }
            if (!found) throw Refused();
            return FileAnalyzer.Fingerprint(String.Join("\n", hashes.Select(pair => pair.Key + ":" + pair.Value)));
        }

        private static void VerifyManifest(FileStream stream, string original, string package, string fingerprint)
        {
            if (stream.Length == 0 || stream.Length > MaxManifestBytes) throw Refused();
            stream.Position = 0;
            string text;
            using (var reader = new StreamReader(stream, new UTF8Encoding(false, true)))
                text = reader.ReadToEnd();
            var report = FileAnalyzer.Analyze(Path.Combine(original, Manifest), text);
            if (report.Warning.Length != 0 || report.Owner != package ||
                report.Digest + ":" + report.InstallDigest != fingerprint) throw Refused();

            // O leitor de dependências admite aliases. Para mover a pasta, exigir a identidade literal do pacote.
            var manifest = NodeManifest.Parse(text);
            object name, version, value;
            if (manifest == null || !manifest.TryGetValue("name", out name) || !manifest.TryGetValue("version", out version)
                || "npm/" + (name as string) + "@" + (version as string) != package ||
                (manifest.TryGetValue("private", out value) && !false.Equals(value))) throw Refused();
            Uri origin;
            if (manifest.TryGetValue("_resolved", out value) && (!Uri.TryCreate(value as string, UriKind.Absolute, out origin)
                || origin.Scheme != Uri.UriSchemeHttps || origin.Host != "registry.npmjs.org" ||
                !origin.IsDefaultPort || origin.UserInfo.Length > 0)) throw Refused();
        }

        // O identificador da pasta continua aberto da conferência até a renomeação sem substituição.
        private static SafeFileHandle OpenDirectory(string path, bool move)
        {
            const uint delete = 0x10000, backupSemantics = 0x02000000, openReparsePoint = 0x00200000;
            if (!FolderIndex.IsLocal(path)) throw Refused();
            var handle = CreateFileW(@"\\?\" + path, move ? delete : 0, FileShare.ReadWrite,
                IntPtr.Zero, FileMode.Open, backupSemantics | openReparsePoint, IntPtr.Zero);
            FileInformation info;
            if (!handle.IsInvalid && GetFileInformationByHandle(handle, out info) &&
                (info.Attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint)) == FileAttributes.Directory &&
                FolderIndex.MatchesPath(handle, path)) return handle;
            handle.Dispose();
            throw Refused();
        }

        private static void Rename(SafeFileHandle source, string original, string destination)
        {
            const int fileRenameInfo = 3;
            string parent = Path.GetDirectoryName(destination);
            using (var target = OpenDirectory(parent, false))
            {
                if (!FolderIndex.MatchesPath(source, original) || !FolderIndex.MatchesPath(target, parent)) throw Refused();
                // FILE_RENAME_INFO inclui o alinhamento do HANDLE nativo. ReplaceIfExists fica em zero.
                byte[] name = Encoding.Unicode.GetBytes(destination);
                int offset = 2 * IntPtr.Size + sizeof(int);
                var buffer = new byte[offset + name.Length + sizeof(char)];
                BitConverter.GetBytes(name.Length).CopyTo(buffer, offset - sizeof(int));
                name.CopyTo(buffer, offset);
                if (!SetFileInformationByHandle(source, fileRenameInfo, buffer, (uint)buffer.Length)) throw Refused();
            }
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

        [DllImport("kernel32.dll")]
        private static extern bool SetFileInformationByHandle(SafeFileHandle handle, int kind, byte[] buffer, uint length);
    }
}

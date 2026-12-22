using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

namespace DevShield
{
    // A origem faz parte da proteção e do nome. Trocar dois arquivos não associa outro aviso ao pacote.
    internal sealed class AdvisoryCache
    {
        private const int MaxBytes = 48 * 1024 * 1024;
        private const int MaxEntries = 2048;
        private const int MaxMemoryBytes = 8 * 1024 * 1024;
        private const int MaxMemoryEntries = 256;
        private const int ProtectionOverhead = 4096;
        private static readonly object WriteLock = new object();
        private readonly string directory;
        private readonly Dictionary<string, Entry> recent = new Dictionary<string, Entry>();
        private int memoryBytes;

        private sealed class Entry
        {
            public DateTime Saved;
            public byte[] Body;
        }

        public AdvisoryCache(string directory)
        {
            this.directory = Path.GetFullPath(Path.Combine(directory, "advisories"));
        }

        private string PathFor(string url)
        {
            return Path.Combine(directory, FileAnalyzer.Fingerprint(url) + ".dat");
        }

        private static byte[] Scope(string url)
        {
            return Encoding.UTF8.GetBytes("Dev Shield · Avisos v1 · " + url);
        }

        public byte[] Read(string url, int limit, out DateTime saved)
        {
            lock (recent)
            {
                Entry found;
                if (recent.TryGetValue(url, out found))
                {
                    saved = found.Saved;
                    return found.Body;
                }
            }
            saved = DateTime.MinValue;
            try
            {
                string path = PathFor(url);
                if (!File.Exists(path)) return null;
                byte[] data;
                using (var reader = new BinaryReader(LocalSource.Open(path)))
                {
                    long size = reader.BaseStream.Length;
                    if (size > limit + ProtectionOverhead) return null;
                    data = reader.ReadBytes((int)size);
                }
                data = ProtectedData.Unprotect(data, Scope(url), DataProtectionScope.CurrentUser);
                if (data.Length <= sizeof(long) || data.Length > limit + sizeof(long)) return null;
                saved = new DateTime(BitConverter.ToInt64(data, 0), DateTimeKind.Utc);
                var body = new byte[data.Length - sizeof(long)];
                Buffer.BlockCopy(data, sizeof(long), body, 0, body.Length);
                Remember(url, body, saved);
                return body;
            }
            catch (Exception error)
            {
                if (!LocalSource.Unavailable(error) && !(error is CryptographicException)) throw;
                return null;
            }
        }

        private void Remember(string url, byte[] body, DateTime saved)
        {
            lock (recent)
            {
                Entry previous;
                if (recent.TryGetValue(url, out previous))
                {
                    memoryBytes -= previous.Body.Length;
                    recent.Remove(url);
                }
                if (body.Length > MaxMemoryBytes) return;
                if (recent.Count >= MaxMemoryEntries || memoryBytes + body.Length > MaxMemoryBytes)
                {
                    recent.Clear();
                    memoryBytes = 0;
                }
                recent[url] = new Entry { Saved = saved, Body = body };
                memoryBytes += body.Length;
            }
        }

        public void Save(string url, byte[] body, DateTime now, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            Remember(url, body, now);
            try
            {
                var bytes = new byte[body.Length + sizeof(long)];
                BitConverter.GetBytes(now.Ticks).CopyTo(bytes, 0);
                body.CopyTo(bytes, sizeof(long));
                byte[] data = ProtectedData.Protect(bytes, Scope(url), DataProtectionScope.CurrentUser);
                // As consultas e a proteção são independentes. Só a reserva de espaço e a troca são serializadas.
                lock (WriteLock)
                {
                    token.ThrowIfCancellationRequested();
                    Directory.CreateDirectory(directory);
                    if (!FolderIndex.IsLocal(directory)) return;
                    string path = PathFor(url);
                    string temp = Path.Combine(directory, Path.GetRandomFileName());
                    var file = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None);
                    try
                    {
                        using (file) file.Write(data, 0, data.Length);
                        Trim(path, data.Length, token);
                        token.ThrowIfCancellationRequested();
                        SettingsStore.Commit(temp, path);
                    }
                    finally { File.Delete(temp); }
                }
            }
            catch (Exception error)
            {
                // Uma falha do perfil local não descarta a resposta já validada.
                if (!LocalSource.Unavailable(error) && !(error is CryptographicException)) throw;
            }
        }

        private void Trim(string replacing, int incoming, CancellationToken token)
        {
            int count = 1;
            long total = incoming;
            var files = new DirectoryInfo(directory).EnumerateFiles("*.dat")
                .Where(f => !String.Equals(f.FullName, replacing, StringComparison.OrdinalIgnoreCase) &&
                    (f.Attributes & FileAttributes.ReparsePoint) == 0 && f.Name.Length == 68 &&
                    Path.GetFileNameWithoutExtension(f.Name).All(Uri.IsHexDigit))
                .OrderByDescending(f => f.LastWriteTimeUtc);
            foreach (var file in files)
            {
                token.ThrowIfCancellationRequested();
                if (count >= MaxEntries || total + file.Length > MaxBytes) file.Delete();
                else { total += file.Length; count++; }
            }
        }
    }
}

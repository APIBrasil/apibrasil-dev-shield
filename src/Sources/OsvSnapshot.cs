using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

namespace DevShield
{
    // A idade é a da consulta, nunca a da última vez em que o painel abriu.
    internal sealed class OsvSnapshot
    {
        private const int MaxBytes = 8 * 1024 * 1024;
        private readonly string directory, path;
        private readonly byte[] entropy;
        private DateTime checkedAt;
        private Dictionary<string, string[]> rows;
        private bool loaded;

        public OsvSnapshot(string directory, string folder)
        {
            this.directory = directory;
            string id = FileAnalyzer.Fingerprint(Path.GetFullPath(folder).TrimEnd('\\').ToUpperInvariant());
            path = Path.Combine(directory, "osv-" + id + ".cache");
            entropy = Encoding.UTF8.GetBytes("DevShield:osv:v1:" + id);
        }

        public Dictionary<string, string[]> Read(Package[] packages, bool expiredAllowed, CancellationToken token)
        {
            if (!loaded) { Load(token); loaded = true; }
            var age = DateTime.UtcNow - checkedAt;
            if (rows == null || age < TimeSpan.Zero || (!expiredAllowed && age >= TimeSpan.FromMinutes(5)))
                return null;
            var matches = new Dictionary<string, string[]>();
            foreach (var package in packages)
            {
                token.ThrowIfCancellationRequested();
                string[] ids;
                if (rows.TryGetValue(package.Key, out ids)) matches[package.Key] = ids;
                else if (!expiredAllowed) return null;
            }
            return matches.Count > 0 ? matches : null;
        }

        public void Save(Dictionary<string, string[]> result, CancellationToken token)
        {
            rows = result;
            loaded = true;
            checkedAt = DateTime.UtcNow;
            if (rows.Count > 20000) return;
            try
            {
                using (var stream = new MemoryStream())
                using (var output = new BinaryWriter(stream))
                {
                    output.Write(checkedAt.Ticks);
                    output.Write(rows.Count);
                    foreach (var pair in rows)
                    {
                        token.ThrowIfCancellationRequested();
                        if (pair.Value.Length > 4096 || stream.Length > MaxBytes) return;
                        output.Write(pair.Key);
                        output.Write(pair.Value.Length);
                        foreach (string id in pair.Value) output.Write(id);
                    }
                    if (stream.Length >= MaxBytes - 4096) return;
                    var blob = ProtectedData.Protect(stream.ToArray(), entropy, DataProtectionScope.CurrentUser);
                    Directory.CreateDirectory(directory);
                    if (!FolderIndex.IsLocal(directory)) return;
                    string temp = Path.Combine(directory, Path.GetRandomFileName());
                    try
                    {
                        using (var file = new FileStream(temp, FileMode.CreateNew, FileAccess.Write))
                            file.Write(blob, 0, blob.Length);
                        token.ThrowIfCancellationRequested();
                        SettingsStore.Commit(temp, path);
                    }
                    finally { File.Delete(temp); }
                }
            }
            catch (Exception e)
            {
                if (!(e is CryptographicException) && !LocalSource.Unavailable(e)) throw;
            }
        }

        private void Load(CancellationToken token)
        {
            try
            {
                byte[] blob;
                using (var file = LocalSource.Open(path))
                using (var input = new BinaryReader(file))
                {
                    if (file.Length < 1 || file.Length > MaxBytes) return;
                    blob = input.ReadBytes((int)file.Length);
                }
                var plain = ProtectedData.Unprotect(blob, entropy, DataProtectionScope.CurrentUser);
                using (var input = new BinaryReader(new MemoryStream(plain)))
                {
                    var time = new DateTime(input.ReadInt64(), DateTimeKind.Utc);
                    int count = input.ReadInt32();
                    if (count < 0 || count > 20000) return;
                    var saved = new Dictionary<string, string[]>();
                    for (int i = 0; i < count; i++)
                    {
                        token.ThrowIfCancellationRequested();
                        string key = input.ReadString();
                        int size = input.ReadInt32();
                        if (size < 0 || size > 4096) return;
                        var ids = new string[size];
                        for (int j = 0; j < size; j++) ids[j] = input.ReadString();
                        saved.Add(key, ids);
                    }
                    if (input.BaseStream.Position != plain.Length) return;
                    rows = saved;
                    checkedAt = time;
                }
            }
            catch (Exception e)
            {
                if (!(e is CryptographicException) && !(e is FormatException) && !LocalSource.Unavailable(e)) throw;
            }
        }
    }
}

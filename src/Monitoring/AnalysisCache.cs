using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace DevShield
{
    // Cada varredura reconstrói o índice a partir dos arquivos abertos e confirmados pelo FolderIndex.
    // O cache só evita repetir as regras locais. Não guarda decisões de fontes, confiança ou política.
    internal sealed class AnalysisCache : IDisposable
    {
        private const int MaxBytes = 32 * 1024 * 1024;
        private const int MaxReport = 2 * 1024 * 1024;
        private const int MaxEntries = 60000;
        private const int RecordHeader = 1 + 64 + sizeof(int);
        private const int ProtectionOverhead = 4096;
        private const int BlockChars = 4096;

        private struct Entry
        {
            public byte[] Data;
            public bool Confirmed;
        }

        private readonly Dictionary<string, Entry> entries = new Dictionary<string, Entry>();
        private readonly byte[] buffer = new byte[Encoding.UTF8.GetMaxByteCount(BlockChars)];
        private readonly string path;
        private readonly byte[] scope;
        private readonly Action<string,string,string> log;
        private SHA256 hash;
        private int bytes, confirmed;
        private int checkpoint = 512;
        private bool changed;
        private bool failed;

        private AnalysisCache(string directory, string root, Action<string,string,string> log, string exclusions)
        {
            this.log = log;
            string folder = FileAnalyzer.Fingerprint(root.ToUpperInvariant());
            path = Path.Combine(directory, "analysis-" + folder + ".dat");
            // Outra compilação pode ter regras novas, mesmo quando a preferência e o texto não mudaram.
            scope = Encoding.UTF8.GetBytes("Dev Shield · Análise " + typeof(AnalysisCache).Module.ModuleVersionId + folder + exclusions);
        }

        public static AnalysisCache Open(string directory, string root, Action<string,string,string> log, string exclusions = "")
        {
            var cache = new AnalysisCache(directory, root, log, exclusions);
            if (!File.Exists(cache.path)) return cache;
            try { cache.Load(); }
            catch (Exception error)
            {
                if (!Unavailable(error)) throw;
                cache.entries.Clear();
                if (log != null) log("Cache", "", "Cache indisponível ou de outra versão. Refazendo as análises.");
            }
            return cache;
        }

        private void Load()
        {
            byte[] data;
            using (var reader = new BinaryReader(LocalSource.Open(path)))
            {
                if (reader.BaseStream.Length > MaxBytes) throw new InvalidDataException();
                data = ProtectedData.Unprotect(reader.ReadBytes((int)reader.BaseStream.Length),
                    scope, DataProtectionScope.CurrentUser);
            }
            using (var reader = new BinaryReader(new MemoryStream(data)))
            {
                while (reader.BaseStream.Position < data.Length)
                {
                    string key = reader.ReadString();
                    int length = reader.ReadInt32();
                    if (key.Length != 64 || length <= 0 || length > MaxReport ||
                        length > data.Length - reader.BaseStream.Position || entries.Count >= MaxEntries)
                        throw new InvalidDataException();
                    entries.Add(key, new Entry { Data = reader.ReadBytes(length) });
                }
            }
            // Uma interrupção não pode trocar a última varredura completa por uma parcial.
            if (entries.Count != 0) checkpoint = 0;
        }

        public void Dispose()
        {
            if (hash != null) hash.Dispose();
        }

        // A impressão reutiliza o buffer desta varredura sob a trava das entradas.
        private string Fingerprint(string text)
        {
            if (hash == null) hash = SHA256.Create();
            int start = 0;
            try
            {
                while (text.Length - start > BlockChars)
                {
                    int chars = BlockChars;
                    if (Char.IsHighSurrogate(text[start + chars - 1])) chars--;
                    int bytes = Encoding.UTF8.GetBytes(text, start, chars, buffer, 0);
                    hash.TransformBlock(buffer, 0, bytes, buffer, 0);
                    start += chars;
                }
                int tail = Encoding.UTF8.GetBytes(text, start, text.Length - start, buffer, 0);
                return FileAnalyzer.HexDigest(hash.ComputeHash(buffer, 0, tail));
            }
            finally
            {
                int limit = text.Length >= BlockChars ? buffer.Length : Encoding.UTF8.GetMaxByteCount(text.Length);
                Array.Clear(buffer, 0, limit);
            }
        }

        public FileReport Analyze(string path, string text, bool script, FileAnalyzer.Classification input, out bool reused)
        {
            if (text.Length > 0 && text[0] == '\uFEFF') text = text.TrimStart('\uFEFF');
            string digest, key;
            Entry entry;
            lock (entries)
            {
                digest = Fingerprint(text);
                key = Fingerprint((script ? "S" : "F") + path + "\0" + digest);
                entries.TryGetValue(key, out entry);
            }
            FileReport result = null;
            if (entry.Data != null)
            {
                try { result = Decode(entry.Data, text, digest); }
                catch (Exception error)
                {
                    if (!Unavailable(error)) throw;
                    // Uma entrada inválida só impede o reaproveitamento deste arquivo.
                    lock (entries) changed = true;
                }
            }
            reused = result != null;
            if (!reused)
            {
                result = FileAnalyzer.Analyze(path, text, script, input, digest);
                entry.Data = Encode(result, text);
            }
            if (entry.Data != null && !entry.Confirmed)
                lock (entries) Confirm(key, entry, reused);
            return result;
        }

        private void Confirm(string key, Entry entry, bool reused)
        {
            // Marcar a entrada no próprio dicionário, sem reter uma segunda chave por arquivo.
            Entry previous;
            if (entries.TryGetValue(key, out previous) && previous.Confirmed) return;
            if (confirmed < MaxEntries && bytes + RecordHeader + entry.Data.Length <= MaxBytes - ProtectionOverhead)
            {
                if (!reused) changed = true;
                bytes += RecordHeader + entry.Data.Length;
                entry.Confirmed = true;
                entries[key] = entry;
                if (++confirmed == checkpoint)
                {
                    Save();
                    checkpoint *= 2;
                }
            }
        }

        public void Finish()
        {
            if (changed || confirmed != entries.Count) Save();
        }

        private void Save()
        {
            if (failed) return;
            try
            {
                byte[] data;
                using (var stream = new MemoryStream(bytes))
                using (var writer = new BinaryWriter(stream))
                {
                    foreach (var pair in entries)
                    {
                        if (!pair.Value.Confirmed) continue;
                        writer.Write(pair.Key);
                        writer.Write(pair.Value.Data.Length);
                        writer.Write(pair.Value.Data);
                    }
                    if (stream.Length != bytes) throw new InvalidDataException();
                    data = ProtectedData.Protect(stream.GetBuffer(), scope, DataProtectionScope.CurrentUser);
                }
                if (data.Length > MaxBytes) throw new InvalidDataException();
                string directory = Path.GetDirectoryName(path);
                Directory.CreateDirectory(directory);
                if (!FolderIndex.IsLocal(directory)) throw new InvalidDataException();
                string temp = Path.Combine(directory, Path.GetRandomFileName());
                var file = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None);
                try
                {
                    using (file) file.Write(data, 0, data.Length);
                    SettingsStore.Commit(temp, path);
                }
                finally { File.Delete(temp); }
            }
            catch (Exception error)
            {
                if (!Unavailable(error)) throw;
                failed = true;
                if (log != null) log("Cache", "", "Não foi possível salvar o cache. A verificação continua.");
            }
        }

        private static bool Unavailable(Exception error)
        {
            return LocalSource.Unavailable(error) || error is CryptographicException || error is FormatException;
        }

        // O formato contém apenas campos necessários para remontar relatórios completos e sem alertas locais.
        private static byte[] Encode(FileReport report, string text)
        {
            if (report.Warning.Length != 0 || report.Findings.Count != 0 || report.AgentConfigurations.Count != 0) return null;
            using (var stream = new MemoryStream())
            using (var writer = new BinaryWriter(stream))
            {
                writer.Write((byte)report.Area);
                writer.Write(report.CredentialsChecked);
                writer.Write(report.InstallDigest);
                writer.Write(report.Owner);
                writer.Write(report.Unresolved);
                writer.Write(report.Scripts.Count);
                foreach (string script in report.Scripts) writer.Write(script);
                writer.Write(report.Packages.Count);
                foreach (var package in report.Packages)
                {
                    if (stream.Length > MaxReport) return null;
                    writer.Write(package.Ecosystem);
                    writer.Write(package.Name);
                    writer.Write(package.Version);
                    writer.Write(package.Deprecated);
                    writer.Write(package.PublishedUtc.Ticks);
                }
                writer.Write(report.Ranges == null ? 0 : report.Ranges.Count);
                if (report.Ranges != null)
                    foreach (var range in report.Ranges)
                    {
                        if (stream.Length > MaxReport) return null;
                        writer.Write(range.Name);
                        writer.Write(range.Constraint);
                        writer.Write(range.Development);
                    }
                writer.Write(report.Pins == null ? 0 : report.Pins.Count);
                if (report.Pins != null)
                    foreach (var pair in report.Pins)
                    {
                        if (stream.Length > MaxReport) return null;
                        writer.Write(pair.Key);
                        writer.Write(pair.Value != null);
                        if (pair.Value == null) continue;
                        writer.Write(pair.Value.Version);
                        writer.Write(pair.Value.Constraint ?? "");
                        writer.Write(pair.Value.Development);
                    }
                // Endereços podem conter segredos. Guardar somente posições literais, em uma passagem pelo texto.
                int cursor = 0;
                writer.Write(report.Urls.Count);
                foreach (string url in report.Urls)
                {
                    int start = text.IndexOf(url, cursor, StringComparison.Ordinal);
                    if (start < 0 || stream.Length > MaxReport) return null;
                    writer.Write(start);
                    writer.Write(url.Length);
                    cursor = start + url.Length;
                    HashSet<string> owners;
                    report.ResolvedOwners.TryGetValue(url, out owners);
                    writer.Write(owners == null ? 0 : owners.Count);
                    if (owners != null) foreach (var owner in owners) writer.Write(owner);
                }
                return stream.Length <= MaxReport ? stream.ToArray() : null;
            }
        }

        private static FileReport Decode(byte[] data, string text, string digest)
        {
            using (var reader = new BinaryReader(new MemoryStream(data)))
            {
                var report = new FileReport {
                    Area = (Protection)reader.ReadByte(), CredentialsChecked = reader.ReadBoolean(),
                    InstallDigest = reader.ReadString(), Owner = reader.ReadString(), Unresolved = reader.ReadInt32()
                };
                if (report.Area != Protection.Credentials) report.Digest = digest;
                for (int i = reader.ReadInt32(); i > 0; i--) report.Scripts.Add(reader.ReadString());
                for (int i = reader.ReadInt32(); i > 0; i--)
                    report.Packages.Add(new Package(reader.ReadString(), reader.ReadString(), reader.ReadString(),
                        reader.ReadBoolean(), new DateTime(reader.ReadInt64(), DateTimeKind.Utc)));
                for (int i = reader.ReadInt32(); i > 0; i--)
                    LockedDeclarations.Declare(report, reader.ReadString(), reader.ReadString(), reader.ReadBoolean());
                int pins = reader.ReadInt32();
                if (pins > 0) report.Pins = new Dictionary<string, DependencyVersion>(StringComparer.Ordinal);
                for (int i = 0; i < pins; i++)
                {
                    string name = reader.ReadString();
                    DependencyVersion pin = null;
                    if (reader.ReadBoolean())
                    {
                        pin = new DependencyVersion { Name = name, Version = reader.ReadString(),
                            Constraint = reader.ReadString(), Development = reader.ReadBoolean() };
                        if (pin.Constraint == "") pin.Constraint = null;
                    }
                    report.Pins.Add(name, pin);
                }
                int cursor = 0;
                for (int i = reader.ReadInt32(); i > 0; i--)
                {
                    int start = reader.ReadInt32(), length = reader.ReadInt32();
                    if (start < cursor || length <= 0 || start > text.Length - length) throw new InvalidDataException();
                    cursor = start + length;
                    string url = text.Substring(start, length);
                    report.Urls.Add(url);
                    int count = reader.ReadInt32();
                    if (count == 0) continue;
                    var owners = new HashSet<string>(StringComparer.Ordinal);
                    for (int n = 0; n < count; n++) owners.Add(reader.ReadString());
                    report.ResolvedOwners.Add(url, owners);
                }
                if (reader.BaseStream.Position != data.Length) throw new InvalidDataException();
                return report;
            }
        }
    }
}

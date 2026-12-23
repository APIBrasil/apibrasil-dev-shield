using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace DevShield
{
    internal sealed class AlertDecisions
    {
        internal sealed class Entry
        {
            internal string Key, Label, Note;
            internal bool FalsePositive;
        }

        private const int MaxBytes = 4 * 1024 * 1024;
        private const int MaxEntries = 10000;
        private readonly string file;
        private readonly byte[] scope;
        private Dictionary<string,Entry> entries = new Dictionary<string,Entry>();
        internal bool Failed { get; private set; }
        internal IEnumerable<Entry> Entries { get { return entries.Values; } }

        internal AlertDecisions(string directory, string root)
        {
            string id = FileAnalyzer.Fingerprint(Path.GetFullPath(root).TrimEnd('\\').ToUpperInvariant());
            file = Path.Combine(Path.GetFullPath(directory), id + ".decisions");
            scope = Encoding.UTF8.GetBytes("Dev Shield · Triagem v1 · " + id);
            if (!File.Exists(file)) return;
            try
            {
                using (var stream = LocalSource.Open(file))
                using (var reader = new BinaryReader(stream))
                {
                    if (stream.Length > MaxBytes) throw new InvalidDataException();
                    byte[] plain = ProtectedData.Unprotect(reader.ReadBytes((int)stream.Length), scope, DataProtectionScope.CurrentUser);
                    using (var data = new BinaryReader(new MemoryStream(plain)))
                    {
                        int count = data.ReadInt32();
                        if (count < 0 || count > MaxEntries) throw new InvalidDataException();
                        for (int i = 0; i < count; i++)
                        {
                            var entry = new Entry { Key = data.ReadString(), Label = data.ReadString(), Note = data.ReadString() };
                            int kind = data.ReadByte();
                            if (entry.Key.Length != 64 || !entry.Key.All(Uri.IsHexDigit) || kind > 1 ||
                                entry.Label.Length > 1200 || String.IsNullOrWhiteSpace(entry.Label) ||
                                !ValidNote(entry.Note)) throw new InvalidDataException();
                            entry.FalsePositive = kind == 1;
                            entries.Add(entry.Key, entry);
                        }
                        if (data.BaseStream.Position != plain.Length) throw new InvalidDataException();
                    }
                }
            }
            catch (Exception)
            {
                entries.Clear();
                Failed = true;
            }
        }

        private static bool ValidNote(string text)
        {
            return !String.IsNullOrWhiteSpace(text) && text.Length <= 300 && !text.Any(Char.IsControl);
        }

        internal bool Ignored(Alert alert)
        {
            return entries.Count != 0 && entries.ContainsKey(alert.DecisionKey);
        }

        internal bool Save(Alert alert, string note, bool falsePositive)
        {
            if (Failed || !ValidNote(note) || entries.Count >= MaxEntries) return false;
            var next = new Dictionary<string,Entry>(entries);
            next[alert.DecisionKey] = new Entry {
                Key = alert.DecisionKey, Note = note.Trim(), FalsePositive = falsePositive,
                Label = ActivityEntry.SafeText(alert.RelativePath + " · " + alert.Issue.Level + " · " +
                    alert.Issue.Title + " · " + alert.Issue.Package, 1000)
            };
            return Commit(next);
        }

        internal bool Restore(Entry entry)
        {
            var next = new Dictionary<string,Entry>(entries);
            return !Failed && next.Remove(entry.Key) && Commit(next);
        }

        private bool Commit(Dictionary<string,Entry> next)
        {
            string directory = Path.GetDirectoryName(file);
            string temp = Path.Combine(directory, Path.GetRandomFileName());
            try
            {
                Directory.CreateDirectory(directory);
                if (!FolderIndex.IsLocal(directory)) return false;
                using (var stream = new MemoryStream())
                using (var writer = new BinaryWriter(stream))
                {
                    writer.Write(next.Count);
                    foreach (var entry in next.Values)
                    {
                        writer.Write(entry.Key);
                        writer.Write(entry.Label);
                        writer.Write(entry.Note);
                        writer.Write(entry.FalsePositive);
                        if (stream.Length > MaxBytes) return false;
                    }
                    var payload = ProtectedData.Protect(stream.ToArray(), scope, DataProtectionScope.CurrentUser);
                    if (payload.Length > MaxBytes) return false;
                    using (var output = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                        output.Write(payload, 0, payload.Length);
                }
                try { SettingsStore.Commit(temp, file); }
                finally { if (File.Exists(temp)) File.Delete(temp); }
                entries = next;
                return true;
            }
            catch (Exception) { return false; }
        }
    }
}

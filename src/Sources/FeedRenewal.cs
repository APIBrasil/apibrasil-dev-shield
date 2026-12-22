using System;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Threading;

namespace DevShield
{
    // Só um download validado autoriza substituir uma lista existente sem intervenção do usuário.
    internal sealed class FeedRenewal
    {
        private const string Suffix = ".downloaded";
        private const int HashBytes = 32;
        private static readonly TimeSpan Lifetime = TimeSpan.FromHours(24);
        private readonly string path;
        private readonly FeedSource source;
        private readonly Func<DateTime> utcNow;
        private byte[] previous;

        public FeedRenewal(SettingsStore store, FeedSource source, Func<DateTime> utcNow)
        {
            this.source = source;
            this.utcNow = utcNow;
            path = store.PathFor(source);
        }

        internal static bool HasOrigin(string path) { return File.Exists(path + Suffix); }

        private static void Forget(string path) { File.Delete(path + Suffix); }

        // Uma importação idêntica ao último download também precisa perder o vínculo com a fonte.
        // Reservar o marcador antes da troca permite devolvê-lo caso outro leitor bloqueie o arquivo.
        internal static void CommitImport(string temp, string path)
        {
            string marker = path + Suffix;
            string backup = temp + Suffix;
            try { File.Move(marker, backup); }
            catch (FileNotFoundException)
            {
                SettingsStore.Commit(temp, path);
                return;
            }
            try { SettingsStore.Commit(temp, path); }
            catch
            {
                if (File.Exists(temp)) File.Move(backup, marker);
                throw;
            }
            File.Delete(backup);
        }

        private bool Exists()
        {
            try
            {
                if ((File.GetAttributes(path) & (FileAttributes.ReparsePoint | FileAttributes.Directory)) != 0)
                    throw new InvalidDataException();
                return true;
            }
            catch (FileNotFoundException) { return false; }
            catch (DirectoryNotFoundException) { return false; }
        }

        public bool Due(CancellationToken token, ref DateTime nextCheck)
        {
            if (!Exists()) return true;
            if (!HasOrigin(path)) return false;
            using (var reader = new BinaryReader(LocalSource.Open(path + Suffix)))
            {
                if (reader.BaseStream.Length != sizeof(long) + HashBytes) return false;
                DateTime saved = new DateTime(reader.ReadInt64(), DateTimeKind.Utc);
                var age = utcNow() - saved;
                if (age >= TimeSpan.Zero && age < Lifetime)
                {
                    if (saved + Lifetime < nextCheck) nextCheck = saved + Lifetime;
                    return false;
                }
                previous = reader.ReadBytes(HashBytes);
            }
            if (Unchanged(token)) return true;
            Forget(path);
            return false;
        }

        private bool Unchanged(CancellationToken token)
        {
            if (!Exists()) return previous == null;
            return previous != null && previous.SequenceEqual(Fingerprint(path, token));
        }

        private byte[] Fingerprint(string file, CancellationToken token)
        {
            using (var stream = LocalSource.Open(file)) return FeedList.Fingerprint(stream, source, token);
        }

        public int Download(HttpClient client, string key, CancellationToken token, bool automatic, Action validating = null)
        {
            var directory = Path.GetDirectoryName(path);
            string staging = Path.Combine(directory, Path.GetRandomFileName());
            try
            {
                int count = FeedList.Download(source, key, staging, token, client, validating);
                byte[] hash = Fingerprint(staging, token);
                // Um arquivo pode ter sido criado ou editado enquanto o servidor respondia.
                if (!FolderIndex.IsLocal(directory) || (automatic && !Unchanged(token))) throw new InvalidDataException();
                token.ThrowIfCancellationRequested();
                if (automatic && previous == null) File.Move(staging, path);
                else SettingsStore.Commit(staging, path);
                Remember(hash);
                return count;
            }
            finally { File.Delete(staging); }
        }

        private void Remember(byte[] hash)
        {
            try
            {
                Forget(path);
                using (var writer = new BinaryWriter(File.Open(path + Suffix, FileMode.CreateNew, FileAccess.Write)))
                {
                    writer.Write(utcNow().Ticks);
                    writer.Write(hash);
                }
            }
            catch (Exception error)
            {
                if (!LocalSource.Unavailable(error)) throw;
                // Sem comprovante de origem, a lista publicada volta a exigir download manual.
            }
        }
    }
}

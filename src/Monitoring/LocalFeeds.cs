using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Threading;
using Microsoft.Win32.SafeHandles;

namespace DevShield
{
    // A falha de uma lista não deve retirar da análise as demais fontes locais.
    internal sealed class LocalFeeds
    {
        private sealed class Cached
        {
            public FileInformation File;
            public byte[] Digest;
            public FeedList List;
        }

        private readonly SettingsStore store;
        private readonly Action<string,string> log;
        private readonly Dictionary<FeedSource,Cached> cache = new Dictionary<FeedSource,Cached>();
        private FeedSource unavailable;
        private bool invalidated;
        public bool Failed { get { return unavailable != FeedSource.None; } }
        internal FeedSource ActiveSources { get { return cache.Keys.Aggregate(FeedSource.None, (flags, value) => flags | value); } }
        public bool HasManifests
        {
            get { return cache.ContainsKey(FeedSource.DatadogNpm) || cache.ContainsKey(FeedSource.DatadogPyPI); }
        }

        public LocalFeeds(SettingsStore store, Action<string,string> log)
        {
            this.store = store;
            this.log = log;
        }

        public void Invalidate() { invalidated = true; }

        public string Refresh(bool full, CancellationToken token)
        {
            unavailable = FeedSource.None;
            var status = new List<string>();
            foreach (var source in FeedCatalog.All)
            {
                token.ThrowIfCancellationRequested();
                string state = Load(source, full || invalidated, token);
                if (state != null) status.Add(state);
            }
            invalidated = false;
            return status.Count == 0 ? "Sem listas locais" : String.Join(" · ", status);
        }

        private string Load(FeedSource source, bool full, CancellationToken token)
        {
            try
            {
                string path = store.PathFor(source);
                // File.Exists também retorna false em caso de acesso negado, ocultando uma falha da CLI.
                if ((File.GetAttributes(path) & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != 0)
                    throw new InvalidDataException();
                Cached current;
                if (!cache.TryGetValue(source, out current) || full || !Unchanged(path, current.File))
                {
                    // O download pode substituir o arquivo enquanto a leitura termina na versão aberta.
                    using (var stream = LocalSource.Open(path, allowReplacement: true))
                        current = Read(source, stream, current, token);
                }
                return source.Label() + " " + current.List.Count.ToString("N0") +
                    (current.File.Modified < DateTime.UtcNow.AddDays(-1) ? " (desatualizada)" : "");
            }
            catch (Exception error)
            {
                if (!LocalSource.Unavailable(error)) throw;
                bool removed = cache.Remove(source);
                if (error is FileNotFoundException || error is DirectoryNotFoundException)
                {
                    if (full || removed) log(source.Label(), "Sem lista local");
                    return null;
                }
                unavailable |= source;
                string status = source.Label() + " indisponível";
                log("Atenção", status + " · cobertura parcial");
                return status;
            }
        }

        // A consulta de metadados não disputa acesso de leitura com quem estiver usando a lista.
        private static bool Unchanged(string path, FileInformation previous)
        {
            const uint openReparsePoint = 0x00200000;
            using (var handle = CreateFileW(@"\\?\" + path, 0, FileShare.ReadWrite | FileShare.Delete,
                IntPtr.Zero, FileMode.Open, openReparsePoint, IntPtr.Zero))
            {
                if (!FolderIndex.MatchesPath(handle, path)) return false;
                var file = Inspect(handle);
                return file.Volume == previous.Volume && file.IdHigh == previous.IdHigh && file.IdLow == previous.IdLow &&
                    file.SizeHigh == previous.SizeHigh && file.SizeLow == previous.SizeLow && file.Modified == previous.Modified;
            }
        }

        private Cached Read(FeedSource source, FileStream stream, Cached current, CancellationToken token)
        {
            var file = Inspect(stream.SafeFileHandle);
            // Mesmo tamanho e horário não comprovam o conteúdo em uma leitura completa ou após importação.
            byte[] digest = FeedList.Fingerprint(stream, source, token);
            if (current == null || !current.Digest.SequenceEqual(digest))
            {
                log(source.Label(), "Carregando lista local");
                stream.Position = 0;
                current = new Cached { Digest = digest, List = FeedList.Read(stream, token, source) };
                if (current.List.Skipped > 0)
                    log(source.Label(), "Linhas ignoradas por formato incompatível · " + current.List.Skipped);
                cache[source] = current;
            }
            current.File = file;
            return current;
        }

        private static FileInformation Inspect(SafeFileHandle handle)
        {
            FileInformation file;
            if (!GetFileInformationByHandle(handle, out file) || file.Links != 1 ||
                (file.Attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != 0)
                throw new InvalidDataException();
            return file;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct FileInformation
        {
            public FileAttributes Attributes;
            public System.Runtime.InteropServices.ComTypes.FILETIME Created, Accessed, Written;
            public uint Volume, SizeHigh, SizeLow, Links, IdHigh, IdLow;
            public DateTime Modified
            {
                get { return DateTime.FromFileTimeUtc(((long)Written.dwHighDateTime << 32) | (uint)Written.dwLowDateTime); }
            }
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern SafeFileHandle CreateFileW(string path, uint access, FileShare share,
            IntPtr security, FileMode mode, uint flags, IntPtr template);

        [DllImport("kernel32.dll")]
        private static extern bool GetFileInformationByHandle(SafeFileHandle handle, out FileInformation info);

        public FeedSource Match(string address)
        {
            var sources = FeedSource.None;
            foreach (var pair in cache)
                if (pair.Value.List.Contains(address)) sources |= pair.Key;
            return sources;
        }

        private static FeedSource Manifest(Package package)
        {
            if (package.Ecosystem == "npm") return FeedSource.DatadogNpm;
            if (package.Ecosystem == "PyPI") return FeedSource.DatadogPyPI;
            return FeedSource.None;
        }

        public bool Reported(Package package)
        {
            Cached current;
            return cache.TryGetValue(Manifest(package), out current) && current.List.Contains(package);
        }

        public bool AllowsRepair(PackageFix fix)
        {
            var package = fix.Package;
            return (unavailable & Manifest(package)) == 0 && !Reported(package) &&
                !Reported(new Package(package.Ecosystem, package.Name, fix.Target));
        }

        public bool RecheckRepair(PackageFix fix, CancellationToken token)
        {
            var source = Manifest(fix.Package);
            if (source == FeedSource.None) return true;
            // O download pode terminar durante a consulta ao OSV e preservar a data do arquivo anterior.
            var current = new LocalFeeds(store, log);
            current.Load(source, false, token);
            return current.AllowsRepair(fix);
        }

        public void LogComparisons(int count, Package[] packages)
        {
            foreach (var pair in cache)
            {
                string detail = count == 1 ? "1 endereço comparado" : count + " endereços comparados";
                string ecosystem = pair.Key.Ecosystem();
                if (ecosystem != null)
                {
                    int total = packages.Count(p => p.Ecosystem == ecosystem);
                    detail = total == 1 ? "1 versão comparada" : total + " versões comparadas";
                }
                log(pair.Key.Label(), detail + " · lista de " + pair.Value.File.Modified.ToLocalTime().ToString("dd/MM/yyyy HH:mm"));
            }
        }
    }
}

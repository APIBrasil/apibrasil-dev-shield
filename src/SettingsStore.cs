using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;

namespace DevShield
{
    internal sealed class Settings
    {
        private int parallelism = Math.Max(1, Math.Min(4, Environment.ProcessorCount - 1));
        private int cpuPercent = 25;
        private int memoryMiB = 512;
        private string[] excludedFolders = new string[0];

        public Settings() { AutoUpdateLists = true; }

        public string Folder { get; set; }
        public bool AutoUpdateLists { get; set; }
        public bool Osv { get; set; }
        public bool PackageMaintenance { get; set; }
        public string PolicyPath { get; set; }
        public bool WatchExtensions { get; set; }
        public bool EconomyMode { get; set; }
        public int Parallelism
        {
            get { return parallelism; }
            set { parallelism = Math.Max(1, Math.Min(ScanBudget.MaxWorkers, value)); }
        }
        public int CpuPercent
        {
            get { return cpuPercent; }
            set { cpuPercent = Math.Max(1, Math.Min(100, value)); }
        }
        public int MemoryMiB
        {
            get { return memoryMiB; }
            set { memoryMiB = Math.Max(ScanBudget.MinMemory, Math.Min(ScanBudget.MaxMemory, value)); }
        }
        public string[] ExcludedFolders
        {
            get { return excludedFolders; }
            set { excludedFolders = ScanBudget.NormalizeFolders(value); }
        }
        public Settings Copy()
        {
            var copy = (Settings)MemberwiseClone();
            copy.excludedFolders = (string[])excludedFolders.Clone();
            return copy;
        }
        [ScriptIgnore] public string Key { get; set; }
        public string ProtectedKey { get; set; }
    }

    internal sealed class SettingsStore
    {
        private readonly string directory;
        private readonly string settingsPath;
        public string DataDirectory { get { return directory; } }
        public readonly HistoryStore History;
        internal readonly ScanEstimates Estimates = new ScanEstimates();
        public string ListPath { get { return PathFor(FeedSource.URLhaus); } }

        public string PathFor(FeedSource source)
        {
            switch (source)
            {
                case FeedSource.URLhaus: return Path.Combine(directory, "urlhaus.csv");
                case FeedSource.Phishunt: return Path.Combine(directory, "phishunt.txt");
                case FeedSource.TweetFeed: return Path.Combine(directory, "tweetfeed.txt");
                case FeedSource.PhishingDatabase: return Path.Combine(directory, "phishing-database.txt");
                case FeedSource.DatadogNpm: return Path.Combine(directory, "datadog-npm.json");
                case FeedSource.DatadogPyPI: return Path.Combine(directory, "datadog-pypi.json");
                default: throw new ArgumentOutOfRangeException("source");
            }
        }
        public bool ReadError { get; private set; }

        public SettingsStore(string directory)
        {
            this.directory = directory;
            History = new HistoryStore(directory);
            settingsPath = Path.Combine(directory, "settings.json");
        }

        public Settings Load()
        {
            ReadError = false;
            try
            {
                string json;
                try
                {
                    // Distinguir um perfil novo de um arquivo inacessível antes de abrir o diretório local.
                    File.GetAttributes(settingsPath);
                    using (var reader = new StreamReader(LocalSource.Open(settingsPath)))
                        json = reader.ReadToEnd();
                }
                catch (FileNotFoundException) { return new Settings(); }
                catch (DirectoryNotFoundException) { return new Settings(); }
                var value = new JavaScriptSerializer().Deserialize<Settings>(json);
                if (value == null) throw new InvalidDataException();
                if (!String.IsNullOrEmpty(value.ProtectedKey))
                {
                    var bytes = ProtectedData.Unprotect(Convert.FromBase64String(value.ProtectedKey),
                        null, DataProtectionScope.CurrentUser);
                    value.Key = Encoding.UTF8.GetString(bytes);
                }
                return value;
            }
            catch (Exception)
            {
                // Uma configuração inválida nunca deve autorizar consultas externas.
                ReadError = true;
                return new Settings { AutoUpdateLists = false };
            }
        }

        public void Save(Settings settings)
        {
            Directory.CreateDirectory(directory);
            settings.ProtectedKey = String.IsNullOrEmpty(settings.Key) ? "" :
                Convert.ToBase64String(ProtectedData.Protect(Encoding.UTF8.GetBytes(settings.Key),
                    null, DataProtectionScope.CurrentUser));
            var temp = Path.Combine(directory, Path.GetRandomFileName());
            try
            {
                File.WriteAllText(temp, new JavaScriptSerializer().Serialize(settings));
                Commit(temp, settingsPath);
                ReadError = false;
            }
            finally { File.Delete(temp); }
        }

        public int Import(string path, CancellationToken token = default(CancellationToken), Action validating = null,
                          FeedSource source = FeedSource.URLhaus)
        {
            token.ThrowIfCancellationRequested();
            Directory.CreateDirectory(directory);
            if (!FolderIndex.IsLocal(directory)) throw new InvalidDataException();
            if (new FileInfo(path).Length > FeedList.ByteLimit(source))
                throw new InvalidDataException("Lista acima do limite da fonte.");
            string temp = Path.Combine(directory, Path.GetRandomFileName());
            try
            {
                File.Copy(path, temp);
                if (validating != null) validating();
                int count = FeedList.Load(temp, token, source).Count;
                token.ThrowIfCancellationRequested();
                FeedRenewal.CommitImport(temp, PathFor(source));
                return count;
            }
            finally { File.Delete(temp); }
        }

        public bool ReserveDownload(FeedSource source = FeedSource.URLhaus, DateTime? utcNow = null)
        {
            Directory.CreateDirectory(directory);
            if (!FolderIndex.IsLocal(directory)) throw new InvalidDataException();
            var stamp = source == FeedSource.URLhaus ? Path.Combine(directory, "last-request") : PathFor(source) + ".last-request";
            var now = utcNow ?? DateTime.UtcNow;
            if (File.Exists(stamp))
            {
                if ((File.GetAttributes(stamp) & FileAttributes.ReparsePoint) != 0) throw new InvalidDataException();
                var age = now - File.GetLastWriteTimeUtc(stamp);
                if (age >= TimeSpan.Zero && age < TimeSpan.FromMinutes(5)) return false;
            }
            var temp = Path.Combine(directory, Path.GetRandomFileName());
            try
            {
                File.Open(temp, FileMode.CreateNew, FileAccess.Write).Dispose();
                File.SetLastWriteTimeUtc(temp, now);
                Commit(temp, stamp);
                return true;
            }
            finally { File.Delete(temp); }
        }

        public void Approve(string root, ScanResult scan)
        {
            if (scan == null || scan.Incomplete != 0 || scan.Fingerprints.Count == 0)
                throw new InvalidOperationException("A referência exige uma leitura completa.");
            Directory.CreateDirectory(directory);
            var temp = Path.Combine(directory, Path.GetRandomFileName());
            try
            {
                var trust = TrustReference.For(directory, root);
                File.WriteAllBytes(temp, trust.Encode(scan));
                Commit(temp, trust.Path);
            }
            finally { File.Delete(temp); }
        }

        public void Compare(string root, ScanResult scan, ScanBudget budget = null)
        {
            TrustReference.For(directory, root).Compare(scan, budget);
        }

        internal static void Commit(string temp, string path)
        {
            if (File.Exists(path)) File.Replace(temp, path, null);
            else File.Move(temp, path);
        }
    }
}

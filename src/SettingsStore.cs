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
        public string Folder { get; set; }
        public bool Osv { get; set; }
        public string PolicyPath { get; set; }
        public bool WatchExtensions { get; set; }
        public Settings Copy() { return (Settings)MemberwiseClone(); }
        [ScriptIgnore] public string Key { get; set; }
        public string ProtectedKey { get; set; }
    }

    internal sealed class SettingsStore
    {
        private readonly string directory;
        private readonly string settingsPath;
        public string DataDirectory { get { return directory; } }
        public readonly HistoryStore History;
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
            if (!File.Exists(settingsPath)) return new Settings();
            try
            {
                var value = new JavaScriptSerializer().Deserialize<Settings>(File.ReadAllText(settingsPath));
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
                return new Settings();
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
            if (new FileInfo(path).Length > FeedList.ByteLimit(source))
                throw new InvalidDataException("Lista acima do limite da fonte.");
            string temp = Path.Combine(directory, Path.GetRandomFileName());
            try
            {
                File.Copy(path, temp);
                if (validating != null) validating();
                int count = FeedList.Load(temp, token, source).Count;
                token.ThrowIfCancellationRequested();
                Commit(temp, PathFor(source));
                return count;
            }
            finally { File.Delete(temp); }
        }

        public bool ReserveDownload(FeedSource source = FeedSource.URLhaus)
        {
            Directory.CreateDirectory(directory);
            var stamp = source == FeedSource.URLhaus ? Path.Combine(directory, "last-request") : PathFor(source) + ".last-request";
            if (File.Exists(stamp) && File.GetLastWriteTimeUtc(stamp).AddMinutes(5) > DateTime.UtcNow)
                return false;
            File.WriteAllText(stamp, "");
            return true;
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

        public void Compare(string root, ScanResult scan)
        {
            TrustReference.For(directory, root).Compare(scan);
        }

        internal static void Commit(string temp, string path)
        {
            if (File.Exists(path)) File.Replace(temp, path, null);
            else File.Move(temp, path);
        }
    }
}

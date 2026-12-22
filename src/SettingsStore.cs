using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Web.Script.Serialization;

namespace DevShield
{
    internal sealed class Settings
    {
        public string Folder { get; set; }
        public bool Osv { get; set; }
        [ScriptIgnore] public string Key { get; set; }
        public string ProtectedKey { get; set; }
    }

    internal sealed class SettingsStore
    {
        private readonly string directory;
        private readonly string settingsPath;
        public string ListPath { get { return Path.Combine(directory, "urlhaus.csv"); } }
        public bool ReadError { get; private set; }

        public SettingsStore(string directory)
        {
            this.directory = directory;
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

        public void Import(string path)
        {
            Directory.CreateDirectory(directory);
            if (new FileInfo(path).Length > 128 * 1024 * 1024)
                throw new InvalidDataException("Lista acima de 128 MiB.");
            string temp = Path.Combine(directory, Path.GetRandomFileName());
            try
            {
                File.Copy(path, temp);
                UrlhausList.Load(temp);
                Commit(temp, ListPath);
            }
            finally { File.Delete(temp); }
        }

        public bool ReserveDownload()
        {
            Directory.CreateDirectory(directory);
            var stamp = Path.Combine(directory, "last-request");
            if (File.Exists(stamp) && File.GetLastWriteTimeUtc(stamp).AddMinutes(5) > DateTime.UtcNow)
                return false;
            File.WriteAllText(stamp, "");
            return true;
        }

        private static void Commit(string temp, string path)
        {
            if (File.Exists(path)) File.Replace(temp, path, null);
            else File.Move(temp, path);
        }
    }
}

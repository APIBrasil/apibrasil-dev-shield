using System;
using System.IO;

namespace DevShield
{
    internal static class SettingsTests
    {
        public static void Run()
        {
            string directory = Path.Combine(Path.GetTempPath(), "devshield-settings-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(directory);
            try
            {
                var store = new SettingsStore(directory);
                var settings = store.Load();
                Check.True(settings.AutoUpdateLists && !settings.Osv && String.IsNullOrEmpty(settings.Key),
                    "Começar com listas públicas e sem consultas de pacotes ou chave");
                File.WriteAllText(Path.Combine(directory, "settings.json"), "{}");
                Check.True(store.Load().AutoUpdateLists, "Ativar listas diárias em perfis antigos");
                string profile = Path.Combine(directory, "settings.json");
                File.WriteAllText(profile, @"{""Osv"":true,""Parallelism"":999,""CpuPercent"":-5,""MemoryMiB"":1}");
                var legacy = store.Load();
                store.Save(legacy);
                var saved = new System.Web.Script.Serialization.JavaScriptSerializer()
                    .Deserialize<System.Collections.Generic.Dictionary<string,object>>(File.ReadAllText(profile));
                Check.True(legacy.Osv && saved.ContainsKey("PackageMaintenance") && !(bool)saved["PackageMaintenance"],
                    "O OSV de um perfil antigo não autoriza manutenção de pacotes");
                Check.True((int)saved["Parallelism"] <= 8 && (int)saved["CpuPercent"] > 0 && (int)saved["MemoryMiB"] >= 128,
                    "Aplicar limites seguros mesmo quando o perfil foi editado fora do aplicativo");
                settings.AutoUpdateLists = false;
                settings.Folder = directory;
                settings.Key = "TEST_ONLY_DEVSHIELD";
                settings.Osv = true;
                store.Save(settings);
                Check.True(!File.ReadAllText(Path.Combine(directory, "settings.json")).Contains(settings.Key),
                    "Chave não pode aparecer em texto claro");
                Check.Equal(settings.Key, store.Load().Key, "Proteção por usuário do Windows");
                Check.True(store.Load().Osv, "Preferência do OSV persistida");
                Check.True(!store.Load().AutoUpdateLists, "Lembrar quando o usuário desliga a renovação");
                DropsObsoletePreferences(store, settings.Key);
                var sample = Path.Combine(directory, "urls.txt");
                File.WriteAllText(sample, "https://unit.invalid/download");
                store.Import(sample);
                Check.True(FeedList.Load(store.ListPath).Contains("https://unit.invalid/download"), "Importar lista");
                File.WriteAllText(sample, "inválida");
                bool rejected = false;
                try { store.Import(sample); } catch (InvalidDataException) { rejected = true; }
                Check.True(rejected, "Recusar lista inválida");
                Check.True(FeedList.Load(store.ListPath).Count == 1, "Falha mantém a última lista");
                Check.True(store.ReserveDownload() && !store.ReserveDownload(), "Intervalo de cinco minutos");
                File.WriteAllText(Path.Combine(directory, "settings.json"), "{");
                Check.True(!store.Load().Osv && !store.Load().AutoUpdateLists && store.ReadError,
                    "Erro de configuração desliga consultas e downloads");
            }
            finally { Directory.Delete(directory, true); }
        }

        private static void DropsObsoletePreferences(SettingsStore store, string key)
        {
            string path = Path.Combine(store.DataDirectory, "settings.json");
            string previous = File.ReadAllText(path);
            string extras = @"""HashList"":""old"",""YaraTool"":""old"",""YaraRules"":""old"",""VaultFolder"":""old"",";
            File.WriteAllText(path, previous.Insert(1, extras));
            var loaded = store.Load();
            Check.True(!store.ReadError && loaded.Osv && loaded.Key == key && loaded.Folder == store.DataDirectory,
                "A atualização preserva as preferências válidas e a chave protegida");
            store.Save(loaded);
            string saved = File.ReadAllText(path);
            Check.True(!saved.Contains("HashList") && !saved.Contains("YaraTool") &&
                       !saved.Contains("YaraRules") && !saved.Contains("VaultFolder"),
                "Não guardar caminhos de opções descontinuadas");
        }
    }
}

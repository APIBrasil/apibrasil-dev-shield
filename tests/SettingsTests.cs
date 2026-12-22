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
                Check.True(!settings.Osv && String.IsNullOrEmpty(settings.Key), "Sem rede ao iniciar");
                settings.Folder = directory;
                settings.Key = "TEST_ONLY_DEVSHIELD";
                settings.Osv = true;
                store.Save(settings);
                Check.True(!File.ReadAllText(Path.Combine(directory, "settings.json")).Contains(settings.Key),
                    "Chave não pode aparecer em texto claro");
                Check.Equal(settings.Key, store.Load().Key, "Proteção por usuário do Windows");
                Check.True(store.Load().Osv, "Preferência do OSV persistida");
                var sample = Path.Combine(directory, "urls.txt");
                File.WriteAllText(sample, "https://unit.invalid/download");
                store.Import(sample);
                Check.True(UrlhausList.Load(store.ListPath).Contains("https://unit.invalid/download"), "Importar lista");
                File.WriteAllText(sample, "inválida");
                bool rejected = false;
                try { store.Import(sample); } catch (InvalidDataException) { rejected = true; }
                Check.True(rejected, "Recusar lista inválida");
                Check.True(UrlhausList.Load(store.ListPath).Count == 1, "Falha mantém a última lista");
                Check.True(store.ReserveDownload() && !store.ReserveDownload(), "Intervalo de cinco minutos");
                File.WriteAllText(Path.Combine(directory, "settings.json"), "{");
                Check.True(!store.Load().Osv && store.ReadError, "Erro de configuração desliga consultas");
            }
            finally { Directory.Delete(directory, true); }
        }
    }
}

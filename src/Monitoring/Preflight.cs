using System;
using System.Threading;

namespace DevShield
{
    // O chamador só pode prosseguir com o código zero. O Shield nunca executa o instalador do projeto.
    internal static class Preflight
    {
        public static int Run(string folder, SettingsStore store)
        {
            try
            {
                var settings = store.Load();
                if (store.ReadError || !FolderIndex.IsLocal(folder)) return 2;
                settings.Folder = folder;
                settings.WatchExtensions = false;
                using (var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(5)))
                {
                    return Inspect(settings, store, timeout.Token).Result.ExitCode;
                }
            }
            catch (Exception) { return 2; } // Nenhuma falha deve liberar a instalação ou ecoar dados do projeto.
        }

        public static Snapshot Inspect(Settings settings, SettingsStore store, CancellationToken token)
        {
            // Uma exclusão de conveniência do painel nunca libera a instalação no terminal.
            settings = settings.Copy();
            settings.ExcludedFolders = null;
            var history = new HistoryRecorder(store.History, settings.Folder);
            history.Begin(settings.Folder, "Pré-instalação");
            Action<string,string,string> log = (kind, path, detail) => history.Add(new ActivityEntry(kind, path, detail));
            Snapshot completed = null;
            try
            {
                log("Monitor", "", "Pré-verificação iniciada");
                var inspection = new Inspection(settings, store, null, log);
                completed = inspection.RunTracked(null, token);
                log("Monitor", "", completed.Result.Verdict);
                return completed;
            }
            finally
            {
                if (completed == null) log("Monitor", "", "Pré-verificação interrompida");
                var saved = history.Finish(completed, token.IsCancellationRequested ? "Cancelada" : "Falhou").GetAwaiter().GetResult();
                if (completed != null) completed.HistorySaved = saved;
            }
        }
    }
}

using System;
using System.IO;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;

namespace DevShield
{
    // O aplicativo mantém uma atualização por vez, mesmo sem a janela de ajustes aberta.
    internal sealed class FeedUpdater : IDisposable
    {
        public FeedSource Source { get; private set; }
        private readonly SettingsStore store;
        private readonly HttpClient http;
        private readonly string lastSourcePath;
        private CancellationTokenSource pending;
        private bool disposed;

        public bool Busy { get { return pending != null; } }
        public bool Updated { get; private set; }
        public string Status { get; private set; }
        public event Action<string, bool> Changed;

        public FeedUpdater(SettingsStore store) : this(store, SourceHttp.Client) { }

        internal FeedUpdater(SettingsStore store, HttpClient http)
        {
            this.store = store;
            this.http = http;
            lastSourcePath = Path.Combine(store.DataDirectory, "last-url-source");
            Status = String.Empty;
        }

        public DateTime? ModifiedUtc(FeedSource source)
        {
            var file = new FileInfo(store.PathFor(source));
            if (!file.Exists || (file.Attributes & FileAttributes.ReparsePoint) != 0) return null;
            return file.LastWriteTimeUtc;
        }

        public FeedSource PreferredSource()
        {
            if (Busy) return Source;
            var last = FeedSource.None;
            try
            {
                var marker = new FileInfo(lastSourcePath);
                if (marker.Exists && marker.Length == 1 && (marker.Attributes & FileAttributes.ReparsePoint) == 0)
                    using (var stream = marker.OpenRead()) last = (FeedSource)stream.ReadByte();
            }
            catch (Exception error)
            {
                if (!LocalSource.Unavailable(error)) throw;
                // Sem o marcador, inclusive em versões anteriores, vale o arquivo mais recente.
            }
            var preferred = FeedSource.URLhaus;
            var newest = DateTime.MinValue;
            foreach (var source in FeedCatalog.All)
            {
                var date = ModifiedUtc(source);
                if (!date.HasValue) continue;
                if (source == last) return source;
                if (date.Value <= newest) continue;
                newest = date.Value;
                preferred = source;
            }
            return preferred;
        }

        // A importação preserva a data original do arquivo. Basta guardar a fonte, sem salvar ajustes pendentes.
        private void RememberSource()
        {
            try
            {
                File.Delete(lastSourcePath);
                using (var stream = File.Open(lastSourcePath, FileMode.CreateNew, FileAccess.Write))
                    stream.WriteByte((byte)Source);
            }
            catch (Exception error)
            {
                if (!LocalSource.Unavailable(error)) throw;
                // A lista já foi publicada e continua válida sem o marcador de seleção.
            }
        }

        public bool StartImport(string path, FeedSource source = FeedSource.URLhaus)
        {
            if (disposed || Busy) return false;
            Source = source;
            if (String.IsNullOrWhiteSpace(path))
            {
                Publish("Escolha um arquivo para importar.", false);
                return false;
            }
            string label = source.Label();
            Transfer("Lendo a lista local de " + label + "…",
                "Não foi possível importar a lista de " + label + ". Confira o formato.",
                (token, progress) => store.Import(path, token, () => progress.Report("Validando a lista de " + label + "…"), source));
            return true;
        }

        public bool StartDownload(FeedSource source, string authKey = null)
        {
            if (disposed || Busy) return false;
            Source = source;
            if (source == FeedSource.URLhaus && !UrlhausList.IsValidKey(authKey))
            {
                Publish("Confira a Auth-Key do URLhaus antes de baixar a lista.", false);
                return false;
            }
            string label = source.Label();
            Transfer("Preparando a atualização de " + label + "…",
                "Falha ao atualizar " + label + ". " + (source == FeedSource.URLhaus ? "Confira a chave e a conexão." : "Confira a conexão e tente de novo."),
                (token, progress) => {
                    if (!store.ReserveDownload(source)) return null;
                    progress.Report("Baixando a lista de " + label + "…");
                    return FeedList.Download(source, authKey, store.PathFor(source), token, http,
                        () => progress.Report("Validando a lista de " + label + "…"));
                });
            return true;
        }

        private async void Transfer(string initial, string failure, Func<CancellationToken, IProgress<string>, int?> update)
        {
            var source = new CancellationTokenSource();
            pending = source;
            var token = source.Token;
            var progress = new Progress<string>(stage => {
                if (!disposed && pending == source) Publish(stage, false);
            });
            Publish(initial, false);
            string message;
            bool updated = false;
            try
            {
                int? count = await Task.Run(() => {
                    var result = update(token, progress);
                    if (result.HasValue) RememberSource();
                    return result;
                }, token);
                updated = count.HasValue;
                message = updated ? String.Format("{0} atualizado com {1:N0} {2}.", Source.Label(), count, Source.Unit(count.Value))
                    : "Aguarde cinco minutos entre downloads de " + Source.Label() + ".";
            }
            catch (Exception)
            {
                // Erros de rede e de arquivo podem trazer a chave ou caminhos privados.
                message = failure + " A lista local não foi alterada.";
            }
            // Mesmo um arquivo pequeno pode terminar antes de a interface receber os marcos já enfileirados.
            await Task.Yield();
            source.Dispose();
            pending = null;
            if (!disposed) Publish(message, updated);
        }

        private void Publish(string message, bool updated)
        {
            Updated = updated;
            Status = message;
            if (Changed != null) Changed(message, updated);
        }

        public void Dispose()
        {
            if (disposed) return;
            disposed = true;
            if (pending != null) pending.Cancel();
            Changed = null;
        }
    }
}

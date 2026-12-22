using System;
using System.Drawing;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace DevShield
{
    internal sealed class Preferences : Form
    {
        private readonly CheckBox startup, osv;
        private readonly TextBox key;
        private readonly Label note;
        private readonly Button import, download, save, cancel;
        private readonly SettingsStore store;
        private readonly Settings original;
        private CancellationTokenSource transfer;
        public Settings Updated { get; private set; }
        public bool AutoStart { get { return startup.Checked; } }
        public bool ListChanged { get; private set; }

        public Preferences(SettingsStore store, Settings original, bool autoStart)
        {
            this.store = store;
            this.original = original;
            SuspendLayout();
            Theme.Setup(this, "Fontes e ajustes", 644, 556);
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MinimizeBox = MaximizeBox = false;
            StartPosition = FormStartPosition.CenterParent;
            Theme.TextAt(this, "Fontes e ajustes", 23, 15, 590, 48, 18, Theme.Ink, true);
            startup = Toggle("Iniciar na bandeja quando eu entrar no Windows", 72, autoStart);
            osv = Toggle("Consultar versões de pacotes no OSV", 124, original.Osv);
            Theme.TextAt(this, "Ao ativar, você envia ao OSV nomes, versões e ecossistemas, inclusive de pacotes privados. O código e os caminhos ficam neste computador.",
                45, 155, 558, 59, 10, Theme.Muted);
            Theme.TextAt(this, "Lista de URLs do URLhaus", 23, 228, 593, 32, 12, Theme.Ink, true);
            Theme.TextAt(this, "Importe um TXT ou CSV, ou informe sua Auth-Key para baixar a lista recente. A comparação acontece neste computador. A chave é salva com proteção do Windows.",
                24, 266, 595, 60, 10, Theme.Muted);
            key = Theme.Place(this, new TextBox { UseSystemPasswordChar = true, MaxLength = 256,
                AccessibleName = "Auth-Key do URLhaus", Text = original.Key ?? "", Font = Theme.Face(12, false)
            }, 27, 337, 580, 34);
            import = Theme.ButtonAt(this, "Importar lista", 27, 380, 174);
            download = Theme.ButtonAt(this, "Baixar com chave", 214, 380, 198);
            note = Theme.TextAt(this, "A importação ou o download substitui a lista local imediatamente.", 24, 423, 592, 57, 10, Theme.Muted);
            cancel = Theme.ButtonAt(this, "Cancelar", 331, 494, 126);
            save = Theme.ButtonAt(this, "Salvar", 469, 494, 140, true);
            CancelButton = cancel;
            AcceptButton = save;
            import.Click += (s,e) => ImportList();
            download.Click += (s,e) => DownloadList();
            save.Click += (s,e) => SaveChanges();
            cancel.Click += (s,e) => Close();
            FormClosing += (s,e) => {
                if (transfer == null) return;
                transfer.Cancel();
                note.Text = "Cancelando a operação…";
                e.Cancel = true;
            };
            ResumeLayout(true);
        }

        private CheckBox Toggle(string label, int y, bool value)
        {
            return Theme.Place(this, new CheckBox { Text = label, Checked = value,
                Font = Theme.Face(10.5f, true), Cursor = Cursors.Hand }, 27, y, 583, 34);
        }

        private void SaveChanges()
        {
            Updated = new Settings { Folder = original.Folder, Key = key.Text.Trim(), Osv = osv.Checked };
            DialogResult = DialogResult.OK;
        }

        private void ImportList()
        {
            using (var dialog = new OpenFileDialog { Title = "Importar lista local", Filter = "Lista de URLs|*.csv;*.txt" })
            {
                if (dialog.ShowDialog(this) != DialogResult.OK) return;
                var path = dialog.FileName;
                Transfer(t => store.Import(path), "Não foi possível ler a lista. Confira o formato e o tamanho.");
            }
        }

        private void DownloadList()
        {
            var value = key.Text.Trim();
            if (value.Length == 0)
            {
                note.Text = "Preencha a Auth-Key antes de baixar a lista.";
                key.Focus();
                return;
            }
            Transfer(t => {
                if (!store.ReserveDownload()) throw new InvalidOperationException();
                UrlhausList.Download(value, store.ListPath, t);
            }, "Falha no download. Confira a chave e a conexão. A lista anterior foi preservada.");
        }

        private async void Transfer(Action<CancellationToken> action, string failure)
        {
            transfer = new CancellationTokenSource();
            save.Enabled = import.Enabled = download.Enabled = key.Enabled = false;
            note.Text = "Validando a lista…";
            note.ForeColor = Theme.Muted;
            try
            {
                await Task.Run(() => action(transfer.Token));
                ListChanged = true;
                note.ForeColor = Theme.Teal;
                note.Text = "Lista atualizada. A próxima verificação usará os novos dados.";
            }
            catch (OperationCanceledException) { note.Text = "Transferência cancelada."; }
            catch (InvalidOperationException) { note.Text = "Aguarde cinco minutos entre downloads do URLhaus."; }
            catch (Exception) { note.ForeColor = Theme.Amber; note.Text = failure; }
            finally
            {
                transfer.Dispose();
                transfer = null;
                save.Enabled = import.Enabled = download.Enabled = key.Enabled = true;
            }
        }
    }
}

using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace DevShield
{
    internal sealed partial class ShieldContext
    {
        private CancellationTokenSource appUpdate;
        private bool installing;

        private bool CanRestart()
        {
            // A quarentena pode estar restaurando um pacote enquanto o download termina.
            foreach (Form dialog in Application.OpenForms)
            {
                if (!dialog.Modal) continue;
                View.SetTransfer("Feche a caixa de diálogo e clique em Atualizar novamente.", true);
                return false;
            }
            if (scanDialog != null && scanDialog.Scanning)
                UpdateMessage("Aguarde o fim da varredura em Escanear antes de atualizar.", false);
            else if (preferences != null)
                UpdateMessage("Salve ou feche Fontes e ajustes antes de atualizar.", false);
            else if (updater.ManualTransfer)
                UpdateMessage("Aguarde a conclusão da transferência da lista antes de atualizar.", false);
            else return true;
            return false;
        }

        private void UpdateMessage(string message, bool failed)
        {
            View.Journal.Write(failed ? "Atenção" : "Atualização", "", message);
            if (View.Visible && View.WindowState != FormWindowState.Minimized)
                MessageBox.Show(View, message, "Atualizar o Dev Shield", MessageBoxButtons.OK,
                    failed ? MessageBoxIcon.Warning : MessageBoxIcon.Information);
            else ShowTrayNotice("Atualizar o Dev Shield", message, failed ? ToolTipIcon.Warning : ToolTipIcon.Info);
        }

        private async void UpdateApplication()
        {
            if (closed || WindowsPackage.Current.HasIdentity || appUpdate != null || !CanRestart()) return;
            using (var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(3)))
            {
                appUpdate = timeout;
                View.UpdateApp.Enabled = false;
                View.UpdateApp.Text = "Buscando…";
                var current = typeof(Program).Assembly.GetName().Version;
                var target = Application.ExecutablePath;
                try
                {
                    var release = new UpdateRelease(SourceHttp.Client);
                    var package = await Task.Run(() => release.Fetch(current, UpdateInstall.UsesMsi(target), timeout.Token));
                    if (closed) return;
                    if (package == null)
                    {
                        UpdateMessage("Você já usa a versão mais recente do Dev Shield (" + current.ToString(3) + ").", false);
                        return;
                    }
                    if (!CanRestart()) return;
                    installing = true;
                    View.UpdateApp.Text = "Instalando…";
                    View.Enabled = false;
                    if (scanDialog != null) scanDialog.Enabled = false;
                    await Task.Run(() => UpdateRunner.Start(store.DataDirectory, package, timeout.Token));
                    if (!closed) ExitThread();
                }
                catch (Exception error)
                {
                    // Os links temporários do GitHub podem conter parâmetros de acesso.
                    if (!closed) UpdateMessage(installing
                        ? "Não foi possível iniciar a instalação. Confira as permissões da pasta e tente novamente."
                        : error is InvalidDataException || error is System.Security.Cryptography.CryptographicException
                            ? "Não foi possível validar a atualização. A versão instalada foi mantida."
                            : "Não foi possível baixar a atualização. Confira a conexão e tente novamente.", true);
                }
                finally
                {
                    appUpdate = null;
                    installing = false;
                    if (!closed)
                    {
                        View.Enabled = true;
                        if (scanDialog != null) scanDialog.Enabled = true;
                        View.UpdateApp.Enabled = true;
                        View.UpdateApp.Text = "Atualizar";
                    }
                }
            }
        }
    }
}

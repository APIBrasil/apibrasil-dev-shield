using System;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace DevShield
{
    // Mostra uma integração copiável. A escolha do projeto nunca inicia uma instalação.
    internal sealed class IntegrationDialog : Form
    {
        private readonly Label status;
        private readonly TextBox detail, powershell;
        private readonly CancellationTokenSource cancellation = new CancellationTokenSource();

        public IntegrationDialog(Settings settings, SettingsStore store, string project, WindowsPackage package = null)
        {
            string executable = (package ?? WindowsPackage.Current).CommandPath;
            bool git = project == null;
            SuspendLayout();
            if (git)
            {
                var body = new DialogBody(this, "Antes do commit", "\uE8AB", 624, "Verificar o próximo commit");
                body.Section("Git Bash");
                body.Paragraph("O comando procura segredos nas linhas adicionadas ao diff preparado pelo Git. " +
                    "Execute na raiz do repositório ou adicione ao hook pre-commit sem substituir os hooks existentes.");
                var command = body.Output("Comando para o Git Bash", 104, true);
                command.Text = GitCommand(executable);
                body.Paragraph("No campo acima, use Ctrl+A para selecionar o comando e Ctrl+C para copiar.", 8);
                body.Section("Códigos de saída", true);
                body.Paragraph("0    O Dev Shield analisou o diff sem emitir alertas.", 8).ForeColor = Theme.Body;
                body.Paragraph("1    Há um possível segredo ou arquivo .env.").ForeColor = Theme.Body;
                body.Paragraph("2    A leitura ficou incompleta ou o formato é incompatível.").ForeColor = Theme.Body;
                body.Paragraph("O monitor não intercepta commits. O diff pode incluir trechos de arquivos .env.", 16);
            }
            else
            {
                var body = new DialogBody(this, "Verificar projeto", "\uE896", 644, "Pré-instalação");
                status = body.Paragraph("Verificando os arquivos disponíveis na pasta…");
                status.ForeColor = Theme.Sky;
                status.AccessibleRole = AccessibleRole.StatusBar;
                detail = body.Output("Resultado da verificação", 144);
                detail.Text = project;
                body.Section("PowerShell para projetos npm com lockfile", true);
                body.Paragraph("Integração opcional. Execute na pasta do projeto. O comando verifica a pasta novamente " +
                    "e só instala as dependências se o código de saída for zero.");
                powershell = body.Output("Comando para o PowerShell", 128, true);
                body.Paragraph("No campo acima, use Ctrl+A para selecionar o comando e Ctrl+C para copiar.", 8);
                Shown += (s,e) => CheckProject(settings, store, project, executable);
            }
            var close = DialogFields.FooterButton(DialogFields.Footer(this), "Fechar", 124, primary: true);
            close.DialogResult = DialogResult.Cancel;
            CancelButton = close;
            ActiveControl = close;
            ResumeLayout(true);
        }

        private static string GitCommand(string executable)
        {
            string shield = executable.Replace("'", "'\\''").Replace('\\', '/');
            return "set -o pipefail\r\ngit diff --cached --no-ext-diff --no-textconv --no-color -U0 | '" +
                shield + "' --check-staged || exit 1";
        }

        private async void CheckProject(Settings original, SettingsStore store, string folder, string executable)
        {
            var settings = original.Copy();
            settings.Folder = folder;
            settings.WatchExtensions = false;
            var token = cancellation.Token;
            try
            {
                var snapshot = await Task.Run(() => Preflight.Inspect(settings, store, token));
                if (token.IsCancellationRequested) return;
                var result = snapshot.Result;
                status.Text = result.Verdict;
                status.ForeColor = result.ExitCode == 0 ? Theme.Mint : Theme.Amber;
                var text = new System.Text.StringBuilder();
                text.AppendLine(folder).AppendLine(snapshot.OsvStatus + " · " + snapshot.UrlStatus);
                if (!snapshot.HistorySaved) text.AppendLine("Não foi possível salvar esta verificação no histórico.");
                text.AppendFormat("Código {0} · {1} alertas · {2} leituras incompletas · {3} referências pendentes\r\n",
                    result.ExitCode, result.Alerts.Count, result.Incomplete, result.Unresolved);
                for (int i = 0; i < Math.Min(result.Alerts.Count, 15); i++)
                {
                    var alert = result.Alerts[i];
                    text.AppendLine(alert.Issue.Level + " · " + alert.Issue.Title + " · " + alert.RelativePath);
                }
                if (result.Alerts.Count > 15) text.AppendLine("Selecione a pasta no painel para revisar os outros alertas.");
                detail.Text = text.ToString();
                powershell.Text = "$shield = '" + executable.Replace("'", "''") + "'\r\n" +
                    "$check = Start-Process $shield -ArgumentList '--check', ('\"' + $PWD.Path + '\"') -Wait -PassThru -WindowStyle Hidden\r\n" +
                    "if ($check.ExitCode -eq 0) { npm ci --ignore-scripts }";
            }
            catch (OperationCanceledException) { /* Fechar cancela a verificação independente. */ }
            catch (Exception)
            {
                if (token.IsCancellationRequested) return;
                status.ForeColor = Theme.Amber;
                status.Text = "Verificação interrompida. Confira a pasta antes de instalar.";
            }
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing && !cancellation.IsCancellationRequested) { cancellation.Cancel(); cancellation.Dispose(); }
            base.Dispose(disposing);
        }
    }
}

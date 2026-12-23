using System;
using System.IO;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace DevShield
{
    internal sealed class QuarantineDialog : Form
    {
        private readonly PackageQuarantine vault;
        private readonly Label status;
        private readonly DashboardNotice empty;
        private readonly ListBox items;
        private readonly TextBox detail;
        private readonly Button close;
        private bool restoring;
        internal bool Restored { get; private set; }
        internal readonly Button Restore;

        public QuarantineDialog(PackageQuarantine vault)
        {
            this.vault = vault;
            SuspendLayout();
            Theme.Setup(this, "Quarentena", 688, 460);
            StartPosition = FormStartPosition.CenterParent;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MinimizeBox = MaximizeBox = ShowInTaskbar = false;
            DialogFields.Header(this, "\uE72E", "Quarentena");
            status = Theme.TextAt(this, "", 24, 82, 640, 48, 10.5f, Theme.Body);
            status.AccessibleRole = AccessibleRole.StatusBar;
            empty = Theme.Place(this, new DashboardNotice(), 24, 118, 640, 242);
            items = Theme.Place(this, new ListBox {
                BackColor = Theme.Paper, ForeColor = Theme.Ink, BorderStyle = BorderStyle.None,
                IntegralHeight = false, FormattingEnabled = true, HorizontalScrollbar = true,
                Font = Theme.Face(11, false), AccessibleName = "Pacotes em quarentena"
            }, 26, 142, 636, 108);
            items.Format += (s,e) => {
                var item = (QuarantineEntry)e.ListItem;
                e.Value = item.Created.ToString("dd/MM/yyyy HH:mm") + "     " + item.Package + "     " + item.MalwareId;
            };
            detail = DialogFields.Output(this, "Pasta original do pacote", 26, 262, 636, 98);
            var footer = DialogFields.Footer(this);
            close = Theme.ButtonAt(footer, "Fechar", 336, 20, 126);
            close.DialogResult = DialogResult.Cancel;
            CancelButton = close;
            Restore = Theme.ButtonAt(footer, "Restaurar pacote", 474, 20, 188, glyph: "\uE7A7");
            Restore.Click += (s,e) => ConfirmRestore();
            items.SelectedIndexChanged += (s,e) => {
                var item = items.SelectedItem as QuarantineEntry;
                Restore.Enabled = item != null;
                detail.Text = item == null ? "" : item.OriginalPath;
            };
            Reload();
            if (items.Items.Count == 0)
            {
                status.Visible = false;
                empty.SetBounds(24, 72, 640, 216);
                ClientSize = new System.Drawing.Size(688, empty.Bottom + footer.Height);
                Restore.Visible = false;
                close.Left = 536;
            }
            ResumeLayout(true);
        }

        private void Reload()
        {
            items.Items.Clear();
            Restore.Enabled = false;
            detail.Clear();
            try
            {
                items.Items.AddRange(vault.Entries());
                bool any = items.Items.Count > 0;
                status.Text = any ? "Restaure somente se tiver confirmado a origem do pacote. Ele voltará a ficar disponível no projeto." : "";
                empty.Visible = !any;
                if (!any) empty.SetMessage("Nenhum pacote disponível para restauração",
                    "Para ver os itens de um disco removível, conecte a unidade original.", "\uE72E", Theme.Accent);
                if (any) items.SelectedIndex = 0;
                items.Visible = detail.Parent.Visible = any;
            }
            catch (InvalidDataException)
            {
                items.Visible = detail.Parent.Visible = false;
                empty.Visible = true;
                empty.SetMessage("Não foi possível ler a quarentena",
                    "Confira o acesso à pasta de dados e abra a quarentena novamente.", "\uE7BA", Theme.Amber);
            }
        }

        private async void ConfirmRestore()
        {
            var item = items.SelectedItem as QuarantineEntry;
            if (item == null || restoring) return;
            if (MessageBox.Show(this, "O OSV identificou este pacote como malware. Restaurá-lo pode expor o projeto a riscos.\r\n\r\n" +
                item.Package + "   ·   " + item.MalwareId + "\r\n" + item.OriginalPath + "\r\n\r\nRestaurar o pacote?",
                "Confirmar restauração", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
                return;
            restoring = true;
            Restore.Enabled = items.Enabled = close.Enabled = false;
            status.Text = "Conferindo o conteúdo e a pasta de destino…";
            try
            {
                await Task.Run(() => vault.Restore(item));
                Restored = true;
                if (IsDisposed) return;
                Reload();
                status.Text = "Pacote restaurado na pasta original.";
                status.ForeColor = Theme.Mint;
            }
            catch (InvalidDataException)
            {
                if (IsDisposed) return;
                status.Text = "Restauração recusada. Confira se a pasta de origem está livre e se o pacote isolado foi alterado.";
                status.ForeColor = Theme.Amber;
            }
            finally
            {
                restoring = false;
                if (!IsDisposed)
                {
                    items.Enabled = close.Enabled = true;
                    Restore.Enabled = items.SelectedItem != null;
                }
            }
        }

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            if (restoring && e.CloseReason == CloseReason.UserClosing) e.Cancel = true;
            base.OnFormClosing(e);
        }
    }
}

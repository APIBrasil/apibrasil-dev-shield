using System;
using System.Drawing;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace DevShield
{
    internal sealed class DetailDialog : Form
    {
        private const AnchorStyles Wide = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;

        internal static void ShowAlert(IWin32Window owner, Alert alert)
        {
            var issue = alert.Issue;
            string info = issue.Level + (String.IsNullOrEmpty(issue.Package) ? "" : "   ·   " + issue.Package);
            using (var dialog = new DetailDialog("Detalhes do alerta", issue.Title, info,
                issue.Detail, alert.RelativePath, Theme.LevelColor(issue.Level))) dialog.ShowDialog(owner);
        }

        internal DetailDialog(string caption, string title, string info, string body, string path, Color? tint = null)
        {
            SuspendLayout();
            bool hasPath = !String.IsNullOrEmpty(path);
            Theme.Setup(this, caption, 680, hasPath ? 476 : 376);
            StartPosition = FormStartPosition.CenterParent;
            MinimizeBox = ShowInTaskbar = false;
            MinimumSize = new Size(560, hasPath ? 476 : 376);
            DialogFields.Header(this, "\uE946", caption);
            Theme.TextAt(this, info, 22, 86, 636, 26, 10.5f, tint ?? Theme.Accent, true).Anchor = Wide;
            Theme.TextAt(this, title, 22, 114, 636, 56, 14, Theme.Ink, true).Anchor = Wide;
            var description = DialogFields.Output(this, "Descrição", 24, 182, 632, 96);
            description.Parent.Anchor = Wide | AnchorStyles.Bottom;
            description.Text = Normalize(body);
            if (hasPath)
            {
                Theme.TextAt(this, "Arquivo", 22, 288, 636, 24, 10.5f, Theme.Muted, true).Anchor =
                    AnchorStyles.Left | AnchorStyles.Right | AnchorStyles.Bottom;
                var file = DialogFields.Output(this, "Arquivo", 24, 316, 632, 64, true);
                file.Parent.Anchor = AnchorStyles.Left | AnchorStyles.Right | AnchorStyles.Bottom;
                file.Text = path;
            }
            var footer = DialogFields.Footer(this);
            var copy = Theme.ButtonAt(footer, "Copiar detalhes", 24, 20, 178, glyph: "\uE8C8");
            var feedback = Theme.TextAt(footer, "", 212, 12, 300, 56, 10, Theme.Mint);
            feedback.Anchor = Wide;
            feedback.AccessibleRole = AccessibleRole.StatusBar;
            copy.Click += (s,e) => {
                try
                {
                    Clipboard.SetText(title + "\r\n" + info + "\r\n\r\n" + description.Text +
                        (hasPath ? "\r\n\r\n" + path : ""));
                    feedback.ForeColor = Theme.Mint;
                    feedback.Text = "Detalhes copiados.";
                }
                catch (ExternalException)
                {
                    feedback.ForeColor = Theme.Amber;
                    feedback.Text = "Área de transferência ocupada. Tente de novo.";
                }
            };
            var close = DialogFields.FooterButton(footer, "Fechar", 124, primary: true);
            close.DialogResult = DialogResult.Cancel;
            CancelButton = close;
            ActiveControl = close;
            ResumeLayout(true);
        }

        private static string Normalize(string text)
        {
            return String.IsNullOrWhiteSpace(text) ? "Sem descrição adicional." :
                text.Replace("\r\n", "\n").Replace('\r', '\n').Replace("\n", "\r\n");
        }
    }
}

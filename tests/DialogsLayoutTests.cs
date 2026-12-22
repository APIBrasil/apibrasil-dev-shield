using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Windows.Forms;

namespace DevShield
{
    internal static class DialogsLayoutTests
    {
        public static void Run()
        {
            using (var git = new IntegrationDialog(new Settings(), null, null))
            {
                CheckFrame(git);
                var output = Children(git).OfType<TextBoxBase>().Single();
                CheckField(output);
                Check.True(output.ReadOnly && output.Multiline && output.Text.Contains("--check-staged"),
                    "Preservar o comando copiável do Git");
                Check.True(output.Text.StartsWith("set -o pipefail") && output.Text.EndsWith("|| exit 1"),
                    "Selecionar tudo no Git copia apenas os comandos, sem as instruções");
                CheckCompact(git);
            }
            using (var view = new TeamDialog(new Settings(), null))
            {
                CheckFrame(view);
                CheckCompact(view);
            }
            using (var project = new IntegrationDialog(new Settings(), null, @"D:\projeto"))
            {
                CheckFrame(project);
                var fields = Children(project).OfType<TextBox>().ToArray();
                Check.True(fields.Length == 2 && fields.All(box => box.ReadOnly) &&
                    fields.Any(box => box.Text == @"D:\projeto") &&
                    fields.Any(box => box.AccessibleName.Contains("PowerShell") && box.TextLength == 0),
                    "Isolar o comando copiável e aguardar a verificação antes de oferecê-lo");
                CheckCompact(project);
            }
            var root = Path.Combine(Path.GetTempPath(), "shield-dialog-" + Guid.NewGuid().ToString("N"));
            using (var feed = new FeedUpdater(new SettingsStore(root)))
            using (var view = new Preferences(feed, new Settings { Key = "example" }, true))
            {
                var toggles = Children(view).OfType<CheckBox>().ToArray();
                CheckMark(toggles.First(c => c.Checked));
                CheckMark(Children(view).OfType<RadioButton>().Single(c => c.Checked));
                Check.True(toggles.Any(c => c.Text.Contains("OSV") &&
                    (c.AccessibleDescription ?? "").Contains("pacotes privados")),
                    "Informar também ao leitor de tela os dados compartilhados com o OSV");
                Check.True(view.AutoStart && !view.Osv && !view.WatchExtensions,
                    "Abrir os ajustes não deve ativar consultas ou outras verificações");
                Check.True(Children(view).OfType<TextBox>().Any(c => c.UseSystemPasswordChar && c.Text == "example"),
                    "Manter a chave mascarada ao editar as preferências");
                CheckCompact(view);
                foreach (var toggle in toggles)
                {
                    var size = TextRenderer.MeasureText(toggle.Text, toggle.Font, new Size(toggle.Width - 38, 0),
                        TextFormatFlags.WordBreak | TextFormatFlags.NoPadding);
                    Check.True(toggle.Height >= size.Height + 6, "Dar espaço a cada opção quando o texto quebra");
                }
            }
        }

        private static void CheckMark(Control choice)
        {
            using (var image = new Bitmap(choice.Width, choice.Height))
            {
                choice.DrawToBitmap(image, choice.ClientRectangle);
                Check.True(Enumerable.Range(0, Math.Min(choice.Height, choice.Width)).Any(x =>
                    image.GetPixel(x, choice.Height / 2).ToArgb() == Theme.Accent.ToArgb()),
                    "A seleção deve usar o destaque do tema em " + choice.Text);
            }
        }

        private static void CheckCompact(Form dialog)
        {
            dialog.ClientSize = new Size(375, 420);
            var cancel = (Control)dialog.CancelButton;
            Check.True(dialog.ClientRectangle.Contains(cancel.Parent.Bounds) &&
                cancel.Parent.ClientRectangle.Contains(cancel.Bounds),
                dialog.Text + " mantém o rodapé acessível em janelas pequenas");
            var body = dialog.Controls.OfType<Panel>().Single(p => p.AutoScroll);
            Check.True(body.Bottom <= cancel.Parent.Top && body.DisplayRectangle.Width <= body.ClientSize.Width &&
                body.DisplayRectangle.Height > body.ClientSize.Height,
                dialog.Text + " mantém todo o conteúdo acessível com rolagem apenas vertical");
            var last = body.Controls.Cast<Control>().Last();
            Check.True(last.Bottom <= body.DisplayRectangle.Bottom,
                dialog.Text + " permite rolar até o fim da última linha");
        }

        private static void CheckFrame(Form dialog)
        {
            var cancel = (Button)dialog.CancelButton;
            Check.True(cancel.DialogResult == DialogResult.Cancel && cancel.Parent.BackColor == Theme.Paper &&
                cancel.Parent.Bottom == dialog.ClientSize.Height, "Escape e ação de fechamento no rodapé");
            Check.True(!dialog.ShowInTaskbar && dialog.BackColor == Theme.Canvas, "Identidade visual de caixa de diálogo");
            Check.True(dialog.ActiveControl is Button, "Abrir sem selecionar ou esconder o texto de um caminho");
        }

        private static void CheckField(TextBoxBase field)
        {
            Check.True(field.ForeColor == Theme.Ink && field.BackColor == Theme.Raised &&
                field.BorderStyle == BorderStyle.None, "Campo com contraste e sem borda do sistema");
        }

        private static IEnumerable<Control> Children(Control parent)
        {
            foreach (Control child in parent.Controls)
            {
                yield return child;
                foreach (var nested in Children(child)) yield return nested;
            }
        }
    }
}

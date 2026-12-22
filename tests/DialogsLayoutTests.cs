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
        private const string PrivacyPolicy = "https://github.com/APIBrasil/apibrasil-dev-shield/blob/stable/docs/privacidade.md";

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
                Check.True(view.ActiveControl == toggles.Single(c => c.Checked && c.Text.Contains("bandeja")),
                    "A opção de iniciar na bandeja é a primeira ação fora do pacote");
                CheckMark(toggles.First(c => c.Checked));
                var daily = toggles.Single(c => c.Text.Contains("24 horas"));
                Check.True(daily.Checked && view.AutoUpdateLists && daily.AccessibleDescription.Contains("URLhaus"),
                    "Mostrar a renovação padrão e explicar a exceção da chave");
                daily.Checked = false;
                Check.True(!view.AutoUpdateLists, "Permitir desligar a renovação nos ajustes");
                daily.Checked = true;
                CheckMark(Children(view).OfType<RadioButton>().Single(c => c.Checked));
                Check.True(toggles.Any(c => c.Text.Contains("OSV") &&
                    (c.AccessibleDescription ?? "").Contains("pacotes privados")),
                    "Informar também ao leitor de tela os dados compartilhados com o OSV");
                Check.True(view.AutoStart && !view.Osv && !view.WatchExtensions,
                    "Abrir os ajustes não deve ativar consultas ou outras verificações");
                Check.True(Children(view).OfType<TextBox>().Any(c => c.UseSystemPasswordChar && c.Text == "example"),
                    "Manter a chave mascarada ao editar as preferências");
                DesktopTests.Capture(view, "preferences");
                CheckCompact(view);
                DesktopTests.Capture(view, "preferences-compact");
                CheckLink(view, "privacidade", PrivacyPolicy, "privacy-error");
                foreach (var toggle in toggles)
                {
                    var size = TextRenderer.MeasureText(toggle.Text, toggle.Font, new Size(toggle.Width - 38, 0),
                        TextFormatFlags.WordBreak | TextFormatFlags.NoPadding);
                    Check.True(toggle.Height >= size.Height + 6, "Dar espaço a cada opção quando o texto quebra");
                }
            }
            using (var feed = new FeedUpdater(new SettingsStore(root)))
            using (var view = new Preferences(feed, new Settings(), false, new WindowsPackage(true)))
            {
                DesktopTests.Capture(view, "preferences-msix");
                Check.True(!view.AutoStart && !Children(view).OfType<CheckBox>().Any(c => c.Text.Contains("bandeja")),
                    "No MSIX a inicialização fica a cargo do Windows, sem a opção do registro");
                Check.True(view.ActiveControl is LinkLabel && view.ActiveControl.Text.Contains("inicialização"),
                    "Ao abrir os ajustes do MSIX, focar o atalho de inicialização");
                CheckCompact(view);
                DesktopTests.Capture(view, "preferences-msix-compact");
                CheckLink(view, "inicialização", "ms-settings:startupapps", "startup-error");
                CheckLink(view, "privacidade", PrivacyPolicy, "privacy-msix-error");
            }
            CheckCommands(new WindowsPackage(false), Application.ExecutablePath);
            CheckCommands(new WindowsPackage(true), Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                @"Microsoft\WindowsApps\APIBrasilDevShield.exe"));
        }

        // Um hook salvo precisa sobreviver a atualizações que trocam a pasta de instalação do MSIX.
        private static void CheckCommands(WindowsPackage package, string executable)
        {
            using (var git = new IntegrationDialog(new Settings(), null, null, package))
            {
                var output = Children(git).OfType<TextBox>().Single();
                string path = executable.Replace("'", "'\\''").Replace('\\', '/');
                Check.True(output.Text.Contains("| '" + path + "' --check-staged"),
                    "O hook deve chamar o executável correto pelo caminho completo");
                if (package.HasIdentity) DesktopTests.Capture(git, "git-msix");
            }

            var root = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "shield-commands-" + Guid.NewGuid().ToString("N")));
            try
            {
                var project = root.CreateSubdirectory("projeto");
                var store = new SettingsStore(Path.Combine(root.FullName, "dados"));
                using (var dialog = new IntegrationDialog(new Settings(), store, project.FullName, package))
                {
                    var output = Children(dialog).OfType<TextBox>().Single(box => box.AccessibleName.Contains("PowerShell"));
                    dialog.Opacity = 0;
                    dialog.Show();
                    var clock = System.Diagnostics.Stopwatch.StartNew();
                    while (output.TextLength == 0 && clock.ElapsedMilliseconds < 8000)
                    {
                        Application.DoEvents();
                        System.Threading.Thread.Sleep(10);
                    }
                    Check.True(output.Text.StartsWith("$shield = '" + executable.Replace("'", "''") + "'\r\n") &&
                        output.Text.Contains("Start-Process $shield -ArgumentList '--check'"),
                        "A pré-instalação deve usar o executável correto sem depender do PATH");
                    if (package.HasIdentity) DesktopTests.Capture(dialog, "powershell-msix");
                }
            }
            finally { root.Delete(true); }
        }

        private static void CheckLink(Preferences view, string label, string target, string capture)
        {
            if (!view.Visible) { view.Opacity = 0; view.Show(); }
            var link = Children(view).OfType<LinkLabel>().FirstOrDefault(item => item.Text.Contains(label));
            for (int i = 0; i < 4 && view.ActiveControl != link; i++)
                view.SelectNextControl(view.ActiveControl, true, true, true, false);
            Check.True(link != null && link.TabStop && view.ActiveControl == link, "Acessar com Tab o link de " + label);
            string opened = null;
            view.Navigate = url => { throw new System.ComponentModel.Win32Exception(); };
            const int keyDown = 0x100;
            var enter = Message.Create(link.Handle, keyDown, (IntPtr)Keys.Enter, IntPtr.Zero);
            link.PreProcessMessage(ref enter);
            DesktopTests.Capture(view, capture);
            Check.True(Children(view).Any(item => item.Visible && item.AccessibleRole == AccessibleRole.Alert &&
                item.Text.Length > 0 && item.Parent.ClientRectangle.Contains(item.Bounds)),
                "Exibir a orientação completa quando o link de " + label + " falha com Enter");
            view.Navigate = url => opened = url;
            ((IButtonControl)link).PerformClick();
            Check.Equal(target, opened, "Destino do link de " + label);
            Check.True(!Children(view).Any(item => item.Visible && item.AccessibleRole == AccessibleRole.Alert),
                "Limpar o aviso após abrir o link de " + label);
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

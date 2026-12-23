using System;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Windows.Forms;

namespace DevShield
{
    internal static class ScanPreferencesTests
    {
        public static void Run()
        {
            var options = new Settings { Osv = true, ExcludedFolders = new[] { @"D:\repo\build" } };
            using (var updater = new FeedUpdater(new SettingsStore(Path.GetTempPath())))
            using (var preferences = new Preferences(updater, options, false))
            {
                var body = preferences.Controls.OfType<DialogBody>().Single();
                var maintenance = body.Controls.OfType<CheckBox>().SingleOrDefault(box => box.Text.Contains("manutenção"));
                Check.True(maintenance != null && !maintenance.Checked && preferences.Osv &&
                    maintenance.AccessibleDescription.Contains("privados") && maintenance.AccessibleDescription.Contains("versão"),
                    "Explicar o envio de dados e exigir consentimento de manutenção separado do OSV");
                Check.True(body.Controls.OfType<FlowLayoutPanel>().SelectMany(panel => panel.Controls.OfType<Button>())
                    .Any(button => button.Text.Contains("exclusões")), "Abrir o controle da varredura a partir dos ajustes");
                maintenance.Checked = true;
                Check.True(preferences.PackageMaintenance && !options.PackageMaintenance,
                    "A permissão só tem efeito depois de salvar");
                Check.True(!preferences.ApplyScanOptions(options.Copy()), "Apenas abrir os ajustes não reinicia o monitor");
            }
            using (var view = new ScanPreferences(options))
            {
                var body = view.Controls.OfType<DialogBody>().Single();
                var inputs = body.Controls.OfType<NumericUpDown>().ToArray();
                Check.True(inputs.Length == 3 && inputs.Count(input => input.Enabled) == 1 &&
                    inputs.All(input => !String.IsNullOrEmpty(input.AccessibleName)), "Metas só são editáveis no modo econômico");
                body.Controls.OfType<CheckBox>().Single().Checked = true;
                inputs.Single(input => input.AccessibleName.Contains("CPU")).Value = 12;
                inputs.Single(input => input.AccessibleName.Contains("memória")).Value = 256;
                inputs.Single(input => input.AccessibleName.Contains("paralelo")).Value = 2;
                var edited = options.Copy();
                view.ApplyTo(edited);
                Check.True(!options.EconomyMode && edited.EconomyMode && edited.CpuPercent == 12 &&
                    edited.MemoryMiB == 256 && edited.Parallelism == 2 && edited.ExcludedFolders.Single() == @"D:\repo\build",
                    "Editar sem modificar a configuração ativa nem perder exclusões");
                view.ClientSize = new Size(375, 420);
                var footer = ((Button)view.CancelButton).Parent;
                Check.True(body.Bottom <= footer.Top && body.DisplayRectangle.Width <= body.ClientSize.Width &&
                    footer.ClientRectangle.Contains(((Button)view.AcceptButton).Bounds),
                    "Manter a ação de aplicar acessível sem rolagem horizontal na janela compacta");
            }
        }
    }
}

using System;
using System.IO;
using System.Threading;
using System.Windows.Forms;

namespace DevShield
{
    internal static class EnvironmentFileTests
    {
        public static void Run()
        {
            var temp = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "shield-ignore-" + Guid.NewGuid().ToString("N")));
            var ui = SynchronizationContext.Current;
            try
            {
                var project = temp.CreateSubdirectory("project");
                var app = project.CreateSubdirectory("app");
                var env = Path.Combine(app.FullName, ".env");
                var rules = Path.Combine(app.FullName, ".gitignore");
                File.WriteAllText(env, "token=private_marker");
                File.WriteAllText(Path.Combine(app.FullName, ".env.example"), "EXAMPLE=");
                File.WriteAllText(rules, "# projeto\n.env*\n!.env");
                var index = new FolderIndex(project.FullName);
                using (File.Open(env, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
                {
                    index.Update(null, CancellationToken.None);
                    var scan = ScanResult.Create(index, null, null);
                    Check.True(scan.Alerts.Count == 1 && scan.Alerts[0].Issue.Area == Protection.Git &&
                        scan.Alerts[0].RelativePath == @"app\.env", "Avisar sobre .env não ignorado sem abrir o arquivo");
                    Check.True(!scan.Alerts[0].Identity.Contains("private_marker") && !index.Files.ContainsKey(env),
                        "O inventário não contém o arquivo de ambiente nem o segredo");
                }
                var store = new SettingsStore(temp.CreateSubdirectory("data").FullName);
                using (var monitor = new ShieldContext(store, false))
                {
                    monitor.View.Opacity = 0;
                    monitor.View.ShowInTaskbar = false;
                    monitor.View.Show();
                    monitor.Monitor(project.FullName);
                    Wait(monitor);
                    monitor.View.Areas.SelectedItem = "Git";
                    var repair = monitor.View.Repair;
                    Check.True(repair.Text == "Reparar .gitignore" && repair.Visible && repair.Enabled,
                        "Oferecer reparo para o arquivo selecionado");
                    DesktopTests.Capture(monitor.View, "git-repair");
                    string question = "";
                    monitor.ConfirmRepair = prompt => { question = prompt; return false; };
                    repair.PerformClick();
                    Check.True(question.Contains("/.env") && question.Contains(@"app\.gitignore") &&
                        !question.Contains("private_marker") && File.ReadAllText(rules) == "# projeto\n.env*\n!.env",
                        "Mostrar a regra e o destino sem alterar o arquivo ao cancelar");
                    monitor.ConfirmRepair = prompt => { File.WriteAllText(rules, "# substituído\n"); return true; };
                    repair.PerformClick();
                    Check.Equal("# substituído\n", File.ReadAllText(rules), "Recusar troca do .gitignore durante a confirmação");
                    File.WriteAllText(rules, "# projeto\n.env*\n!.env");
                    monitor.ConfirmRepair = prompt => true;
                    repair.PerformClick();
                    Wait(monitor);
                    Check.Equal("# projeto\n.env*\n!.env\n/.env\n", File.ReadAllText(rules), "Preservar regras e final de linha");
                    Check.Equal("token=private_marker", File.ReadAllText(env), "Preservar o conteúdo original");
                    Check.True(monitor.View.Rows.Items.Count == 0 && !repair.Visible, "Reavaliar sem deixar alerta antigo");
                    Check.True(!File.Exists(Path.Combine(project.FullName, ".gitignore")), "Corrigir apenas a pasta do .env");
                }
                File.Delete(rules);
                index.Update(new[] { rules }, CancellationToken.None);
                Check.Equal(1, ScanResult.Create(index, null, null).Alerts.Count, "Detectar remoção do .gitignore");
                File.WriteAllText(rules, "/.env\r\n!.env.example\r\n");
                index.Update(new[] { rules }, CancellationToken.None);
                Check.Equal(0, ScanResult.Create(index, null, null).Alerts.Count, "Respeitar regra ancorada e exemplo separado");
                File.WriteAllText(rules, ".env\n!.en?\n");
                GitIgnore.Repair(project.FullName, @"app\.env");
                Check.Equal(".env\n!.en?\n/.env\n", File.ReadAllText(rules), "Uma negação com curinga requer nova regra no final");
                GitIgnore.Repair(project.FullName, @"app\.env");
                Check.Equal(".env\n!.en?\n/.env\n", File.ReadAllText(rules), "Não duplicar a regra corrigida");
                var broken = project.CreateSubdirectory(".git");
                File.WriteAllText(Path.Combine(broken.FullName, "HEAD"), "ref: refs/heads/main\n");
                File.WriteAllText(Path.Combine(broken.FullName, "index"), "inválido");
                index.Update(new[] { rules }, CancellationToken.None);
                var unknown = ScanResult.Create(index, null, null).Alerts;
                Check.True(unknown.Count == 1 && !unknown[0].CanRepairIgnore && unknown[0].Issue.Level == "Revisar",
                    "Uma regra não garante que um índice ilegível esteja livre do .env");
                broken.Delete(true);
                File.Delete(rules);
                GitIgnore.Repair(project.FullName, @"app\.env");
                Check.Equal("/.env\r\n", File.ReadAllText(rules), "Criar um .gitignore local quando ausente");
                try
                {
                    GitIgnore.Repair(app.FullName, @"..\.env");
                    throw new InvalidOperationException("Recusar reparo fora da pasta");
                }
                catch (InvalidDataException) { }
                File.WriteAllText(rules, "valor", System.Text.Encoding.Unicode);
                try
                {
                    GitIgnore.Repair(project.FullName, @"app\.env");
                    throw new InvalidOperationException("Recusar gravação com codificação incompatível");
                }
                catch (Exception e) { if (!LocalSource.Unavailable(e)) throw; }
                Check.Equal("valor", File.ReadAllText(rules), "Não danificar regras com codificação incompatível");
                File.Delete(env);
                File.Delete(rules);
                index.Update(new[] { env }, CancellationToken.None);
                Check.Equal(0, ScanResult.Create(index, null, null).Alerts.Count, "Esquecer apenas o .env removido");
            }
            finally
            {
                SynchronizationContext.SetSynchronizationContext(ui);
                temp.Delete(true);
            }
        }

        private static void Wait(ShieldContext monitor)
        {
            var context = SynchronizationContext.Current;
            var until = DateTime.UtcNow.AddSeconds(10);
            while (monitor.Busy && DateTime.UtcNow < until)
            {
                Application.DoEvents();
                SynchronizationContext.SetSynchronizationContext(context);
                Thread.Sleep(10);
            }
            Check.True(!monitor.Paused && !monitor.Busy, "Concluir a revisão do .env");
        }
    }
}

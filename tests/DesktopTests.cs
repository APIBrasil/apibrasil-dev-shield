using System;
using System.Drawing;
using System.IO;
using System.Windows.Forms;

namespace DevShield
{
    internal static class DesktopTests
    {
        public static void CheckTray()
        {
            Application.EnableVisualStyles();
            var path = Path.Combine(Path.GetTempPath(), "shield-tray-" + Guid.NewGuid().ToString("N"));
            using (var eventHandle = new System.Threading.EventWaitHandle(false, System.Threading.EventResetMode.AutoReset))
            using (var app = new ShieldContext(new SettingsStore(path), true))
            using (var timer = new Timer { Interval = 100 })
            {
                app.View.ShowInTaskbar = false;
                app.View.Opacity = 0;
                app.Start(false, eventHandle);
                Check.True(app.View.Visible, "Primeira abertura");
                app.View.Close();
                Check.True(!app.View.Visible && !app.View.IsDisposed, "Fechar deve ocultar");
                eventHandle.Set();
                int ticks = 0;
                timer.Tick += (s,e) => {
                    if (++ticks >= 40 || app.View.Visible) app.ExitThread();
                };
                timer.Start();
                Application.Run(app);
                Check.True(ticks < 40, "Reabrir ao acionar a instância");
            }
            Check.True(!Directory.Exists(path), "Primeira abertura não grava preferências");
        }

        public static void Run()
        {
            Application.EnableVisualStyles();
            using (var view = new Dashboard())
            {
                Check.True(view.Choose.Enabled && !view.Rescan.Enabled && !view.Pause.Enabled, "Primeira execução");
                Capture(view, "initial");
                view.SetMonitor(@"D:\www\projetos", "Monitorando", false, false);
                Check.True(view.Rescan.Enabled && view.Pause.Enabled, "Ações disponíveis");
                var result = new ScanResult { Packages = new Package[13], FileCount = 7, UrlCount = 6 };
                result.Alerts.Add(new Alert(@"vendas\package.json",
                    new Finding("Alto", "Script baixa e executa conteúdo", "Revise a origem do download.", "exemplo@1.0.0")));
                result.Alerts.Add(new Alert(@"integrador\.venv\Lib\site-packages\sample.pth",
                    new Finding("Revisar", "Execução ao iniciar o Python", "Confirme o uso do arquivo.", "")));
                view.Display(result, "OSV desativado", "URLhaus local", DateTime.Now);
                Check.Equal(2, view.Rows.Items.Count, "Alertas visíveis");
                Capture(view, "results");
                view.SetMonitor(@"D:\www\projetos", "Pausado", true, false);
                Check.True(view.Pause.Text.Contains("Retomar"), "Indicar como retomar");
                result.Alerts.Clear();
                view.Display(result, "OSV desativado", "Sem lista", DateTime.Now);
                Check.Equal(0, view.Rows.Items.Count, "Remover alertas antigos");
                using (var preferences = new Preferences(new SettingsStore(Path.GetTempPath()), new Settings(), false))
                {
                    Capture(preferences, "settings");
                }
            }
            TrayLifecycle();
            NotifyBeforeNetwork();
        }

        private static void NotifyBeforeNetwork()
        {
            var root = Path.Combine(Path.GetTempPath(), "shield-notices-" + Guid.NewGuid().ToString("N"));
            var folder = Directory.CreateDirectory(Path.Combine(root, "app"));
            try
            {
                var store = new SettingsStore(Path.Combine(root, "data"));
                store.Save(new Settings { Osv = true });
                File.WriteAllText(Path.Combine(folder.FullName, "requirements.txt"), "example==1.0.0");
                File.WriteAllText(Path.Combine(folder.FullName, "boot.pth"), "import example");
                using (var release = new System.Threading.ManualResetEventSlim(false))
                using (var app = new ShieldContext(store, false, (p,t) => {
                    release.Wait(5000, t);
                    return new System.Collections.Generic.Dictionary<string,string[]>();
                }))
                {
                    int notices = 0;
                    app.NewAlerts += n => notices += n;
                    app.Monitor(folder.FullName);
                    Await(() => notices == 1, "Notificar sobre sinal local sem aguardar a rede");
                    Check.True(app.Busy, "Consulta ainda em andamento no momento do alerta");
                    release.Set();
                    Await(() => !app.Busy, "Completar consulta simulada");
                    Check.Equal(1, notices, "A resposta do OSV não deve repetir o alerta local");
                }
            }
            finally { Directory.Delete(root, true); }
        }

        private static void TrayLifecycle()
        {
            var test = Path.Combine(Path.GetTempPath(), "devshield-ui-" + Guid.NewGuid().ToString("N"));
            var projects = Directory.CreateDirectory(Path.Combine(test, "projects"));
            try
            {
                var store = new SettingsStore(Path.Combine(test, "data"));
                var file = Path.Combine(projects.FullName, "init.pth");
                File.WriteAllText(file, "import sample");
                using (var app = new ShieldContext(store, false))
                {
                    app.Monitor(projects.FullName);
                    Await(() => !app.Busy && app.View.Rows.Items.Count == 1, "Leitura inicial da pasta");
                    app.TogglePause();
                    File.Delete(file);
                    Check.True(app.Paused && app.View.Rows.Items.Count == 1, "Preservar resultados ao pausar");
                    app.TogglePause();
                    Await(() => !app.Busy && app.View.Rows.Items.Count == 0, "Atualizar ao retomar");
                    File.WriteAllText(file, "import project");
                    Await(() => app.View.Rows.Items.Count == 1, "Atualizar o painel após mudança no disco");
                    Check.Equal(projects.FullName, store.Load().Folder, "Restaurar a pasta escolhida");
                }
            }
            finally { Directory.Delete(test, true); }
        }

        private static void Await(Func<bool> ready, string label)
        {
            var clock = System.Diagnostics.Stopwatch.StartNew();
            while (!ready() && clock.ElapsedMilliseconds < 8000)
            {
                Application.DoEvents();
                System.Threading.Thread.Sleep(20);
            }
            Check.True(ready(), label);
        }

        private static void Capture(Form form, string name)
        {
            var path = Environment.GetEnvironmentVariable("DEVSHIELD_TEST_RENDER");
            if (String.IsNullOrEmpty(path)) return;
            if (!form.Visible)
            {
                form.ShowInTaskbar = false;
                form.Opacity = 0;
                form.Show();
            }
            Application.DoEvents();
            using (var image = new Bitmap(form.Width, form.Height))
            {
                form.DrawToBitmap(image, new Rectangle(0, 0, form.Width, form.Height));
                image.Save(Path.Combine(path, name + ".png"), System.Drawing.Imaging.ImageFormat.Png);
            }
        }
    }
}

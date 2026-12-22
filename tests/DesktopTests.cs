using System;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Windows.Forms;

namespace DevShield
{
    internal static class DesktopTests
    {
        public static void CheckTray()
        {
            Application.EnableVisualStyles();
            var path = Path.Combine(Path.GetTempPath(), "shield-tray-" + Guid.NewGuid().ToString("N"));
            var store = new SettingsStore(path);
            store.Save(new Settings { AutoUpdateLists = false });
            using (var eventHandle = new System.Threading.EventWaitHandle(false, System.Threading.EventResetMode.AutoReset))
            using (var app = new ShieldContext(store, true))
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
            Check.True(!store.Load().AutoUpdateLists && Directory.GetFiles(path).Length == 1,
                "Reabrir pela bandeja respeita o modo sem downloads");
            Directory.Delete(path, true);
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
                result.Alerts.Add(new Alert(@"projeto\package-lock.json",
                    new Finding("Crítico", "Pacote reportado como malicioso", "OSV · MAL-2025-22760. Interrompa o uso e investigue a instalação.", "npm/http@0.0.1-security")));
                result.Alerts.Add(new Alert(@"vendas\package.json",
                    new Finding("Alto", "Script baixa e executa conteúdo", "Revise a origem do download.", "exemplo@1.0.0")));
                result.Alerts.Add(new Alert(@"integrador\.venv\Lib\site-packages\sample.pth",
                    new Finding("Revisar", "Execução ao iniciar o Python", "Confirme o uso do arquivo.", "")));
                view.Display(result, "OSV consultado", "URLhaus local", DateTime.Now);
                Check.Equal(3, view.Rows.Items.Count, "Alertas visíveis");
                Capture(view, "results");
                result.Alerts.RemoveAt(0);
                Check.True(view.Areas.Items.Contains("Dependências") && !view.Areas.Items.Contains("Node.js e Python") &&
                    !view.Areas.Items.Contains("PHP e Composer") && !view.Areas.Items.Contains("Outros ecossistemas"),
                    "Um único destino para todos os ecossistemas");
                result.Alerts.Add(new Alert("composer.json", new Finding("Alto", "Evento PHP", "", "", Protection.Composer)));
                result.Alerts.Add(new Alert("Cargo.lock", new Finding("Revisar", "Aviso Rust", "", "", Protection.Ecosystems)));
                result.Coverage[Protection.Dependencies] = 2;
                result.Coverage[Protection.Composer] = result.Coverage[Protection.Ecosystems] = 1;
                result.Sort();
                view.Display(result, "OSV ativado", "URLhaus local", DateTime.Now);
                view.Areas.SelectedItem = "Dependências";
                Check.Equal(4, view.Rows.Items.Count, "Node, Python, PHP e outros pacotes juntos");
                Check.Equal(4, view.Areas.CountFor(Protection.Dependencies), "Uma contagem para todas as dependências");
                Capture(view, "dependencies");
                result.Alerts.RemoveAll(a => a.Issue.Area != Protection.Dependencies);
                result.Coverage[Protection.Agents] = 1;
                result.Alerts.Add(new Alert(@"vendas\.mcp.json", new Finding("Alto", "Novo comando do agente",
                    "Revise a origem e as permissões do servidor.", "", Protection.Agents)));
                view.Display(result, "OSV desativado", "URLhaus local", DateTime.Now);
                view.Areas.SelectedItem = "Agentes de IA e MCP";
                Check.Equal(1, view.Rows.Items.Count, "Filtrar área sem misturar dependências");
                Check.True(view.Rows.Items[0].SubItems[3].Text.EndsWith(".mcp.json"), "Exibir o arquivo do agente");
                Capture(view, "agents");
                view.Areas.SelectedItem = "Git";
                Check.True(view.AreaAction.Enabled && view.AreaAction.Text == "Antes do commit", "Manter o acesso ao Git");
                view.Areas.SelectedItem = "Docker";
                Check.True(!view.AreaAction.Visible, "Ocultar a ação do Git ao selecionar Docker");
                Check.Equal(0, view.Rows.Items.Count, "Área sem achados não herda os anteriores");
                view.Areas.SelectedItem = "Visão geral";
                Check.Equal(3, view.Rows.Items.Count, "Visão geral reúne os alertas");
                view.Size = view.MinimumSize;
                Capture(view, "compact");
                Check.True(view.Rows.ClientSize.Height >= 100, "Lista legível no tamanho mínimo");
                view.SetMonitor(@"D:\www\projetos", "Pausado", true, false);
                Check.True(view.Pause.Text.Contains("Retomar"), "Indicar como retomar");
                result.Alerts.Clear();
                view.Display(result, "OSV desativado", "Sem lista", DateTime.Now);
                Check.Equal(0, view.Rows.Items.Count, "Remover alertas antigos");
                using (var updater = new FeedUpdater(new SettingsStore(Path.GetTempPath())))
                using (var preferences = new Preferences(updater, new Settings(), false))
                {
                    Capture(preferences, "settings");
                }
                using (var team = new TeamDialog(new Settings(), result)) Capture(team, "team");
                using (var integration = new IntegrationDialog(new Settings(), null, null)) Capture(integration, "git");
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
                    app.View.OpenLogs();
                    var entries = app.View.Journal.Read();
                    Check.True(entries.Any(x => x.Kind == "Leitura" && x.Path == "boot.pth"), "Registro da leitura durante a consulta");
                    Check.True(entries.Any(x => x.Kind == "Alerta" && x.Path == "boot.pth" && x.Detail.Contains("Python")),
                        "Alerta local acionável no histórico antes da resposta do OSV");
                    release.Set();
                    Await(() => !app.Busy, "Completar consulta simulada");
                    Check.Equal(1, notices, "A resposta do OSV não deve repetir o alerta local");
                    var saved = store.History.Runs().Single();
                    var data = store.History.Read(saved.Id);
                    Check.Equal(1, data.Alerts.Length, "Uma única verificação com o alerta local e o resultado do OSV");
                    Check.Equal("example@1.0.0", data.Packages.Single().Detail, "Inventário de versões do monitor");
                    app.View.OpenHistory();
                    Await(() => app.View.History.Rows.VirtualListSize == data.Logs.Length && data.Logs.Length > 0,
                        "Abrir no painel o histórico da pasta monitorada");
                    Check.True(!app.View.LogsOpen && app.View.History.Runs.Items.Count == 1, "Histórico sem prévia duplicada");
                    app.View.OpenAlerts();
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
                    Await(() => !app.Busy && app.View.Rows.Items.Count == 1, "Atualizar o painel após mudança no disco");
                    var latest = store.History.Runs().First();
                    Check.Equal("Alterações", latest.Kind, "Identificar a verificação incremental");
                    Check.Equal("init.pth", store.History.Read(latest.Id).Files.Single().Path,
                        "Consultar o arquivo incluído na atualização do índice");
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

        internal static void Capture(Form form, string name)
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

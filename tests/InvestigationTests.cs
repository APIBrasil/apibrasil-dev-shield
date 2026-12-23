using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace DevShield
{
    internal static class InvestigationTests
    {
        public static void Run()
        {
            var root = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "inv-" + Path.GetRandomFileName()));
            var context = SynchronizationContext.Current;
            try
            {
                ReviewWithoutSending(root);
                HideUnavailableAction(root);
                ExcludedChildrenStayInPlace(root);
                ConfirmOnlyCurrentMalware(root);
            }
            finally { SynchronizationContext.SetSynchronizationContext(context); root.Delete(true); }
        }

        private static void HideUnavailableAction(DirectoryInfo root)
        {
            var project = root.CreateSubdirectory("unsupported");
            var installed = project.CreateSubdirectory(@"node_modules\npm_examplefixture");
            File.WriteAllText(Path.Combine(installed.FullName, "package.json"),
                @"{""name"":""npm_examplefixture"",""version"":""1.0.0""}");
            var store = new SettingsStore(root.CreateSubdirectory("checks").FullName);
            store.Save(new Settings { Folder = project.FullName, AutoUpdateLists = false, Osv = true });
            using (var monitor = new ShieldContext(store, false,
                (packages, token) => packages.ToDictionary(p => p.Key, p => new[] { "MAL-2026-128" })))
            {
                Show(monitor.View);
                monitor.Monitor(project.FullName);
                Wait(() => !monitor.Busy);
                var scan = monitor.View.Current;
                var alert = monitor.View.Selection;
                Check.True(PackageQuarantine.Candidate(scan, alert) != null && monitor.IsolationCandidate(scan, alert) == null,
                    "Ocultar a ação quando o identificador não pode ser apresentado ou consultado");
                bool prompted = false;
                var task = monitor.IsolateSelected(scan, alert, text => { prompted = true; return false; });
                Wait(() => task.IsCompleted);
                task.GetAwaiter().GetResult();
                Check.True(!prompted && Directory.Exists(installed.FullName), "A execução deve usar a mesma restrição do botão");
            }
        }

        private static void ExcludedChildrenStayInPlace(DirectoryInfo root)
        {
            var project = root.CreateSubdirectory("excluded");
            var installed = project.CreateSubdirectory(@"node_modules\demo");
            var child = installed.CreateSubdirectory("excluded-child");
            File.WriteAllText(Path.Combine(installed.FullName, "package.json"), @"{""name"":""demo"",""version"":""1.0.0""}");
            var store = new SettingsStore(root.CreateSubdirectory("exclusions").FullName);
            store.Save(new Settings { Folder = project.FullName, AutoUpdateLists = false, Osv = true,
                ExcludedFolders = new[] { child.FullName } });
            using (var monitor = new ShieldContext(store, false,
                (packages, token) => packages.ToDictionary(p => p.Key, p => new[] { "MAL-2026-128" })))
            {
                Show(monitor.View);
                monitor.Monitor(project.FullName);
                Wait(() => !monitor.Busy);
                bool asked = false;
                var task = monitor.IsolateSelected(monitor.View.Current, monitor.View.Selection, text => { asked = true; return false; });
                Wait(() => task.IsCompleted);
                task.GetAwaiter().GetResult();
                Check.True(monitor.View.Selection != null && !asked && Directory.Exists(child.FullName),
                    "Uma exclusão dentro do pacote impede conferir ou mover a árvore inteira");
            }
        }

        private sealed class PendingRequest : HttpMessageHandler
        {
            internal int Count, Cancelled;
            protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
            {
                Count++;
                try { await Task.Delay(10000, token).ConfigureAwait(false); }
                catch (OperationCanceledException) { Interlocked.Increment(ref Cancelled); throw; }
                throw new HttpRequestException();
            }
        }

        private static void ReviewWithoutSending(DirectoryInfo root)
        {
            var first = new Package("npm", "example", "1.0.0", true);
            var second = new Package("PyPI", "demo", "2.0");
            var scan = new ScanResult { Packages = new[] { first, second }, FileCount = 2, Incomplete = 1 };
            var alert = new Alert(@"app\package.json", new Finding("Alto", "CVE-2026-0123",
                "OSV · exemplo", first.Key), "token=never-show");
            scan.Alerts.Add(alert);
            var handler = new PendingRequest();
            using (var client = new HttpClient(handler))
            {
                var maintenance = new PackageMaintenance(root.FullName, client);
                bool allowed = true, current = true;
                using (var view = new InvestigationDialog(scan, alert, false, maintenance, () => current, () => allowed))
                {
                    Show(view);
                    string text = String.Join("\n", view.Controls.OfType<DialogBody>().Single().Controls.OfType<Label>().Select(c => c.Text));
                    Check.True(text.Contains("CVE-2026-0123") && text.Contains("descontinuada") &&
                        text.Contains("parcial") && !text.Contains("never-show") && handler.Count == 0,
                        "Mostrar sinais locais, cobertura e evidência sanitizada antes da rede");
                    DesktopTests.Capture(view, "investigation");
                    view.Query.PerformClick();
                    Check.True(handler.Count == 1 && !view.Query.Enabled, "Uma consulta por clique");
                    view.SelectPackage(second);
                    Wait(() => handler.Cancelled == 1);
                    Check.True(view.Query.Enabled, "Trocar pacote cancela a espera e exige novo clique");
                    current = false;
                    view.Query.PerformClick();
                    Check.Equal(1, handler.Count, "Outra leitura não autoriza o envio para o pacote selecionado antes");
                }
                current = true;
                using (var view = new InvestigationDialog(scan, null, false, maintenance, () => current, () => allowed))
                {
                    Show(view);
                    Check.True(!view.Query.Enabled, "Exigir escolha do pacote sem alerta");
                    view.SelectPackage(second);
                    view.Query.PerformClick();
                    view.Close();
                    Wait(() => handler.Cancelled == 2);
                }
                allowed = false;
                using (var view = new InvestigationDialog(scan, alert, false, maintenance, () => current, () => allowed))
                {
                    Show(view);
                    Check.True(!view.Query.Enabled, "A consulta não fica ativa sem consentimento");
                }
            }
        }

        private static void ConfirmOnlyCurrentMalware(DirectoryInfo root)
        {
            const string malware = "MAL-2026-123";
            var project = root.CreateSubdirectory("project");
            var installed = project.CreateSubdirectory(@"node_modules\example");
            File.WriteAllText(Path.Combine(installed.FullName, "package.json"), @"{""name"":""example"",""version"":""1.0.0""}");
            var store = new SettingsStore(root.CreateSubdirectory("data").FullName);
            store.Save(new Settings { Folder = project.FullName, AutoUpdateLists = false, Osv = true });
            bool reported = true;
            int requests = 0;
            using (var monitor = new ShieldContext(store, false, (packages, token) => {
                Interlocked.Increment(ref requests);
                return packages.ToDictionary(p => p.Key, p => reported ? new[] { malware } : new string[0]);
            }))
            {
                Show(monitor.View);
                monitor.Monitor(project.FullName);
                Wait(() => !monitor.Busy);
                var scan = monitor.View.Current;
                var alert = monitor.View.Selection;
                Check.True(alert != null && alert.MalwareId == malware, "Selecionar o MAL da versão instalada");
                monitor.View.Display(scan, "", "", DateTime.Now, true);
                bool stalePrompt = false;
                var stale = monitor.IsolateSelected(scan, alert, text => { stalePrompt = true; return false; });
                Wait(() => stale.IsCompleted);
                stale.GetAwaiter().GetResult();
                Check.True(!stalePrompt && Directory.Exists(installed.FullName), "Recusar dados anteriores antes da confirmação");
                monitor.View.Display(scan, "", "", DateTime.Now);
                int before = requests;
                string question = "";
                var task = monitor.IsolateSelected(scan, alert, text => { question = text; return false; });
                Wait(() => task.IsCompleted);
                task.GetAwaiter().GetResult();
                Check.True(question.Contains(malware) && question.Contains("example@1.0.0") && requests == before &&
                    Directory.Exists(installed.FullName), "Cancelar antes de consultar ou mover");
                reported = false;
                task = monitor.IsolateSelected(scan, alert, text => true);
                Wait(() => task.IsCompleted);
                task.GetAwaiter().GetResult();
                Check.True(requests == before + 1 && Directory.Exists(installed.FullName), "MAL retirado não autoriza mover");
                reported = true;
                task = monitor.IsolateSelected(scan, alert, text => true);
                Wait(() => task.IsCompleted && !monitor.Busy);
                task.GetAwaiter().GetResult();
                var vault = new PackageQuarantine(store.DataDirectory);
                Check.True(!Directory.Exists(installed.FullName) && monitor.View.Current.Alerts.Count == 0,
                    "Isolar somente após confirmar o MAL no OSV e reler a pasta");
                vault.Restore(vault.Entries().Single());
                Check.True(Directory.Exists(installed.FullName), "A restauração do painel usa o mesmo cofre da varredura");
            }
        }

        private static void Show(Form form)
        {
            form.Opacity = 0;
            form.ShowInTaskbar = false;
            form.Show();
        }

        private static void Wait(Func<bool> ready)
        {
            var context = SynchronizationContext.Current;
            var until = DateTime.UtcNow.AddSeconds(8);
            while (!ready() && DateTime.UtcNow < until)
            {
                Application.DoEvents();
                SynchronizationContext.SetSynchronizationContext(context);
                Thread.Sleep(10);
            }
            Check.True(ready(), "Concluir operação da investigação");
        }
    }
}

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace DevShield
{
    internal static class CveTests
    {
        public static void PublicExample()
        {
            const string ghsa = "GHSA-35jh-r3h4-6jhm", cve = "CVE-2021-23337";
            var temp = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "shield-public-" + Path.GetRandomFileName()));
            try
            {
                var token = CancellationToken.None;
                var sample = new Package("npm", "lodash", "4.17.20");
                var feeds = new AdvisoryFeeds(temp.FullName);
                bool stale;
                var batch = new OsvClient().Query(new[] { sample }, token);
                Check.True(batch[sample.Key].Contains(ghsa), "Versão pública no OSV");
                Console.WriteLine("OSV encontrou o aviso da versão pública de lodash.");
                var osv = AdvisoryParser.Osv(feeds.Osv(ghsa, token, out stale), ghsa, sample);
                Check.True(!stale && osv.Ids.Contains(cve), "Detalhes públicos no OSV");
                Console.WriteLine("OSV confirmou " + cve + ".");
                var github = AdvisoryParser.GitHub(feeds.GitHub(ghsa, token, out stale), ghsa, sample);
                Check.True(!stale && github.Ids.Contains(cve) && github.Fixed == "4.17.21", "Versão corrigida no GitHub");
                Console.WriteLine("GitHub Advisory confirmou a correção para " + cve + " em " + github.Fixed + ".");
                var catalog = feeds.Kev(token, out stale);
                Check.True(!stale && catalog.Contains("CVE-2021-44228"), "Conferir um registro conhecido da CISA");
                Console.WriteLine("CISA KEV validado com {0} CVEs.", catalog.Count);
            }
            finally { temp.Delete(true); }
        }

        private sealed class Sources : HttpMessageHandler
        {
            public int Calls, Github, Target;
            public bool Offline, Limit, UnsafeTarget, NoKev, Corrupt;
            public string Leak;
            protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
            {
                return Task.FromResult(Response(request));
            }

            private HttpResponseMessage Response(HttpRequestMessage request)
            {
                Interlocked.Increment(ref Calls);
                var url = request.RequestUri;
                if (Offline) throw new HttpRequestException("dado-privado");
                if (url.Host != "api.osv.dev" && (request.Content != null || url.AbsoluteUri.Contains("example")))
                    Leak = url.Host;
                if (url.AbsolutePath == "/v1/querybatch")
                {
                    string body = request.Content.ReadAsStringAsync().GetAwaiter().GetResult();
                    if (!body.Contains("1.2.3"))
                    {
                        if (body.Contains("1.2.4")) Interlocked.Increment(ref Target);
                        if (!UnsafeTarget) return Json(@"{""results"":[{}]}");
                    }
                    return Json(@"{""results"":[{""vulns"":[{""id"":""PYSEC-2024-123""},{""id"":""GHSA-aaaa-bbbb-cccc""}]}]}");
                }
                if (url.Host == "api.osv.dev")
                {
                    if (Corrupt) return Json(@"{""id"":""OTHER-2024-123""}");
                    string id = url.Segments.Last();
                    return Json(@"{""id"":""" + id + @""",""aliases"":[""GHSA-aaaa-bbbb-cccc"",""CVE-2024-1234""],
                        ""affected"":[{""package"":{""ecosystem"":""PyPI"",""name"":""example""},""ranges"":[
                        {""type"":""ECOSYSTEM"",""events"":[{""introduced"":""0""},{""fixed"":""1.2.4""}]}]}]}");
                }
                if (url.Host == "api.github.com")
                {
                    Interlocked.Increment(ref Github);
                    if (Limit) return new HttpResponseMessage(HttpStatusCode.Forbidden);
                    return Json(@"{""ghsa_id"":""GHSA-aaaa-bbbb-cccc"",""cve_id"":""CVE-2024-1234"",
                        ""cvss"":{""score"":7.6},""cwes"":[{""cwe_id"":""CWE-400""}],""summary"":""texto-remoto""}");
                }
                if (url.Host == "raw.githubusercontent.com")
                    return Json(@"{""catalogVersion"":""2026.11.22"",""dateReleased"":""2026-11-22T15:30:00Z"",
                        ""count"":1,""vulnerabilities"":[{""cveID"":""CVE-2024-" + (NoKev ? "9876" : "1234") + @"""}]}");
                throw new InvalidOperationException();
            }

            private static HttpResponseMessage Json(string json)
            {
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(json) };
            }
        }

        private static void Combined(DirectoryInfo root)
        {
            var project = root.CreateSubdirectory("api");
            string path = Path.Combine(project.FullName, "requirements.txt");
            File.WriteAllText(path, "example==1.2.3");
            var store = new SettingsStore(root.CreateSubdirectory("cache").FullName);
            var settings = new Settings { Folder = project.FullName };
            var source = new Sources();
            var token = CancellationToken.None;
            using (var http = new HttpClient(source))
            {
                var scan = new Inspection(settings, store, null, http: http);
                Check.Equal(0, scan.Run(null, token).Result.Alerts.Count, "Operar sem CVEs no modo local");
                Check.Equal(0, source.Calls, "Nenhuma das três fontes recebe pedidos sem autorização");
                settings.Osv = true;
                bool local = false;
                var first = scan.Run(null, token, result => { local = source.Calls == 0; });
                Check.True(local && !first.Result.SourceFailed && first.OsvStatus.Contains("CISA KEV"), "Primeiro a análise local");
                var alert = first.Result.Alerts.Single();
                Check.True(alert.Issue.Title.Contains("CISA KEV") && alert.Issue.Title.Contains("CVE-2024-1234"),
                    "Uma linha para os IDs da mesma CVE, com destaque KEV");
                Check.Equal("Crítico", alert.Issue.Level, "KEV aumenta a prioridade de um alerta de nota alta");
                Check.True(alert.Issue.Detail.Contains("CVSS 7,6") && alert.Issue.Detail.Contains("Negação de serviço") &&
                    alert.Issue.Detail.Contains("Corrigida em 1.2.4") && !alert.Issue.Detail.Contains("texto-remoto"),
                    "Exibir nota, correção e motivo em português, sem texto arbitrário da fonte");
                Check.True(alert.Issue.Detail.Contains("GitHub Advisory") && alert.Issue.Detail.Contains("OSV") &&
                    alert.Issue.Detail.Contains("GHSA-aaaa-bbbb-cccc"), "Identificar as fontes e o aviso correspondente");
                Check.True(alert.Fix != null && alert.Fix.Target == "1.2.4", "O reparo deve ter a versão confirmada");
                Check.Equal(1, source.Github, "Consultar o GHSA uma única vez, mesmo com aliases");
                Check.True(source.Leak == null, "Nenhum pacote é enviado ao GitHub ou à CISA");
                Check.Equal(1, first.Result.ExitCode, "A pré-instalação considera a CVE");
                string manifest = Path.Combine(store.DataDirectory, "datadog-pypi.json");
                File.WriteAllText(manifest, @"{""example"":[""1.2.4""]}");
                Check.True(!scan.CheckTarget(alert.Fix, token), "Uma lista nova pode impedir o reparo antes da próxima leitura");
                var unsafeFix = scan.Run(null, token).Result.Alerts.Single();
                Check.True(unsafeFix.IsCve && unsafeFix.Fix == null, "Não sugerir uma versão comprometida na Datadog");
                File.WriteAllText(manifest, "{}");
                Check.True(!scan.CheckTarget(alert.Fix, token), "Impedir reparo se o catálogo do pacote estiver ilegível");
                File.Delete(manifest);
                Check.True(scan.CheckTarget(alert.Fix, token), "Catálogo local ausente é opcional");
                int calls = source.Calls;
                source.Offline = true;
                var again = new Inspection(settings, store, null, http: http).Run(null, token);
                Check.Equal(calls, source.Calls, "Reabrir sem repetir as consultas recentes");
                Check.Equal(alert.NotificationKey, again.Result.Alerts.Single().NotificationKey, "Reabertura mantém o mesmo aviso");
                Check.True(!again.Result.SourceFailed, "O cache recente mantém a cobertura");
                File.WriteAllText(path, "example==2.0.0");
                var changed = new Inspection(settings, store, null, http: http).Run(null, token);
                Check.True(changed.Result.SourceFailed && !changed.UsingPrevious && changed.Result.Alerts.Count == 0,
                    "Não atribuir o cache de uma versão diferente ao pacote alterado");
                File.WriteAllText(path, "example==1.2.3\nunseen==0.0.1");
                var fallback = new Inspection(settings, store, null, http: http).Run(null, token);
                Check.True(fallback.UsingPrevious && fallback.Result.SourceFailed && fallback.Result.Alerts.Single().Fix == null &&
                    !fallback.OsvStatus.Contains("privado"), "Offline conserva correspondências exatas sem liberar reparo");
                File.WriteAllText(path, "example==1.2.3");
                File.WriteAllText(Directory.GetFiles(store.DataDirectory, "osv-*.cache").Single(), "inválido");
                var broken = new Inspection(settings, store, null, http: http).Run(null, token);
                Check.True(broken.Result.SourceFailed && broken.Result.Alerts.Count == 0, "Descartar cache adulterado");
            }
            foreach (var stub in new[] { new Sources { NoKev = true }, new Sources { Limit = true }, new Sources { Corrupt = true } })
            using (var http = new HttpClient(stub))
            {
                var data = new SettingsStore(root.CreateSubdirectory(Path.GetRandomFileName()).FullName);
                var current = new Inspection(settings, data, null, http: http).Run(null, token);
                Check.Equal(stub.Corrupt ? 2 : 1, current.Result.Alerts.Count, "Manter separados os IDs sem equivalência comprovada");
                var issue = current.Result.Alerts.Single(a => a.Issue.Title.Contains("CVE-2024-1234"));
                if (stub.NoKev)
                    Check.True(issue.Issue.Level == "Alto" && !issue.Issue.Title.Contains("KEV"), "Evitar destaque KEV sem correspondência");
                else
                    Check.True(current.Result.SourceFailed && issue.Fix == null && issue.Issue.Title.Contains("CVE-2024-1234"),
                        "Uma fonte parcial não elimina o aviso da outra, nem autoriza reparo");
            }
        }

        private static void Repair(DirectoryInfo root)
        {
            var project = root.CreateSubdirectory("dashboard");
            var path = Path.Combine(project.FullName, "requirements.txt");
            File.WriteAllText(path, "example==1.2.3\n");
            var store = new SettingsStore(root.CreateSubdirectory("preferences").FullName);
            store.Save(new Settings { Folder = project.FullName, Osv = true, AutoUpdateLists = false });
            var stub = new Sources();
            var context = SynchronizationContext.Current;
            try
            {
                using (var http = new HttpClient(stub))
                using (var monitor = new ShieldContext(store, false, http: http))
                {
                    var view = monitor.View;
                    view.ShowInTaskbar = false;
                    view.Opacity = 0;
                    view.Show();
                    monitor.Monitor(project.FullName);
                    Wait(monitor);
                    ReopenDuringQuery(store);
                    var filter = view.Level.Parent.Controls.OfType<Button>().SingleOrDefault(b =>
                        (b.AccessibleName ?? "").StartsWith("Filtrar CVEs"));
                    Check.True(filter != null && filter.Visible, "Acesso direto às CVEs da visão geral");
                    filter.PerformClick();
                    Check.True(view.Rows.Items.Count == 1 && view.Repair.Visible, "Manter o reparo no filtro de CVEs");
                    view.Areas.SelectedItem = "Dependências";
                    Check.True(view.Rows.Items.Count == 1 && view.Repair.Visible && view.Repair.Enabled &&
                        view.Repair.Text == "Reparar dependência", "Botão no painel atual, com uma única CVE");
                    var ui = SynchronizationContext.Current;
                    DesktopTests.Capture(view, "cve");
                    SynchronizationContext.SetSynchronizationContext(ui);
                    string question = "";
                    monitor.ConfirmRepair = prompt => { question = prompt; return false; };
                    view.Repair.PerformClick();
                    Check.True(question.Contains("1.2.3") && question.Contains("1.2.4") && question.Contains("requirements.txt") &&
                        stub.Target == 0 && File.ReadAllText(path) == "example==1.2.3\n", "Cancelar antes de consultar e alterar");
                    monitor.ConfirmRepair = prompt => true;
                    stub.UnsafeTarget = true;
                    view.Repair.PerformClick();
                    Wait(monitor);
                    Check.True(stub.Target == 1 && File.ReadAllText(path) == "example==1.2.3\n",
                        "Impedir atualização para versão com outro aviso do OSV");
                    stub.UnsafeTarget = false;
                    view.Repair.PerformClick();
                    Wait(monitor);
                    Check.Equal("example==1.2.4\n", File.ReadAllText(path), "Confirmar antes de alterar a declaração");
                    Check.True(view.Rows.Items.Count == 0 && !view.Repair.Visible, "Rever o arquivo e retirar a CVE corrigida");
                }
            }
            finally { SynchronizationContext.SetSynchronizationContext(context); }
        }

        private static void ReopenDuringQuery(SettingsStore store)
        {
            var previous = SynchronizationContext.Current;
            try
            {
                using (var release = new ManualResetEventSlim())
                using (var monitor = new ShieldContext(store, false, (packages, token) => {
                    release.Wait(10000, token);
                    return new Dictionary<string, string[]>();
                }))
                {
                    var view = monitor.View;
                    view.ShowInTaskbar = false;
                    view.Opacity = 0;
                    monitor.Start(false, null);
                    var until = DateTime.UtcNow.AddSeconds(5);
                    while (DateTime.UtcNow < until && !view.Controls.OfType<Panel>().SelectMany(p =>
                        p.Controls.OfType<Label>()).Any(label => label.Text.Contains("Exibindo a leitura anterior")))
                    {
                        Application.DoEvents();
                        SynchronizationContext.SetSynchronizationContext(previous);
                        Thread.Sleep(10);
                    }
                    Check.True(monitor.Busy && view.Current.IsSaved && view.Selection.IsCve &&
                        view.Overview.Cves == 1 && !view.Repair.Enabled, "Manter a CVE salva durante a consulta, sem edição");
                    release.Set();
                    Wait(monitor);
                    Check.True(!view.Current.IsSaved && view.Overview.Cves == 0, "Substituir a leitura salva ao concluir");
                }
            }
            finally { SynchronizationContext.SetSynchronizationContext(previous); }
        }

        private static void Wait(ShieldContext monitor)
        {
            var context = SynchronizationContext.Current;
            var until = DateTime.UtcNow.AddSeconds(12);
            while (monitor.Busy && DateTime.UtcNow < until)
            {
                Application.DoEvents();
                SynchronizationContext.SetSynchronizationContext(context);
                Thread.Sleep(10);
            }
            Check.True(!monitor.Busy && !monitor.Paused, "Concluir a atualização no painel");
        }

        public static void Run()
        {
            var root = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "shield-cve-" + Path.GetRandomFileName()));
            try
            {
                File.WriteAllText(Path.Combine(root.FullName, "requirements.txt"), "example==1.2.3");
                var settings = new Settings { Folder = root.FullName, Osv = true };
                var store = new SettingsStore(root.CreateSubdirectory("storage").FullName);
                var scan = new Inspection(settings, store, (packages, token) =>
                    new Dictionary<string, string[]> { { packages.Single().Key, new[] { "CVE-2024-1234" } } });
                var issue = scan.Run(null, CancellationToken.None).Result.Alerts.Single().Issue;
                Check.True(issue.Title.Contains("CVE-2024-1234"), "Mostrar o código da CVE na lista do scanner");
                Check.Equal("PyPI/example@1.2.3", issue.Package, "Manter pacote e versão no próprio alerta");
                Combined(root);
                Repair(root);
            }
            finally { root.Delete(true); }
        }
    }
}

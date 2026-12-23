using System;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace DevShield
{
    internal static class PackageMaintenanceTests
    {
        public static void Run()
        {
            var root = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "pkg-" + Path.GetRandomFileName()));
            var context = SynchronizationContext.Current;
            try
            {
                SynchronizationContext.SetSynchronizationContext(null);
                LocalSignals(root);
                AskBeforeSending(root);
                CacheAndCompare(root);
                RegistryLimits(root);
                IncompleteHistory(root);
            }
            finally { SynchronizationContext.SetSynchronizationContext(context); root.Delete(true); }
        }

        private static readonly Package Demo = new Package("npm", "@test/demo", "1.0.0");
        private const string Npm = @"{""name"":""@test/demo"",""versions"":{""1.0.0"":{""deprecated"":""token=demo-secret""}},
            ""time"":{""1.0.0"":""2022-01-01T00:00:00.000Z"",""modified"":""2026-01-01T00:00:00Z""},
            ""maintainers"":[{""name"":""first-user""},{""name"":""second-user""}]}";

        private sealed class Registry : HttpMessageHandler
        {
            public int Requests;
            public string LastAddress;
            public Func<HttpResponseMessage> Reply = () => Ok(Npm);

            protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
            {
                Requests++;
                LastAddress = request.RequestUri.AbsoluteUri;
                Check.True(request.Method == HttpMethod.Get && request.Content == null &&
                    !request.Headers.Any(), "Consultar só o nome na rota do registro, sem credenciais nem corpo");
                return Task.FromResult(Reply());
            }
        }

        private static HttpResponseMessage Ok(string json)
        {
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(json) };
        }

        private static string Query(PackageMaintenance reader, Package package, Func<bool> allowed = null)
        {
            return reader.QueryAsync(package, allowed ?? (() => true), CancellationToken.None).GetAwaiter().GetResult();
        }

        private static void AskBeforeSending(DirectoryInfo root)
        {
            string data = root.CreateSubdirectory("consent").FullName;
            File.WriteAllText(Path.Combine(data, "settings.json"), @"{""Osv"":true}");
            var settings = new SettingsStore(data).Load();
            Check.True(settings.Osv && !settings.PackageMaintenance && !new Settings { Osv = true }.PackageMaintenance,
                "OSV não autoriza manutenção, mesmo ao atualizar um perfil");
            var registry = new Registry();
            using (var client = new HttpClient(registry))
            {
                var reader = new PackageMaintenance(data, client);
                Check.True(reader.Local(Demo).Contains("Sem dados de manutenção"), "Sem inferência sem metadados");
                Query(reader, Demo, () => settings.PackageMaintenance);
                foreach (var name in new[] { "../demo", "@host/demo?x", "ftp://host", "a#b", "x%2fy", "a\n" })
                    Query(reader, new Package("npm", name, "1.0.0"));
                Query(reader, new Package("npm", "demo", "npm:other@1.0.0"));
                Query(reader, new Package("PyPI", "demo.local/", "1.0"));
                Query(reader, new Package("Go", "demo", "1.0.0"));
                Check.Equal(0, registry.Requests, "Sem consulta automática, sem permissão ou com alvo inválido");
                settings.PackageMaintenance = true;
                registry.Reply = () => { settings.PackageMaintenance = false; return Ok(Npm); };
                Query(reader, Demo, () => settings.PackageMaintenance);
                Check.True(reader.Local(Demo).Contains("Sem dados"), "Descartar resposta se a permissão foi revogada");
                Query(reader, Demo, () => settings.PackageMaintenance);
                Check.Equal(1, registry.Requests, "Após revogar, não enviar de novo");
            }
        }

        private static void CacheAndCompare(DirectoryInfo root)
        {
            var now = new DateTime(2026, 2, 3, 12, 0, 0, DateTimeKind.Utc);
            var registry = new Registry();
            var data = root.CreateSubdirectory("cache");
            using (var client = new HttpClient(registry))
            {
                var reader = new PackageMaintenance(data.FullName, client, () => now);
                var text = Query(reader, Demo);
                Check.Equal("https://registry.npmjs.org/@test%2Fdemo", registry.LastAddress, "Escapar a barra de escopo");
                Check.True(text.Contains("descontinuada") && text.Contains("dois anos") && !text.Contains("mudaram") &&
                    !text.Contains("demo-secret") && !text.Contains("first-user"), "Não vazar mensagens nem inventar troca inicial");
                var protectedFile = data.GetFiles("*.dat", SearchOption.AllDirectories).Single();
                string raw = Encoding.UTF8.GetString(File.ReadAllBytes(protectedFile.FullName));
                Check.True(!raw.Contains("@test/demo") && !raw.Contains("first-user") && !raw.Contains("1.0.0"),
                    "Dados do registro protegidos pela conta");
                now = now.AddMinutes(1439);
                reader = new PackageMaintenance(data.FullName, client, () => now);
                Check.True(Query(reader, Demo).Contains("descontinuada") && registry.Requests == 1, "Reabrir cache de 23h59");
                now = now.AddMinutes(1);
                registry.Reply = () => { throw new HttpRequestException("token=demo-secret"); };
                text = Query(reader, Demo);
                Check.True(registry.Requests == 2 && text.Contains("03/02/2026") && text.Contains("falhou") &&
                    text.Contains("descontinuada") && !text.Contains("demo-secret"), "Falha com 24 h conserva a data anterior");
                registry.Reply = () => Ok(Npm.Replace("first-user", "third-user"));
                Check.True(!Query(reader, Demo).Contains("mudaram"), "Uma mudança parcial não implica troca total");
                now = now.AddHours(24);
                registry.Reply = () => Ok(Npm.Replace("second-user", "fourth-user"));
                Check.True(Query(reader, Demo).Contains("mudaram"), "Comparar dois registros válidos do mesmo pacote");
            }
        }

        private static void RegistryLimits(DirectoryInfo root)
        {
            var registry = new Registry();
            using (var client = new HttpClient(registry))
            {
                var reader = new PackageMaintenance(root.CreateSubdirectory("limits").FullName, client);
                registry.Reply = () => new HttpResponseMessage(HttpStatusCode.Redirect) {
                    Headers = { Location = new Uri("https://other.invalid") }
                };
                Check.True(Query(reader, Demo).Contains("falhou") && registry.Requests == 1, "Recusar redirecionamento");
                registry.Reply = () => Ok(Npm + new string(' ', 4 * 1024 * 1024));
                Check.True(Query(reader, Demo).Contains("falhou"), "Limitar o tamanho antes de interpretar JSON");
                registry.Reply = () => Ok(Npm.Replace("@test/demo", "other"));
                Check.True(Query(reader, Demo).Contains("falhou"), "Recusar respostas de outro pacote");
                registry.Reply = () => Ok(@"{""info"":{""name"":""Demo_Test""},""releases"":{
                    ""1.0"":[{""yanked"":true,""upload_time_iso_8601"":""2021-04-02T12:00:00.000000Z""}],
                    ""1.1"":[{""yanked"":false,""upload_time_iso_8601"":""2025-10-02T12:00:00.000000Z""}]}}");
                var text = Query(reader, new Package("PyPI", "demo-test", "1.0.0"));
                Check.Equal("https://pypi.org/pypi/demo-test/json", registry.LastAddress, "Registro fixo do PyPI");
                Check.True(text.Contains("retirada") && text.Contains("02/10/2025") && !text.Contains("descontinuada"),
                    "Distinguir versão retirada de descontinuação e de última publicação do projeto");
                Check.True(!Query(reader, new Package("PyPI", "demo-test", "1.1")).Contains("retirada"),
                    "Não transferir a retirada para uma versão ativa");
            }
        }

        private static void LocalSignals(DirectoryInfo root)
        {
            var project = root.CreateSubdirectory("project");
            var cache = root.CreateSubdirectory("analysis");
            File.WriteAllText(Path.Combine(project.FullName, "package-lock.json"),
                @"{""packages"":{""node_modules/demo"":{""version"":""1.0.0"",""deprecated"":""token=local-test""}}}");
            File.WriteAllText(Path.Combine(project.FullName, "package.json"), @"{""dependencies"":{""demo"":""1.0.0""}}");
            var installed = project.CreateSubdirectory(@"node_modules\demo");
            File.WriteAllText(Path.Combine(installed.FullName, "package.json"),
                @"{""name"":""demo"",""version"":""1.0.0"",""time"":{""1.0.0"":""2021-07-04T06:00:00Z""}}");
            for (int pass = 0; pass < 2; pass++)
            {
                var index = new FolderIndex(project.FullName);
                index.EnableCache(cache.FullName);
                index.Update(null, CancellationToken.None);
                var package = ScanResult.Create(index, null, null).Packages.Single();
                Check.True(package.Deprecated,
                    "O aviso do lock deve sobreviver à declaração repetida, à instalação e ao cache");
                Check.Equal(new DateTime(2021, 7, 4, 6, 0, 0, DateTimeKind.Utc), package.PublishedUtc,
                    "Conservar a data da versão instalada sem estimar a idade do projeto");
            }
        }

        private static void IncompleteHistory(DirectoryInfo root)
        {
            var now = new DateTime(2026, 2, 3, 12, 0, 0, DateTimeKind.Utc);
            var registry = new Registry();
            using (var client = new HttpClient(registry))
            {
                var reader = new PackageMaintenance(root.CreateSubdirectory("partial").FullName, client, () => now);
                var python = new Package("PyPI", "demo", "1.0");
                foreach (string date in new[] { "", "inválida", "2099-01-01T00:00:00Z" })
                {
                    string npmDate = date.Length == 0 ? "" : @"""2.0.0"":""" + date + @""",";
                    string pythonDate = date.Length == 0 ? "" : @"""upload_time_iso_8601"":""" + date + @"""";
                    registry.Reply = () => Ok(@"{""name"":""@test/demo"",""versions"":{""2.0.0"":{},""1.0.0"":{}},
                        ""time"":{" + npmDate + @"""1.0.0"":""2018-01-01T00:00:00Z"",""unpublished"":{""versions"":[""1.0.0""]}}}");
                    var npm = Query(reader, Demo);
                    registry.Reply = () => Ok(@"{""info"":{""name"":""demo""},""releases"":{
                        ""1.0"":[{""upload_time_iso_8601"":""2018-01-01T00:00:00Z"",""yanked"":true}],
                        ""2.0"":[{" + pythonDate + @"}]}}");
                    var pypi = Query(reader, python);
                    Check.True(npm.Contains("retirada") && !npm.Contains("dois anos") && !npm.Contains("Última publicação"),
                        "npm sem todas as datas preserva a retirada sem afirmar idade do projeto");
                    Check.True(pypi.Contains("retirada") && !pypi.Contains("dois anos") && !pypi.Contains("Última publicação"),
                        "PyPI sem todas as datas preserva a retirada sem afirmar idade do projeto");
                    now = now.AddDays(1);
                }
            }
        }
    }
}

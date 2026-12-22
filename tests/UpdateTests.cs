using System;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace DevShield
{
    internal static class UpdateTests
    {
        private const string Latest = "https://github.com/APIBrasil/apibrasil-dev-shield/releases/tag/v1.0.2";
        private static readonly Version Current = new Version(1, 0, 1, 0);
        private static readonly byte[] Binary = Encoding.ASCII.GetBytes("EXE de teste");
        private static readonly byte[] Setup = Encoding.ASCII.GetBytes("MSI de teste");

        public static void VerifyRelease(string directory)
        {
            var manifest = UpdateManifest.Read(File.ReadAllBytes(Path.Combine(directory, UpdateRelease.ManifestName)));
            string path = Path.Combine(directory, "DevShield.exe");
            manifest.Validate(File.ReadAllBytes(path), false);
            manifest.Validate(File.ReadAllBytes(Path.Combine(directory,
                "APIBrasil-Dev-Shield-" + manifest.Version + ".msi")), true);
            Check.Equal(manifest.Version.ToString(), System.Reflection.AssemblyName.GetAssemblyName(path).Version.ToString(3),
                "O manifesto deve ter a versão do EXE");
        }

        public static void Run()
        {
            Check.Equal(new Version(1, 0, 2), UpdateRelease.Latest(Latest), "Reconhecer tag estável");
            foreach (string bad in new[] { Latest.Replace("https:", "http:"), Latest.Replace("1.0.2", "1.0.2-beta"),
                Latest.Replace("1.0.2", "1.0.2.0"), Latest.Replace("v1", "v01"), Latest.Replace("github.com", "github.com.invalid"),
                Latest.Replace("APIBrasil", "outro"), Latest + "?v=2", Latest + "#v", "", null })
                Reject(() => UpdateRelease.Latest(bad), "Não aceitar versão ambígua ou de teste");
            var handler = new Responses();
            using (var client = new HttpClient(handler))
            {
                var release = new UpdateRelease(client);
                Check.True(release.Fetch(new Version(1, 0, 2, 0), false, CancellationToken.None) == null &&
                    release.Fetch(new Version(1, 1, 0, 0), false, CancellationToken.None) == null,
                    "Não reinstalar nem fazer downgrade");
                Check.Equal(2, handler.Count, "Versão atual dispensa downloads");
                Reject(() => release.Fetch(Current, false, CancellationToken.None), "Recusar redirecionamento externo");
                Check.Equal(4, handler.Count, "Não enviar requisição ao endereço inesperado");
                handler.NoRedirect = true;
                Reject(() => release.Fetch(Current, true, CancellationToken.None), "Exigir a tag oficial da página da release");
            }
            ValidateSignature();
            Installer();
            Portable();
            AbandonedUpdate();
            using (var view = new Dashboard())
            {
                view.Size = view.MinimumSize;
                Check.Equal("Atualizar", view.UpdateApp.Text, "Ação do programa no painel");
                var header = view.UpdateApp.Parent;
                foreach (int width in new[] { header.Width, 1008, 960, 1200 })
                {
                    header.Width = width;
                    Check.True(view.UpdateApp.Right < view.Options.Left && view.Options.Right <= header.ClientSize.Width,
                        "Manter as ações no cabeçalho de " + header.Width);
                    foreach (System.Windows.Forms.Control item in header.Controls)
                        if (item != view.UpdateApp)
                            Check.True(!item.Bounds.IntersectsWith(view.UpdateApp.Bounds),
                                "Sobreposição em " + header.Width + " com " + item.Text + " " + item.Bounds +
                                " e Atualizar " + view.UpdateApp.Bounds);
                }
            }
        }

        private static void AbandonedUpdate()
        {
            var root = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "devshield-updates-" + Guid.NewGuid().ToString("N")));
            try
            {
                string folder = root.CreateSubdirectory("updates").FullName;
                var old = Directory.CreateDirectory(Path.Combine(folder, Guid.NewGuid().ToString("N")));
                var active = Directory.CreateDirectory(Path.Combine(folder, Guid.NewGuid().ToString("N")));
                var other = Directory.CreateDirectory(Path.Combine(folder, "test"));
                foreach (var dir in new[] { old, active, other })
                {
                    string runner = Path.Combine(dir.FullName, "DevShield.Update.exe");
                    File.WriteAllBytes(runner, Binary);
                    if (dir != active) File.SetLastWriteTimeUtc(runner, DateTime.UtcNow.AddDays(-2));
                }
                UpdateRunner.Prune(root.FullName);
                Check.True(!Directory.Exists(old.FullName) && File.Exists(Path.Combine(active.FullName, "DevShield.Update.exe")) &&
                    File.Exists(Path.Combine(other.FullName, "DevShield.Update.exe")), "Limpar só as atualizações antigas");
            }
            finally { root.Delete(true); }
        }

        private static void Installer()
        {
            string folder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "APIBrasil", "DevShield");
            string target = Path.Combine(folder, "DevShield.exe");
            Check.True(UpdateInstall.UsesMsi(target, true), "MSI reconhecido pelo caminho e pelo registro");
            Check.True(!UpdateInstall.UsesMsi(target, false) && !UpdateInstall.UsesMsi(@"C:\Teste\DevShield.exe", true),
                "Cópia portátil não deve atualizar o MSI do mesmo usuário");
            var command = UpdateInstall.MsiCommand(@"C:\Pasta com espaço\setup.msi");
            Check.True(!command.UseShellExecute && command.FileName == Path.Combine(Environment.SystemDirectory, "msiexec.exe")
                && command.Arguments == "/i \"C:\\Pasta com espaço\\setup.msi\" /passive /norestart",
                "Usar o instalador do Windows sem reiniciar o PC");
            Check.True(!UpdateInstall.NeedsRestart(0) && UpdateInstall.NeedsRestart(3010), "Avisar quando o Windows exigir reinício");
            try
            {
                UpdateInstall.NeedsRestart(1603);
                throw new InvalidOperationException("Não tratar erro do MSI como sucesso");
            }
            catch (IOException) { Check.True(true, "Erro do instalador"); }
        }

        private static void Portable()
        {
            var dir = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "devshield teste-" + Guid.NewGuid().ToString("N")));
            try
            {
                string target = Path.Combine(dir.FullName, "DevShield.exe");
                File.WriteAllBytes(target, Binary);
                string backup = target + ".bak";
                File.Move(target, backup);
                UpdateInstall.RestoreMissing(target, backup, UpdateManifest.Hash(Binary));
                Check.True(File.Exists(target) && !File.Exists(backup), "Recuperar original após falha parcial da troca");
                using (File.OpenRead(target))
                {
                    try
                    {
                        UpdateInstall.ReplacePortable(target, Setup, () => { });
                        throw new InvalidOperationException("Impedir a troca de arquivo bloqueado");
                    }
                    catch (IOException) { Check.True(true, "Portátil bloqueado preservado"); }
                }
                try
                {
                    UpdateInstall.ReplacePortable(target, Setup, () => { throw new IOException(); });
                    throw new InvalidOperationException("Falha na reabertura deve impedir a conclusão");
                }
                catch (IOException) { }
                Check.Equal(UpdateManifest.Hash(Binary), UpdateManifest.Hash(File.ReadAllBytes(target)), "Recuperar após falha");
                bool restarted = false;
                UpdateInstall.ReplacePortable(target, Setup, () => restarted = true);
                Check.True(restarted && UpdateManifest.Hash(File.ReadAllBytes(target)) == UpdateManifest.Hash(Setup),
                    "Trocar e reabrir o portátil");
                Check.Equal(1, dir.GetFiles().Length, "Remover arquivos temporários");
            }
            finally { dir.Delete(true); }
        }

        // O certificado existe só durante o teste. O aplicativo exige o certificado de produção.
        private static void ValidateSignature()
        {
            using (var key = RSA.Create())
            {
                key.KeySize = 2048;
                var request = new CertificateRequest("CN=DevShield.Tests", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                using (var cert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddDays(1)))
                {
                    string pin = UpdateManifest.Hash(cert.RawData);
                    string content = "DevShield-v1\n1.0.2\n" + UpdateManifest.Hash(Binary) + "\n" + UpdateManifest.Hash(Setup) + "\n";
                    var cms = new SignedCms(new ContentInfo(Encoding.ASCII.GetBytes(content)));
                    var signer = new CmsSigner(cert) { DigestAlgorithm = new Oid("2.16.840.1.101.3.4.2.1"),
                        IncludeOption = X509IncludeOption.EndCertOnly };
                    cms.ComputeSignature(signer);
                    var raw = cms.Encode();
                    var manifest = UpdateManifest.Read(raw, pin);
                    Check.Equal(new Version(1, 0, 2), manifest.Version, "Versão do manifesto");
                    manifest.Validate(Binary, false);
                    manifest.Validate(Setup, true);
                    Reject(() => manifest.Validate(Setup, false), "Recusar pacote trocado");
                    Reject(() => manifest.Validate(new byte[0], true), "Recusar MSI corrompido");
                    Reject(() => UpdateManifest.Read(raw), "Certificado de teste não pode assinar releases");
                    raw[raw.Length - 1] ^= 1;
                    Reject(() => UpdateManifest.Read(raw, pin), "Assinatura adulterada");
                }
            }
        }

        private static void Reject(Action action, string description)
        {
            try { action(); }
            catch (InvalidDataException) { Check.True(true, description); return; }
            catch (CryptographicException) { Check.True(true, description); return; }
            throw new InvalidOperationException(description);
        }

        private sealed class Responses : HttpMessageHandler
        {
            public int Count;
            public bool NoRedirect;

            protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
            {
                Count++;
                Check.Equal("github.com", request.RequestUri.Host, "Somente o GitHub oficial");
                var reply = new HttpResponseMessage(HttpStatusCode.Found);
                if (request.RequestUri.AbsolutePath == "/APIBrasil/apibrasil-dev-shield/releases/latest")
                {
                    if (NoRedirect) return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK));
                    reply.Headers.Location = new Uri(Latest);
                    return Task.FromResult(reply);
                }
                reply.Headers.Location = new Uri("https://release-assets.githubusercontent.com.invalid/arquivo");
                return Task.FromResult(reply);
            }
        }
    }
}

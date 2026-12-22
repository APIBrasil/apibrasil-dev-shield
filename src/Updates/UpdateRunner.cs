using System;
using System.Diagnostics;
using System.IO;
using System.Threading;
using System.Windows.Forms;

namespace DevShield
{
    // O processo original mantém o EXE bloqueado. A cópia só pode atualizar a origem da qual foi criada.
    internal static class UpdateRunner
    {
        private const string Runner = "DevShield.Update.exe";
        private const string EventPrefix = @"Local\APIBrasil.DevShield.Update.";
        private const int WaitSeconds = 30;

        private static string Folder(string home, string id)
        {
            Guid guid;
            if (!Guid.TryParseExact(id, "N", out guid)) throw new InvalidDataException();
            return Path.Combine(home, "updates", guid.ToString("N"));
        }

        private static string Payload(bool msi) { return msi ? "setup.msi" : "portable.bin"; }

        private static void Save(string path, byte[] content)
        {
            using (var stream = File.Open(path, FileMode.CreateNew, FileAccess.Write))
                stream.Write(content, 0, content.Length);
        }

        private static byte[] Read(FileStream source, int limit)
        {
            if (source.Length > limit) throw new InvalidDataException();
            using (var reader = new BinaryReader(source, System.Text.Encoding.UTF8, true))
                return reader.ReadBytes((int)source.Length);
        }

        private static byte[] Load(string path, int limit)
        {
            using (var file = LocalSource.Open(path)) return Read(file, limit);
        }

        private static Process Launch(string path, string args)
        {
            return Process.Start(new ProcessStartInfo(path, args) {
                UseShellExecute = false, WorkingDirectory = Path.GetDirectoryName(path) });
        }

        internal static void Confirm(string home, string id)
        {
            Guid guid;
            if (!Guid.TryParseExact(id, "N", out guid)) return;
            try
            {
                using (var opened = EventWaitHandle.OpenExisting(EventPrefix + id + ".Opened")) opened.Set();
            }
            catch (WaitHandleCannotBeOpenedException) { return; }
            ThreadPool.QueueUserWorkItem(delegate {
                // O próprio atualizador ainda mantém o arquivo de instalação aberto ao receber o sinal.
                for (int i = 0; i < 20 && Directory.Exists(Folder(home, id)); i++)
                {
                    Thread.Sleep(500);
                    Cleanup(home, id);
                }
            });
        }

        private static void Restart(string target, string id, UpdateManifest manifest, string previous)
        {
            using (var file = LocalSource.Open(target))
            using (var opened = new EventWaitHandle(false, EventResetMode.AutoReset, EventPrefix + id + ".Opened"))
            {
                var exe = Read(file, UpdateRelease.MaxPackage);
                if (manifest != null) manifest.Validate(exe, false);
                else if (UpdateManifest.Hash(exe) != previous) throw new InvalidDataException();
                using (var app = Launch(target, "--finish-update " + id))
                {
                    for (int i = 0; i < WaitSeconds * 10; i++)
                    {
                        if (opened.WaitOne(100)) return;
                        if (app.HasExited) break;
                    }
                    throw new IOException();
                }
            }
        }

        internal static void Start(string home, UpdatePackage package, CancellationToken token)
        {
            string id = Guid.NewGuid().ToString("N");
            string folder = Folder(home, id);
            string helper = Path.Combine(folder, Runner);
            Directory.CreateDirectory(folder);
            if (!FolderIndex.IsLocal(folder)) throw new InvalidDataException();
            try
            {
                Save(Path.Combine(folder, UpdateRelease.ManifestName), package.Signed);
                Save(Path.Combine(folder, Payload(package.Installer)), package.Content);
                byte[] source = Load(Application.ExecutablePath, UpdateRelease.MaxPackage);
                Save(helper, source);
                using (var locked = LocalSource.Open(helper))
                using (var ready = new EventWaitHandle(false, EventResetMode.ManualReset, EventPrefix + id))
                using (var parent = Process.GetCurrentProcess())
                {
                    if (UpdateManifest.Hash(Read(locked, UpdateRelease.MaxPackage)) != UpdateManifest.Hash(source))
                        throw new InvalidDataException();
                    token.ThrowIfCancellationRequested();
                    using (var child = Launch(helper, "--apply-update " + parent.Id))
                    {
                        for (int i = 0; i < WaitSeconds * 10; i++)
                        {
                            if (ready.WaitOne(100)) return;
                            if (child.HasExited) break;
                            token.ThrowIfCancellationRequested();
                        }
                        throw new IOException();
                    }
                }
            }
            catch
            {
                Cleanup(home, id);
                throw;
            }
        }

        internal static int Apply(string home, string processId)
        {
            int pid;
            if (WindowsPackage.Current.HasIdentity || !Int32.TryParse(processId, out pid) || pid <= 0) return 2;
            string directory = Path.GetDirectoryName(Application.ExecutablePath);
            string id = Path.GetFileName(directory);
            bool started = false;
            string target = null;
            string previous = null;
            try
            {
                if (!String.Equals(Application.ExecutablePath, Path.Combine(Folder(home, id), Runner),
                    StringComparison.OrdinalIgnoreCase)) return 2;
                using (var ready = EventWaitHandle.OpenExisting(EventPrefix + id))
                using (var parent = Process.GetProcessById(pid))
                {
                    target = parent.MainModule.FileName;
                    if (String.Equals(target, Application.ExecutablePath, StringComparison.OrdinalIgnoreCase) ||
                        !String.Equals(Path.GetExtension(target), ".exe", StringComparison.OrdinalIgnoreCase)) return 2;
                    previous = UpdateManifest.Hash(Load(Application.ExecutablePath, UpdateRelease.MaxPackage));
                    if (!Matches(target, previous)) return 2;
                    bool msi = UpdateInstall.UsesMsi(target);
                    var manifest = UpdateManifest.Read(Load(Path.Combine(directory, UpdateRelease.ManifestName), UpdateManifest.MaxBytes));
                    if (manifest.Version <= typeof(Program).Assembly.GetName().Version) return 2;
                    string path = Path.Combine(directory, Payload(msi));
                    using (var locked = LocalSource.Open(path))
                    {
                        var bytes = Read(locked, UpdateRelease.MaxPackage);
                        manifest.Validate(bytes, msi);
                        ready.Set();
                        if (!parent.WaitForExit(WaitSeconds * 1000))
                        {
                            MessageBox.Show("O Dev Shield demorou a fechar. A atualização foi cancelada. Tente novamente.",
                                "Dev Shield", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                            return 1;
                        }
                        started = true;
                        if (!Matches(target, previous)) throw new InvalidDataException();
                        Action restart = () => Restart(target, id, manifest, null);
                        if (msi)
                        {
                            if (UpdateInstall.InstallMsi(path))
                            {
                                MessageBox.Show("Atualização instalada. Reinicie o Windows para concluir.", "Dev Shield");
                                return 0;
                            }
                            restart();
                        }
                        else UpdateInstall.ReplacePortable(target, bytes, restart, previous);
                    }
                }
                return 0;
            }
            catch (Exception)
            {
                if (!started) return 1;
                try
                {
                    Restart(target, id, null, previous);
                }
                catch (Exception) { /* O aviso abaixo também cobre falhas na reabertura. */ }
                MessageBox.Show("Não foi possível concluir a atualização. Confira o acesso à pasta e tente novamente.",
                    "Dev Shield", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return 1;
            }
        }

        internal static bool Matches(string path, string hash)
        {
            return UpdateManifest.Hash(Load(path, UpdateRelease.MaxPackage)) == hash;
        }

        // Após uma interrupção ou um MSI que exige reinício, pode não haver confirmação de abertura.
        internal static void Prune(string home)
        {
            try
            {
                string root = Path.Combine(home, "updates");
                if (!FolderIndex.IsLocal(root)) return;
                foreach (var directory in Directory.EnumerateDirectories(root))
                {
                    string id = Path.GetFileName(directory);
                    Guid guid;
                    if (!Guid.TryParseExact(id, "N", out guid) || !FolderIndex.IsLocal(directory)) continue;
                    var runner = new FileInfo(Path.Combine(directory, Runner));
                    if (runner.Exists && runner.LastWriteTimeUtc < DateTime.UtcNow.AddDays(-1)) Cleanup(home, id);
                }
            }
            catch (Exception error)
            {
                if (!LocalSource.Unavailable(error)) throw;
            }
        }

        internal static void Cleanup(string home, string id)
        {
            try
            {
                string folder = Folder(home, id);
                if (!FolderIndex.IsLocal(folder)) return;
                foreach (string name in new[] { Runner, UpdateRelease.ManifestName, Payload(false), Payload(true) })
                    UpdateInstall.Remove(Path.Combine(folder, name));
                Directory.Delete(folder, false);
            }
            catch (Exception error)
            {
                // Uma atualização concluída não depende de conseguir remover todos os temporários.
                if (!LocalSource.Unavailable(error)) throw;
            }
        }
    }
}

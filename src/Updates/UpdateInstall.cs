using System;
using System.Diagnostics;
using System.IO;
using Microsoft.Win32;

namespace DevShield
{
    // Só a instalação registrada no caminho do MSI pode ser alterada pelo Windows Installer.
    internal static class UpdateInstall
    {
        internal static bool UsesMsi(string target)
        {
            var marker = Registry.GetValue(@"HKEY_CURRENT_USER\Software\APIBrasil\DevShield", "APIBrasilDevShield", null);
            return UsesMsi(target, "Installed".Equals(marker));
        }

        internal static bool UsesMsi(string target, bool installed)
        {
            var app = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "APIBrasil", "DevShield", "DevShield.exe");
            return installed && String.Equals(target, app, StringComparison.OrdinalIgnoreCase);
        }

        internal static ProcessStartInfo MsiCommand(string path)
        {
            return new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "msiexec.exe"),
                "/i \"" + path + "\" /passive /norestart") { UseShellExecute = false,
                    WorkingDirectory = Environment.SystemDirectory };
        }

        internal static bool InstallMsi(string path)
        {
            using (var process = Process.Start(MsiCommand(path)))
            {
                process.WaitForExit();
                return NeedsRestart(process.ExitCode);
            }
        }

        internal static bool NeedsRestart(int exitCode)
        {
            if (exitCode == 3010) return true;
            if (exitCode == 0) return false;
            throw new IOException();
        }

        internal static void RestoreMissing(string target, string backup, string original)
        {
            // No erro 1177 do ReplaceFile, o original pode já ter recebido o nome de backup.
            if (!File.Exists(target) && File.Exists(backup) && UpdateRunner.Matches(backup, original))
                File.Move(backup, target);
        }

        internal static void ReplacePortable(string target, byte[] content, Action restart, string original = null)
        {
            // O temporário precisa estar no mesmo volume, inclusive em pendrives.
            string directory = Path.GetDirectoryName(target);
            if (!FolderIndex.IsLocal(directory)) throw new InvalidDataException();
            string staging = Path.Combine(directory, Path.GetRandomFileName());
            string backup = Path.Combine(directory, Path.GetRandomFileName());
            if (original == null) original = UpdateManifest.Hash(File.ReadAllBytes(target));
            var file = File.Open(staging, FileMode.CreateNew, FileAccess.Write);
            try
            {
                using (file) file.Write(content, 0, content.Length);
                if (!UpdateRunner.Matches(target, original)) throw new InvalidDataException();
                File.Replace(staging, target, backup);
                try { restart(); }
                catch
                {
                    if (UpdateRunner.Matches(backup, original)) File.Replace(backup, target, null);
                    throw;
                }
                Remove(backup);
            }
            catch (IOException)
            {
                RestoreMissing(target, backup, original);
                throw;
            }
            finally { Remove(staging); }
        }

        internal static void Remove(string path)
        {
            try { File.Delete(path); }
            catch (Exception error)
            {
                // O antivírus pode manter o temporário em uso após a troca bem-sucedida.
                if (!LocalSource.Unavailable(error)) throw;
            }
        }
    }
}

using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;

namespace DevShield
{
    // A autorização extra cobre só manifestos de extensões, sem incluir o perfil inteiro no índice.
    internal sealed class ExtensionIndex
    {
        private const int Limit = 2000;
        public static readonly string DirectoryPath = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".vscode", "extensions");
        private readonly List<Alert> alerts = new List<Alert>();
        public readonly List<ActivityEntry> Files = new List<ActivityEntry>();
        private int incomplete, count;

        public void Load(string projectRoot, CancellationToken token)
        {
            alerts.Clear();
            Files.Clear();
            incomplete = count = 0;
            if (DirectoryPath.StartsWith(projectRoot, StringComparison.OrdinalIgnoreCase)) return;
            if (!FolderIndex.IsLocal(DirectoryPath)) { incomplete++; return; }
            try
            {
                var index = new FolderIndex(DirectoryPath);
                int visited = 0;
                foreach (var directory in new DirectoryInfo(DirectoryPath).EnumerateDirectories())
                {
                    token.ThrowIfCancellationRequested();
                    if (++visited > Limit) { incomplete++; break; }
                    if ((directory.Attributes & FileAttributes.ReparsePoint) != 0) continue;
                    string path = Path.Combine(directory.FullName, "package.json");
                    index.Update(new[] {path}, token);
                    FileReport report;
                    if (!index.Files.TryGetValue(path, out report)) continue;
                    count++;
                    Files.Add(new ActivityEntry(report.ReadAt, "Extensão",
                        @"%USERPROFILE%\.vscode\extensions\" + directory.Name + @"\package.json",
                        report.Warning.Length == 0 ? "Manifesto analisado" : "Manifesto com leitura parcial"));
                    foreach (var finding in report.Findings)
                        alerts.Add(new Alert(@"%USERPROFILE%\.vscode\extensions\" + directory.Name + @"\package.json", finding));
                }
                incomplete += index.Incomplete;
            }
            catch (IOException) { incomplete++; }
            catch (UnauthorizedAccessException) { incomplete++; }
        }

        public void Include(ScanResult result)
        {
            result.Alerts.AddRange(alerts);
            result.Coverage[Protection.Extensions] = result.Covered(Protection.Extensions) + count;
            result.FileCount += count;
            result.Incomplete += incomplete;
            result.ExtensionsStatus = incomplete == 0 ? "Extensões locais incluídas" : "Leitura de extensões incompleta";
        }
    }
}

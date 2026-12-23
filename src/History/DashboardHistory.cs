using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace DevShield
{
    // O painel só precisa dos indicadores e alertas. Não restaura credenciais, texto ou decisões de confiança.
    internal static class DashboardHistory
    {
        internal const int MaxBytes = 16 * 1024 * 1024;
        private static readonly Protection[] Areas = (Protection[])Enum.GetValues(typeof(Protection));

        private static byte[] Scope(string folder)
        {
            return Encoding.UTF8.GetBytes("Dev Shield · Painel v2 · " + folder);
        }

        internal static byte[] Encode(HistoryRun run, string folder)
        {
            var scan = run.Dashboard;
            if (scan == null) return null;
            using (var stream = new MemoryStream())
            using (var writer = new BinaryWriter(stream))
            {
                writer.Write(run.UsingPrevious);
                writer.Write(scan.FileCount);
                writer.Write(scan.PackageCount);
                writer.Write(scan.Manifests);
                writer.Write(scan.UrlCount);
                writer.Write(scan.Unresolved);
                writer.Write(scan.Incomplete);
                writer.Write(scan.SourceFailed);
                writer.Write(scan.TrustStatus);
                writer.Write(scan.ExtensionsStatus);
                foreach (var area in Areas)
                    writer.Write(area == Protection.Trust ? scan.Fingerprints.Count : scan.Covered(area));
                writer.Write(scan.Alerts.Count);
                foreach (var alert in scan.Alerts)
                {
                    var issue = alert.Issue;
                    writer.Write(ActivityEntry.SafeText(alert.RelativePath, 500));
                    writer.Write((int)issue.Area);
                    writer.Write(issue.Level);
                    writer.Write(ActivityEntry.SafeText(issue.Title, 200));
                    writer.Write(ActivityEntry.SafeText(issue.Detail, 650));
                    writer.Write(ActivityEntry.SafeText(issue.Package, 250));
                    writer.Write(alert.Changed);
                    writer.Write(alert.NotificationKey);
                    if (stream.Length > MaxBytes) return null;
                }
                // Extensão opcional. O prefixo continua legível para recuperar verificações da série 0.4.
                writer.Write(1);
                writer.Write(scan.ComparisonScope);
                foreach (var alert in scan.Alerts) writer.Write(alert.DecisionKey);
                writer.Write(scan.AgentConfigurations.Count);
                foreach (var pair in scan.AgentConfigurations)
                {
                    writer.Write(pair.Key);
                    writer.Write(pair.Value);
                    if (stream.Length > MaxBytes) return null;
                }
                if (stream.Length > MaxBytes) return null;
                var bytes = ProtectedData.Protect(stream.ToArray(), Scope(folder), DataProtectionScope.CurrentUser);
                return bytes.Length <= MaxBytes ? bytes : null;
            }
        }

        internal static void Restore(HistoryRun run, string folder, byte[] bytes)
        {
            var data = ProtectedData.Unprotect(bytes, Scope(folder), DataProtectionScope.CurrentUser);
            using (var reader = new BinaryReader(new MemoryStream(data)))
            {
                run.UsingPrevious = reader.ReadBoolean();
                var scan = new ScanResult {
                    Root = Path.GetFullPath(run.Folder).TrimEnd('\\') + "\\",
                    FileCount = reader.ReadInt32(), SavedPackageCount = reader.ReadInt32(),
                    Packages = new Package[0], Manifests = reader.ReadInt32(), UrlCount = reader.ReadInt32(),
                    Unresolved = reader.ReadInt32(), Incomplete = reader.ReadInt32(),
                    SourceFailed = reader.ReadBoolean(), TrustStatus = reader.ReadString(),
                    ExtensionsStatus = reader.ReadString()
                };
                foreach (var area in Areas) scan.Coverage[area] = reader.ReadInt32();
                int count = reader.ReadInt32();
                if (count < 0 || count != run.AlertCount || scan.FileCount != run.FileCount ||
                    scan.PackageCount != run.PackageCount) throw new InvalidDataException();
                for (int i = 0; i < count; i++)
                {
                    string path = reader.ReadString();
                    int area = reader.ReadInt32();
                    if (area < 0 || area >= Areas.Length) throw new InvalidDataException();
                    var issue = new Finding(reader.ReadString(), reader.ReadString(), reader.ReadString(),
                        reader.ReadString(), (Protection)area);
                    scan.Alerts.Add(Alert.FromHistory(path, issue, reader.ReadBoolean(), reader.ReadString()));
                }
                if (reader.BaseStream.Position < data.Length)
                {
                    if (reader.ReadInt32() != 1) throw new InvalidDataException();
                    scan.ComparisonScope = reader.ReadString();
                    foreach (var alert in scan.Alerts)
                    {
                        string key = reader.ReadString();
                        if (key.Length != 64) throw new InvalidDataException();
                        alert.DecisionKey = key;
                    }
                    int agents = reader.ReadInt32();
                    if (agents < 0 || agents > MaxBytes / 320) throw new InvalidDataException();
                    for (int i = 0; i < agents; i++)
                    {
                        string key = reader.ReadString(), value = reader.ReadString();
                        if (key.Length != 64 || value.Length != 256) throw new InvalidDataException();
                        scan.AgentConfigurations.Add(key, value);
                    }
                }
                if (reader.BaseStream.Position != data.Length) throw new InvalidDataException();
                run.Dashboard = scan;
            }
        }
    }
}

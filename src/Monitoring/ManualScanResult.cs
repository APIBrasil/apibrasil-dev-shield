using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;

namespace DevShield
{
    internal enum ScanScope { Folder, Drive, Computer }

    internal sealed class ManualScanOptions
    {
        public ScanScope Scope;
        public string Target;
        public bool Quarantine = true;
        public bool Pdf = true;

        public static string[] LocalDrives()
        {
            var ready = new List<string>();
            foreach (var drive in DriveInfo.GetDrives())
            {
                try
                {
                    if ((drive.DriveType == DriveType.Fixed || drive.DriveType == DriveType.Removable) && drive.IsReady)
                        ready.Add(drive.Name);
                }
                catch (Exception error)
                {
                    // Um dispositivo removido durante a consulta não deve esconder as outras unidades.
                    if (!LocalSource.Unavailable(error)) throw;
                }
            }
            return ready.ToArray();
        }

        public string[] Roots(string[] drives)
        {
            switch (Scope)
            {
                case ScanScope.Folder:
                    return String.IsNullOrWhiteSpace(Target) ? new string[0] : new[] { Target };
                case ScanScope.Drive:
                    return drives.Where(d => d.Equals(Target, StringComparison.OrdinalIgnoreCase)).ToArray();
                case ScanScope.Computer:
                    return drives;
                default:
                    throw new ArgumentOutOfRangeException("Scope");
            }
        }
    }

    internal sealed class ManualScanResult
    {
        public string Scope = "";
        public DateTime Started = DateTime.Now;
        public int FileCount, Incomplete, Unresolved, Quarantined, QuarantineFailures;
        public bool QuarantineEnabled, OsvEnabled;
        public string PdfPath;
        public bool PdfFailed;
        public readonly List<string> Notes = new List<string>();
        public readonly List<Alert> Alerts = new List<Alert>();

        public void Sort()
        {
            Alerts.Sort((a,b) => {
                int order = ScanResult.Priority(a.Issue.Level).CompareTo(ScanResult.Priority(b.Issue.Level));
                if (order == 0) order = b.IsCve.CompareTo(a.IsCve);
                if (order == 0) order = StringComparer.OrdinalIgnoreCase.Compare(a.Issue.Title, b.Issue.Title);
                return order != 0 ? order : StringComparer.OrdinalIgnoreCase.Compare(a.Identity, b.Identity);
            });
        }
    }
}

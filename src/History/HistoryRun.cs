using System;

namespace DevShield
{
    internal sealed class HistoryRun
    {
        public long Id;
        public string Folder = "";
        public string Kind = "";
        public string Status = "";
        public DateTime Started = DateTime.Now;
        public int FileCount, AlertCount, PackageCount, Incomplete;
        public ScanResult Dashboard;
        public bool UsingPrevious;
    }

    internal sealed class HistoryData
    {
        public ActivityEntry[] Logs = new ActivityEntry[0];
        public ActivityEntry[] Files = new ActivityEntry[0];
        public ActivityEntry[] Alerts = new ActivityEntry[0];
        public ActivityEntry[] Packages = new ActivityEntry[0];
    }
}

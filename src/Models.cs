using System;
using System.Collections.Generic;

namespace DevShield
{
    internal sealed class Package
    {
        public readonly string Ecosystem;
        public readonly string Name;
        public readonly string Version;
        public string Key { get { return Ecosystem + "/" + Name + "@" + Version; } }

        public Package(string ecosystem, string name, string version)
        {
            Ecosystem = ecosystem;
            Name = name;
            Version = version;
        }
    }

    internal sealed class Finding
    {
        public readonly string Level;
        public readonly string Title;
        public readonly string Detail;
        public readonly string Package;
        public Finding(string level, string title, string detail, string package)
        {
            Level = level;
            Title = title;
            Detail = detail;
            Package = package ?? "";
        }
    }

    internal sealed class FileReport
    {
        public readonly List<Package> Packages = new List<Package>();
        public readonly List<string> Urls = new List<string>();
        public readonly Dictionary<string, HashSet<string>> ResolvedOwners =
            new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);
        public string Owner = "";
        public readonly List<Finding> Findings = new List<Finding>();
        public int Unresolved = 0;
        public string Warning = "";
    }
}

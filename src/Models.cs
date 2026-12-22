using System;
using System.Collections.Generic;

namespace DevShield
{
    internal enum Protection
    {
        Overview, Dependencies, Composer, Ecosystems, Typos, Scripts, Credentials, Agents,
        Git, Extensions, Docker, Install, Trust, Team
    }

    internal sealed class Package
    {
        public readonly string Ecosystem;
        public readonly string Name;
        public readonly string Version;
        public readonly string Key;

        public Package(string ecosystem, string name, string version)
        {
            Ecosystem = ecosystem;
            Name = name;
            Version = version;
            Key = ecosystem + "/" + name + "@" + version;
        }
    }

    internal sealed class Finding
    {
        public readonly string Level;
        public readonly string Title;
        public readonly string Detail;
        public readonly string Package;
        public readonly Protection Area;
        public Finding(string level, string title, string detail, string package, Protection area = Protection.Dependencies)
        {
            Area = area;
            Level = level;
            Title = title;
            Detail = detail;
            Package = package ?? "";
        }
    }

    // O índice mantém até 60 mil relatórios. Contar e percorrer uma coleção vazia não deve alocar uma lista.
    internal struct ReportEntries<T> : IEnumerable<T>
    {
        private static readonly List<T> Empty = new List<T>(0);
        private List<T> items;

        public int Count { get { return items == null ? 0 : items.Count; } }
        public T this[int index] { get { return (items ?? Empty)[index]; } }

        public void Add(T value)
        {
            if (items == null) items = new List<T>();
            items.Add(value);
        }

        public List<T>.Enumerator GetEnumerator() { return (items ?? Empty).GetEnumerator(); }
        IEnumerator<T> IEnumerable<T>.GetEnumerator() { return GetEnumerator(); }
        System.Collections.IEnumerator System.Collections.IEnumerable.GetEnumerator() { return GetEnumerator(); }
    }

    internal sealed class FileReport
    {
        public readonly DateTime ReadAt = DateTime.Now;
        public string Digest = "";
        public bool CredentialsChecked;
        // A raiz define quais manifestos pertencem ao projeto. Esta informação não vai para o cache.
        public bool? InstallInput;
        public Protection Area = Protection.Dependencies;
        public ReportEntries<string> Scripts;
        public ReportEntries<Package> Packages;
        public ReportEntries<string> Urls;
        public ReportEntries<Finding> Findings;
        public int Unresolved = 0;
        public string Warning = "";

        // A maior parte do índice é código-fonte sem dados de instalação, inclusive após restaurar o cache.
        private sealed class Installation
        {
            public string Digest = "";
            public string Owner = "";
            public List<DependencyVersion> Ranges;
            public Dictionary<string, DependencyVersion> Pins;
            public Dictionary<string, HashSet<string>> ResolvedOwners;
        }

        private Installation installation;
        private Installation EnsureInstallation()
        {
            return installation ?? (installation = new Installation());
        }

        public string InstallDigest
        {
            get { return installation == null ? "" : installation.Digest; }
            set { if (installation != null || value != "") EnsureInstallation().Digest = value; }
        }
        public string Owner
        {
            get { return installation == null ? "" : installation.Owner; }
            set { if (installation != null || value != "") EnsureInstallation().Owner = value; }
        }
        public List<DependencyVersion> Ranges
        {
            get { return installation == null ? null : installation.Ranges; }
            set { EnsureInstallation().Ranges = value; }
        }
        public Dictionary<string, DependencyVersion> Pins
        {
            get { return installation == null ? null : installation.Pins; }
            set { EnsureInstallation().Pins = value; }
        }
        public Dictionary<string, HashSet<string>> ResolvedOwners
        {
            get
            {
                var data = EnsureInstallation();
                if (data.ResolvedOwners == null)
                    data.ResolvedOwners = new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);
                return data.ResolvedOwners;
            }
        }
    }
}

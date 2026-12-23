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
        public readonly bool Deprecated;
        public readonly DateTime PublishedUtc;

        public Package(string ecosystem, string name, string version, bool deprecated = false, DateTime publishedUtc = default(DateTime))
        {
            Ecosystem = ecosystem;
            Name = name;
            Version = version;
            Key = ecosystem + "/" + name + "@" + version;
            Deprecated = deprecated;
            PublishedUtc = publishedUtc;
        }

        // Uma declaração direta pode repetir a versão do lock sem os metadados da instalação.
        internal Package Combine(Package other)
        {
            if (PublishedUtc >= other.PublishedUtc && (Deprecated || !other.Deprecated)) return this;
            if (other.PublishedUtc >= PublishedUtc && (other.Deprecated || !Deprecated)) return other;
            return new Package(Ecosystem, Name, Version, Deprecated || other.Deprecated,
                PublishedUtc > other.PublishedUtc ? PublishedUtc : other.PublishedUtc);
        }
    }

    internal sealed class Finding
    {
        public readonly string Level;
        public readonly string Title;
        public readonly string Detail;
        public readonly string Package;
        public readonly Protection Area;
        public readonly string Evidence;
        public Finding(string level, string title, string detail, string package, Protection area = Protection.Dependencies,
                       string evidence = "")
        {
            Area = area;
            Level = level;
            Title = title;
            Detail = detail;
            Package = package ?? "";
            Evidence = evidence ?? "";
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

        // Fontes sem dependências nem configurações de agente dispensam esses campos.
        private sealed class AdditionalData
        {
            public string Digest = "";
            public string Owner = "";
            public List<DependencyVersion> Ranges;
            public Dictionary<string, DependencyVersion> Pins;
            public Dictionary<string, HashSet<string>> ResolvedOwners;
            public ReportEntries<AgentConfiguration> Agents;
        }

        private AdditionalData additional;
        private AdditionalData EnsureAdditionalData()
        {
            return additional ?? (additional = new AdditionalData());
        }

        public ReportEntries<AgentConfiguration> AgentConfigurations
        {
            get { return additional == null ? default(ReportEntries<AgentConfiguration>) : additional.Agents; }
        }

        public void AddAgent(AgentConfiguration item)
        {
            EnsureAdditionalData().Agents.Add(item);
        }

        public string InstallDigest
        {
            get { return additional == null ? "" : additional.Digest; }
            set { if (additional != null || value != "") EnsureAdditionalData().Digest = value; }
        }
        public string Owner
        {
            get { return additional == null ? "" : additional.Owner; }
            set { if (additional != null || value != "") EnsureAdditionalData().Owner = value; }
        }
        public List<DependencyVersion> Ranges
        {
            get { return additional == null ? null : additional.Ranges; }
            set { EnsureAdditionalData().Ranges = value; }
        }
        public Dictionary<string, DependencyVersion> Pins
        {
            get { return additional == null ? null : additional.Pins; }
            set { EnsureAdditionalData().Pins = value; }
        }
        public Dictionary<string, HashSet<string>> ResolvedOwners
        {
            get
            {
                var data = EnsureAdditionalData();
                if (data.ResolvedOwners == null)
                    data.ResolvedOwners = new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);
                return data.ResolvedOwners;
            }
        }
    }
}

using System;
using System.Collections.Generic;

namespace DevShield
{
    // A origem é contexto para investigar. Ela nunca muda a gravidade nem exclui um arquivo da leitura.
    internal sealed class AlertBrowser
    {
        internal static readonly string[] Origins = { "", "Projeto", "Cache", "Biblioteca", "Teste", "Exemplo" };
        private static readonly string[] Caches = {
            @"\go\pkg\mod\", @"\pkg\mod\cache\", @"\.npm\", @"\.nuget\packages\", @"\.cache\pip\",
            @"\.cargo\registry\", @"\.gradle\caches\", @"\.m2\repository\", @"\npm-cache\", @"\pip\cache\"
        };
        private static readonly string[] Libraries = {
            @"\node_modules\", @"\vendor\", @"\.venv\", @"\site-packages\", @"\bower_components\"
        };
        private static readonly string[] Tests = { @"\test\", @"\tests\", @"\__tests__\", @"\fixtures\", @"\spec\" };
        private static readonly string[] Examples = { @"\example\", @"\examples\", @"\sample\", @"\samples\", @"\demo\" };
        private ScanResult indexed;
        private readonly HashSet<string> projects = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        internal string Text = "", Source = "", Group = "";
        internal bool ByProject, OnlyNew;
        internal Predicate<Alert> IsNew { get; set; }

        internal static string Origin(string relativePath)
        {
            string path = "\\" + relativePath.Replace('/', '\\');
            if (ContainsAny(path, Caches)) return "Cache";
            if (ContainsAny(path, Libraries)) return "Biblioteca";
            if (ContainsAny(path, Tests)) return "Teste";
            if (ContainsAny(path, Examples)) return "Exemplo";
            return "Projeto";
        }

        private static bool ContainsAny(string path, string[] segments)
        {
            foreach (var part in segments)
                if (Contains(path, part)) return true;
            return false;
        }

        private static bool Contains(string value, string text)
        {
            return value != null && value.IndexOf(text, StringComparison.OrdinalIgnoreCase) >= 0;
        }

        internal bool Active { get { return Text.Length > 0 || Source.Length > 0 || Group.Length > 0 || OnlyNew; } }

        internal void Reset()
        {
            Text = Source = Group = "";
            OnlyNew = false;
        }

        internal void ResetIndex()
        {
            projects.Clear();
            indexed = null;
        }

        private void MarkProject(string relative)
        {
            relative = relative.Replace('/', '\\');
            if (relative.Equals(@".git\config", StringComparison.OrdinalIgnoreCase) ||
                relative.EndsWith(@"\.git\config", StringComparison.OrdinalIgnoreCase))
                projects.Add(Parent(Parent(relative)));
            else if (FileAnalyzer.IsInstallInput(relative))
                projects.Add(Parent(relative));
        }

        private static string Parent(string relative)
        {
            int end = relative.LastIndexOf('\\');
            return end < 0 ? "" : relative.Substring(0, end);
        }

        internal string Project(ScanResult result, string relative)
        {
            if (indexed != result)
            {
                ResetIndex();
                foreach (var path in result.ProjectMarkers) MarkProject(path);
                foreach (var path in result.Fingerprints.Keys) MarkProject(path);
                foreach (var alert in result.Alerts) MarkProject(alert.RelativePath);
                indexed = result;
            }
            string pathName = relative.Replace('/', '\\');
            string parent = Parent(pathName);
            while (!String.IsNullOrEmpty(parent))
            {
                if (projects.Contains(parent)) return parent;
                parent = Parent(parent);
            }
            int split = pathName.IndexOf('\\');
            return projects.Contains("") || split < 1 ? "Raiz monitorada" : pathName.Substring(0, split);
        }

        private string Key(ScanResult scan, Alert alert, bool project)
        {
            if (project) return Project(scan, alert.RelativePath);
            var issue = alert.Issue;
            string id = issue.Title;
            int suffix = id.IndexOf(" · ", StringComparison.Ordinal);
            if (alert.IsCve && suffix > 0) id = id.Substring(0, suffix);
            return String.IsNullOrEmpty(issue.Package) ? id : id + "  ·  " + issue.Package;
        }

        internal Dictionary<string,int> Groups(ScanResult scan, IEnumerable<Alert> alerts, bool project)
        {
            var groups = new Dictionary<string,int>(project ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);
            foreach (var alert in alerts)
            {
                var key = Key(scan, alert, project);
                int count;
                groups.TryGetValue(key, out count);
                groups[key] = count + 1;
            }
            return groups;
        }

        internal bool Matches(ScanResult scan, Alert alert)
        {
            if (OnlyNew && (IsNew == null || !IsNew(alert))) return false;
            if (Source.Length > 0 && Source != Origin(alert.RelativePath)) return false;
            if (Group.Length > 0 && !String.Equals(Group, Key(scan, alert, ByProject),
                ByProject ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal)) return false;
            return Text.Length == 0 || Contains(alert.RelativePath, Text) || Contains(alert.Issue.Title, Text) ||
                Contains(alert.Issue.Package, Text) || Contains(alert.Issue.Detail, Text) || Contains(Project(scan, alert.RelativePath), Text);
        }
    }
}

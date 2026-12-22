using System;
using System.Collections.Generic;
using System.Text.RegularExpressions;
using JsonMap = System.Collections.Generic.Dictionary<string, object>;

namespace DevShield
{
    // Uma versão só é recomendada quando corrige a faixa instalada e não consta em outra faixa afetada.
    internal sealed class AdvisoryRanges
    {
        private const string Number = @"(?:0|[1-9][0-9]{0,8})";
        private const string Release = @"v?" + Number + @"(?:\." + Number + @"){0,3}";
        private static readonly Regex Numeric = new Regex(@"\A" + Release + @"\z");
        private static readonly Regex GitHubBounds = new Regex(
            @"\A(>=?|<=?|==?)?\s*(" + Release + @")(?:(?:\s*,\s*|\s+)(>=?|<=?)\s*(" + Release + @"))?\z");
        private static readonly Regex PySeparators = new Regex(@"[-_.]+");
        private readonly Package package;
        private readonly Version installed;
        private readonly List<Interval> ranges = new List<Interval>();
        private readonly HashSet<Version> affected = new HashSet<Version>();
        private bool ambiguous;

        private sealed class Interval
        {
            public Version Start, End;
            public bool ExcludeStart, IncludeEnd;
            public string Fixed;

            public bool Contains(Version version)
            {
                if (Start != null && (version < Start || (version == Start && ExcludeStart))) return false;
                return End == null || version < End || (version == End && IncludeEnd);
            }

            public bool Bound(string op, Version value)
            {
                switch (op)
                {
                    case ">": case ">=":
                        if (Start != null) return false;
                        Start = value;
                        ExcludeStart = op == ">";
                        return true;
                    case "<": case "<=":
                        if (End != null) return false;
                        End = value;
                        IncludeEnd = op == "<=";
                        return true;
                    default:
                        Start = End = value;
                        IncludeEnd = true;
                        return true;
                }
            }
        }

        public AdvisoryRanges(Package package)
        {
            this.package = package;
            installed = Parse(package.Version);
        }

        public bool Matches(JsonMap record)
        {
            string ecosystem = AdvisoryParser.Text(record, "ecosystem");
            string name = AdvisoryParser.Text(record, "name");
            if (String.IsNullOrEmpty(ecosystem) || String.IsNullOrEmpty(name)) return false;
            switch (ecosystem.ToLowerInvariant())
            {
                case "pip": case "pypi":
                    return package.Ecosystem == "PyPI" && String.Equals(PySeparators.Replace(name, "-"),
                        PySeparators.Replace(package.Name, "-"), StringComparison.OrdinalIgnoreCase);
                case "composer": ecosystem = "Packagist"; break;
                case "rust": ecosystem = "crates.io"; break;
            }
            if (!String.Equals(ecosystem, package.Ecosystem, StringComparison.OrdinalIgnoreCase)) return false;
            return package.Ecosystem == "NuGet" || package.Ecosystem == "Packagist"
                ? String.Equals(name, package.Name, StringComparison.OrdinalIgnoreCase) : name == package.Name;
        }

        public void GitHub(string range, string patch)
        {
            if (String.IsNullOrEmpty(range) || range.Length > 256) { ambiguous = true; return; }
            var match = GitHubBounds.Match(range.Trim());
            var interval = new Interval { Fixed = patch };
            if (!match.Success || !interval.Bound(match.Groups[1].Value, Parse(match.Groups[2].Value)) ||
                (match.Groups[3].Success && !interval.Bound(match.Groups[3].Value, Parse(match.Groups[4].Value))))
            {
                ambiguous = true;
                return;
            }
            ranges.Add(interval);
        }

        public void Osv(JsonMap entry)
        {
            foreach (var item in AdvisoryParser.Items(entry, "versions"))
            {
                var version = Parse(item as string);
                if (version != null) affected.Add(version);
            }
            foreach (var range in AdvisoryParser.Rows(entry, "ranges"))
            {
                string type = AdvisoryParser.Text(range, "type");
                if (type == "GIT") continue;
                if ((type != "ECOSYSTEM" && type != "SEMVER") || !Events(range)) ambiguous = true;
            }
        }

        private bool Events(JsonMap range)
        {
            Interval current = null;
            Version previous = null;
            foreach (var change in AdvisoryParser.Rows(range, "events"))
            {
                if (change.Count != 1) return false;
                if (AdvisoryParser.Text(change, "limit") == "*") continue;
                string start = AdvisoryParser.Text(change, "introduced");
                string patch = AdvisoryParser.Text(change, "fixed");
                var version = Parse(start ?? patch ?? AdvisoryParser.Text(change, "last_affected"));
                if (version == null || (previous != null && version <= previous)) return false;
                previous = version;
                if (start != null)
                {
                    if (current != null) return false;
                    current = new Interval { Start = version };
                    ranges.Add(current);
                }
                else
                {
                    if (current == null) return false;
                    current.End = version;
                    current.Fixed = patch;
                    current.IncludeEnd = patch == null;
                    current = null;
                }
            }
            return previous != null;
        }

        public string Fix()
        {
            if (ambiguous || installed == null) return "";
            string result = null;
            foreach (var range in ranges)
            {
                if (!range.Contains(installed)) continue;
                if (String.IsNullOrEmpty(range.Fixed) || (result != null && result != range.Fixed)) return "";
                result = range.Fixed;
            }
            var fix = Parse(result);
            if (fix == null || fix <= installed || affected.Contains(fix)) return "";
            // Fora das comparações de limites, um componente parcial não identifica uma versão SemVer exata.
            if ((package.Ecosystem == "npm" || package.Ecosystem == "Go" || package.Ecosystem == "crates.io") &&
                result.Split('.').Length != 3) return "";
            foreach (var range in ranges) if (range.Contains(fix)) return "";
            return result;
        }

        private static Version Parse(string value)
        {
            if (String.IsNullOrEmpty(value) || value.Length > 40 || !Numeric.IsMatch(value)) return null;
            string[] parts = value.TrimStart('v').Split('.');
            var numbers = new int[4];
            for (int i = 0; i < parts.Length; i++) numbers[i] = Int32.Parse(parts[i], System.Globalization.CultureInfo.InvariantCulture);
            return new Version(numbers[0], numbers[1], numbers[2], numbers[3]);
        }
    }
}

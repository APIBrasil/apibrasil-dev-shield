using System;
using System.Collections.Generic;
using System.IO;
using System.Text.RegularExpressions;

namespace DevShield
{
    internal sealed class DependencyVersion
    {
        public string Name;
        public string Constraint;
        public string Version;
        public bool Development;
    }

    // Só o lock vizinho pode confirmar uma faixa. O índice permanece válido se o lock for removido.
    internal static class LockedDeclarations
    {
        private const string Number = "(?:0|[1-9][0-9]{0,8})";
        private static readonly Regex SimpleRange = FileScan.Pattern(
            @"\A(?:\*|[~^]?" + Number + @"(?:\." + Number + @"){0,2}|" + Number + @"(?:\." + Number + @")?\.[x*])\z");
        private static readonly Regex Stable = FileScan.Pattern(@"\A" + Number + @"\." + Number + @"\." + Number + @"\z");

        public static void Declare(FileReport report, string name, string constraint, bool development = false)
        {
            if (String.IsNullOrEmpty(constraint) || constraint.Length > 32 || !SimpleRange.IsMatch(constraint))
                return;
            if (report.Ranges == null) report.Ranges = new List<DependencyVersion>();
            report.Ranges.Add(new DependencyVersion { Name = name, Constraint = constraint, Development = development });
        }

        public static void Record(FileReport report, Package package, string constraint = null, bool development = false)
        {
            if (package == null) return;
            if (report.Pins == null) report.Pins = new Dictionary<string, DependencyVersion>(StringComparer.Ordinal);
            // Duas versões para a mesma posição deixam a resolução ambígua.
            if (report.Pins.ContainsKey(package.Name) ||
                (constraint != null && (constraint.Length > 32 || !SimpleRange.IsMatch(constraint))))
            {
                report.Pins[package.Name] = null;
                return;
            }
            report.Pins.Add(package.Name, new DependencyVersion {
                Name = package.Name, Constraint = constraint, Version = package.Version, Development = development
            });
        }

        public static int Unresolved(string fullPath, FileReport report, Dictionary<string, FileReport> files)
        {
            int pending = report.Unresolved;
            if (pending == 0 || report.Ranges == null || report.Warning.Length != 0) return pending;
            string name = Path.GetFileName(fullPath);
            bool composer = name.Equals("composer.json", StringComparison.OrdinalIgnoreCase);
            if (!composer && !name.Equals("package.json", StringComparison.OrdinalIgnoreCase)) return pending;
            string folder = Path.GetDirectoryName(fullPath) ?? "";
            FileReport locked;
            if (composer || !files.TryGetValue(Path.Combine(folder, "npm-shrinkwrap.json"), out locked))
                files.TryGetValue(Path.Combine(folder, composer ? "composer.lock" : "package-lock.json"), out locked);
            if (locked == null || locked.Warning.Length != 0 || locked.Pins == null) return pending;
            foreach (var request in report.Ranges)
            {
                DependencyVersion pin;
                if (!locked.Pins.TryGetValue(request.Name, out pin) || pin == null) continue;
                if (pin.Development && !request.Development) continue;
                if (pin.Constraint != null && pin.Constraint != request.Constraint) continue;
                if (Matches(request.Constraint, pin.Version, composer)) pending--;
            }
            return pending;
        }

        private static bool Matches(string range, string exact, bool composer)
        {
            if (!Stable.IsMatch(exact)) return false;
            if (range == "*") return true;
            bool wildcard = range.EndsWith(".*", StringComparison.Ordinal) ||
                (!composer && range.EndsWith(".x", StringComparison.OrdinalIgnoreCase));
            string numbers = wildcard ? range.Substring(0, range.Length - 2) : range.TrimStart('~', '^');
            int components = numbers.Split('.').Length;
            if (components < 3) numbers += components == 1 ? ".0.0" : ".0";
            Version minimum;
            if (!Version.TryParse(numbers, out minimum)) return false;
            var locked = new Version(exact);
            if (locked < minimum || locked.Major != minimum.Major) return false;
            if (range[0] == '^')
            {
                if (minimum.Major != 0 || components == 1) return true;
                if (locked.Minor != minimum.Minor) return false;
                return minimum.Minor != 0 || components == 2 || locked.Build == minimum.Build;
            }
            // O Composer aceita 1.3.0 para ~1.2. O npm limita a mesma declaração à série 1.2.
            if (range[0] == '~')
                return components == 1 || (composer && components == 2) || locked.Minor == minimum.Minor;
            return (wildcard || !composer) && (components == 1 || locked.Minor == minimum.Minor);
        }
    }
}

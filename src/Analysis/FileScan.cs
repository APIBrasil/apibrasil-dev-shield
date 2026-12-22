using System;
using System.Collections.Generic;
using System.Text.RegularExpressions;

namespace DevShield
{
    // A mesma instalação pode aparecer em várias subárvores do lockfile.
    internal sealed class FileScan
    {
        private const int RuleTimeoutMs = 300;
        private static readonly Regex Url = Pattern(@"https?://[^\s'""<>\\|\x60]+");
        private readonly HashSet<string> keys = new HashSet<string>(StringComparer.Ordinal);
        private readonly HashSet<string> urls = new HashSet<string>(StringComparer.Ordinal);
        public readonly FileReport Report = new FileReport();

        internal static Regex Pattern(string expression)
        {
            return new Regex(expression, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
                TimeSpan.FromMilliseconds(RuleTimeoutMs));
        }

        public void Add(Package package)
        {
            if (package == null) Report.Unresolved++;
            else if (keys.Add(package.Key)) Report.Packages.Add(package);
        }

        public void ExtractUrls(string text)
        {
            if (text.IndexOf("://", StringComparison.Ordinal) < 0) return;
            foreach (Match match in Url.Matches(text))
            {
                string raw = match.Value;
                if (!raw.Contains("(")) raw = raw.TrimEnd(')');
                Uri parsed;
                if (Uri.TryCreate(raw, UriKind.Absolute, out parsed) && urls.Add(raw))
                    Report.Urls.Add(raw);
            }
        }
    }
}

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
        private HashSet<string> keys;
        private HashSet<string> urls;
        public readonly FileReport Report = new FileReport();
        public string CredentialEvidence;

        internal static Regex Pattern(string expression, RegexOptions options = RegexOptions.None)
        {
            return new Regex(expression, options | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
                TimeSpan.FromMilliseconds(RuleTimeoutMs));
        }

        public void Add(Package package)
        {
            if (package == null) { Report.Unresolved++; return; }
            if (keys == null) keys = new HashSet<string>(StringComparer.Ordinal);
            if (keys.Add(package.Key)) Report.Packages.Add(package);
        }

        public void ExtractUrls(string text, bool jsonValue = false)
        {
            if (text.IndexOf("://", StringComparison.Ordinal) < 0) return;
            if (urls == null) urls = new HashSet<string>(StringComparer.Ordinal);
            if (jsonValue && FeedList.IsLiteral(text))
            {
                if (urls.Add(text)) Report.Urls.Add(text);
                return;
            }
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

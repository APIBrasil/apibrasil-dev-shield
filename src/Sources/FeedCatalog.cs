using System;
using System.IO;

namespace DevShield
{
    [Flags]
    internal enum FeedSource
    {
        None = 0, URLhaus = 1, Phishunt = 2, TweetFeed = 4,
        PhishingDatabase = 8, DatadogNpm = 16, DatadogPyPI = 32
    }

    internal static class FeedCatalog
    {
        public static readonly FeedSource[] All = {
            FeedSource.URLhaus, FeedSource.Phishunt, FeedSource.TweetFeed,
            FeedSource.PhishingDatabase, FeedSource.DatadogNpm, FeedSource.DatadogPyPI
        };

        private const string Datadog = "https://raw.githubusercontent.com/DataDog/malicious-software-packages-dataset/main/samples/";

        public static string Ecosystem(this FeedSource source)
        {
            if (source == FeedSource.DatadogNpm) return "npm";
            if (source == FeedSource.DatadogPyPI) return "PyPI";
            return null;
        }

        public static string Label(this FeedSource source)
        {
            if (source.Ecosystem() != null) return "Datadog " + source.Ecosystem();
            return source.ToString().Replace("PhishingDatabase", "Phishing.Database");
        }

        public static string Unit(this FeedSource source, int count)
        {
            if (source.Ecosystem() != null) return count == 1 ? "pacote" : "pacotes";
            return count == 1 ? "URL" : "URLs";
        }

        // Só o endpoint autenticado pode incorporar dados que vieram das preferências.
        public static string Endpoint(FeedSource source, string authKey)
        {
            switch (source)
            {
                case FeedSource.URLhaus:
                    if (!UrlhausList.IsValidKey(authKey)) throw new InvalidDataException("Confira a chave do URLhaus.");
                    return "https://urlhaus-api.abuse.ch/v2/files/exports/" + authKey + "/recent.csv";
                case FeedSource.Phishunt:
                    return "https://phishunt.io/feed.txt";
                case FeedSource.TweetFeed:
                    return "https://api.tweetfeed.live/v1/blocklist/urls.txt";
                case FeedSource.PhishingDatabase:
                    return "https://phish.co.za/latest/phishing-links-ACTIVE.txt";
                case FeedSource.DatadogNpm:
                    return Datadog + "npm/manifest.json";
                case FeedSource.DatadogPyPI:
                    return Datadog + "pypi/manifest.json";
                default:
                    throw new ArgumentOutOfRangeException("source");
            }
        }
    }
}

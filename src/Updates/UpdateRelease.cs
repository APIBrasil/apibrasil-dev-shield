using System;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Threading;

namespace DevShield
{
    internal sealed class UpdateRelease
    {
        internal const string ManifestName = "DevShield-update.p7m";
        internal const int MaxPackage = 32 * 1024 * 1024;
        private const string Releases = "https://github.com/APIBrasil/apibrasil-dev-shield/releases/";
        private readonly HttpClient http;

        internal UpdateRelease(HttpClient http) { this.http = http; }

        internal static Version Latest(string location)
        {
            const string prefix = Releases + "tag/v";
            if (location == null || !location.StartsWith(prefix, StringComparison.Ordinal))
                throw new InvalidDataException();
            return UpdateManifest.ParseVersion(location.Substring(prefix.Length));
        }

        // A API anônima tem cota compartilhada por IP. O link público fornece a tag sem exigir token.
        private Version PublishedVersion(CancellationToken token)
        {
            using (var request = Request(new Uri(Releases + "latest")))
            using (var response = http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, token).GetAwaiter().GetResult())
            {
                if (response.StatusCode != HttpStatusCode.Found || response.Headers.Location == null)
                    throw new InvalidDataException();
                return Latest(response.Headers.Location.OriginalString);
            }
        }

        internal UpdatePackage Fetch(Version current, bool installer, CancellationToken token)
        {
            Version latest = PublishedVersion(token);
            if (latest <= current) return null;
            var root = new Uri(Releases + "download/v" + latest + "/");
            byte[] signed = Download(new Uri(root, ManifestName), UpdateManifest.MaxBytes, token);
            var manifest = UpdateManifest.Read(signed);
            if (manifest.Version != latest) throw new InvalidDataException();
            string name = installer ? "APIBrasil-Dev-Shield-" + latest + ".msi" : "DevShield.exe";
            byte[] content = Download(new Uri(root, name), MaxPackage, token);
            manifest.Validate(content, installer);
            return new UpdatePackage(signed, content, installer);
        }

        private static HttpRequestMessage Request(Uri url)
        {
            var request = new HttpRequestMessage(HttpMethod.Get, url);
            request.Headers.UserAgent.ParseAdd("APIBrasil-DevShield");
            return request;
        }

        // Os downloads da release redirecionam uma vez para o CDN do GitHub.
        private byte[] Download(Uri url, int limit, CancellationToken token)
        {
            using (var result = new MemoryStream())
            using (var request = Request(url))
            using (var response = http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, token).GetAwaiter().GetResult())
            {
                var next = response.Headers.Location;
                if (response.StatusCode == HttpStatusCode.Found && url.Host == "github.com" && next != null &&
                    next.IsAbsoluteUri && next.Scheme == Uri.UriSchemeHttps && next.IsDefaultPort &&
                    next.UserInfo.Length == 0 && next.Host == "release-assets.githubusercontent.com")
                {
                    using (var redirected = Request(next)) SourceHttp.Fetch(http, redirected, result, limit, token);
                }
                else SourceHttp.CopyResponse(response, result, limit, token);
                return result.ToArray();
            }
        }
    }

    internal sealed class UpdatePackage
    {
        internal readonly byte[] Signed, Content;
        internal readonly bool Installer;

        internal UpdatePackage(byte[] signed, byte[] content, bool installer)
        {
            Signed = signed;
            Content = content;
            Installer = installer;
        }
    }
}

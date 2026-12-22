using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;

namespace DevShield
{
    internal sealed class UpdateRelease
    {
        internal const string ManifestName = "DevShield-update.p7m";
        internal const int MaxPackage = 32 * 1024 * 1024;
        private const int MaxMetadata = 1024 * 1024;
        private const string Repo = "APIBrasil/apibrasil-dev-shield";
        private readonly HttpClient http;

        internal UpdateRelease(HttpClient http) { this.http = http; }

        internal static Version Latest(string json)
        {
            var data = new JavaScriptSerializer { MaxJsonLength = MaxMetadata, RecursionLimit = 20 }
                .DeserializeObject(json) as Dictionary<string,object>;
            object draft, preview, tag;
            if (data == null || !data.TryGetValue("draft", out draft) || !false.Equals(draft) ||
                !data.TryGetValue("prerelease", out preview) || !false.Equals(preview) ||
                !data.TryGetValue("tag_name", out tag) || !(tag is string) || !((string)tag).StartsWith("v", StringComparison.Ordinal))
                throw new InvalidDataException();
            return UpdateManifest.ParseVersion(((string)tag).Substring(1));
        }

        internal UpdatePackage Fetch(Version current, bool installer, CancellationToken token)
        {
            var metadata = Download(new Uri("https://api.github.com/repos/" + Repo + "/releases/latest"), MaxMetadata, token);
            Version latest = Latest(Encoding.UTF8.GetString(metadata));
            if (latest <= current) return null;
            var root = new Uri("https://github.com/" + Repo + "/releases/download/v" + latest + "/");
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

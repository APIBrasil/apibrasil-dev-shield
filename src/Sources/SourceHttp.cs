using System;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Threading;

namespace DevShield
{
    // Impede que redirecionamentos encaminhem a chave ou os dados de pacotes a outro servidor.
    internal static class SourceHttp
    {
        private const int BufferSize = 81920;
        public static readonly HttpClient Client = new HttpClient(new HttpClientHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false
        });

        public static void Fetch(HttpClient client, HttpRequestMessage request, Stream destination,
                                 int maxBytes, CancellationToken token, Action<HttpResponseMessage> onHeaders = null)
        {
            using (var response = client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, token)
                                        .GetAwaiter().GetResult())
            {
                if (onHeaders != null) onHeaders(response);
                CopyResponse(response, destination, maxBytes, token);
            }
        }

        internal static void CopyResponse(HttpResponseMessage response, Stream destination, int maxBytes,
                                          CancellationToken token)
        {
            if (response.StatusCode != HttpStatusCode.OK || response.Content == null)
                throw new InvalidDataException();
            long? size = response.Content.Headers.ContentLength;
            if (size > maxBytes) throw new InvalidDataException();
            using (var source = response.Content.ReadAsStreamAsync().GetAwaiter().GetResult())
            using (token.Register(source.Dispose))
            {
                byte[] buffer = new byte[BufferSize];
                int read;
                while ((read = source.Read(buffer, 0, buffer.Length)) != 0)
                {
                    token.ThrowIfCancellationRequested();
                    if (destination.Length + read > maxBytes) throw new InvalidDataException();
                    destination.Write(buffer, 0, read);
                }
                if (size.HasValue && destination.Length != size.Value) throw new InvalidDataException();
                token.ThrowIfCancellationRequested();
            }
        }
    }
}

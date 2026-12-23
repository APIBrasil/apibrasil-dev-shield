using System;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace DevShield
{
    // O decodificador nativo aceita um certificado X.509, sem tentar importar um PFX disfarçado.
    internal static class CertificateSignals
    {
        private const uint X509AsnEncoding = 1;
        private const int ReviewDays = 30, MaxCertificates = 128;
        private const string Begin = "-----BEGIN CERTIFICATE-----";
        private const string End = "-----END CERTIFICATE-----";
        private const string Unreadable = "Não foi possível ler a validade de todos os certificados públicos.";

        internal static bool IsCertificate(string path)
        {
            return path.EndsWith(".pem", StringComparison.OrdinalIgnoreCase) ||
                path.EndsWith(".cer", StringComparison.OrdinalIgnoreCase) ||
                path.EndsWith(".crt", StringComparison.OrdinalIgnoreCase) ||
                path.EndsWith(".der", StringComparison.OrdinalIgnoreCase);
        }

        internal static bool IsContainer(string path)
        {
            return path.EndsWith(".p12", StringComparison.OrdinalIgnoreCase) ||
                path.EndsWith(".pfx", StringComparison.OrdinalIgnoreCase);
        }

        // O indexador já validou a origem do stream e o limite de tamanho. Nunca reabrir o caminho.
        internal static string ReadText(string path, Stream stream, int length)
        {
            if (IsContainer(path) || length == 0) return "";
            var bytes = new byte[length];
            try
            {
                int offset = 0;
                while (offset < length)
                {
                    int read = stream.Read(bytes, offset, length - offset);
                    if (read == 0) throw new EndOfStreamException();
                    offset += read;
                }
                if (bytes[0] == 0x30)
                    return Begin + "\n" + Convert.ToBase64String(bytes) + "\n" + End;
                using (var reader = new StreamReader(new MemoryStream(bytes), Encoding.UTF8, true))
                    return reader.ReadToEnd();
            }
            finally { Array.Clear(bytes, 0, bytes.Length); }
        }

        internal static void ReportContainer(FileScan scan)
        {
            scan.Report.Findings.Add(new Finding("Revisar", "Possível contêiner de certificado privado",
                "A extensão indica um arquivo PKCS#12. O conteúdo não foi aberto. Confira se há material privado " +
                "e mantenha-o fora do repositório.", "", Protection.Credentials, scan.CredentialEvidence));
        }

        internal static void Read(string name, string text, FileScan scan)
        {
            int cursor = 0, count = 0;
            var now = DateTime.UtcNow;
            int start;
            while ((start = text.IndexOf(Begin, cursor, StringComparison.Ordinal)) >= 0)
            {
                int end = text.IndexOf(End, start + Begin.Length, StringComparison.Ordinal);
                if (end < 0 || ++count > MaxCertificates) { scan.Report.Warning = Unreadable; return; }
                cursor = end + End.Length;
                try
                {
                    byte[] data = Convert.FromBase64String(text.Substring(start + Begin.Length, end - start - Begin.Length));
                    Inspect(data, now, count, scan);
                }
                catch (FormatException) { scan.Report.Warning = Unreadable; }
                catch (CryptographicException) { scan.Report.Warning = Unreadable; }
            }
            // Um PEM pode conter apenas uma chave, sem certificado.
            if (count == 0 && !name.EndsWith(".pem", StringComparison.OrdinalIgnoreCase))
                scan.Report.Warning = Unreadable;
        }

        private static void Inspect(byte[] data, DateTime now, int number, FileScan scan)
        {
            IntPtr context = CertCreateCertificateContext(X509AsnEncoding, data, data.Length);
            if (context == IntPtr.Zero) { scan.Report.Warning = Unreadable; return; }
            try
            {
                using (var cert = new X509Certificate2(context))
                {
                    DateTime from = cert.NotBefore.ToUniversalTime(), until = cert.NotAfter.ToUniversalTime();
                    string title = now < from ? "Certificado público ainda não vigente" :
                        now > until ? "Certificado público vencido" :
                        now.AddDays(ReviewDays) >= until ? "Certificado público próximo do vencimento" : null;
                    if (title == null) return;
                    string when = (now < from ? from : until).ToString("dd/MM/yyyy HH:mm", CultureInfo.InvariantCulture);
                    string detail = "Certificado " + number + ". " + (now < from ? "Início da validade em " : "Fim da validade em ") +
                        when + " UTC. Confira a vigência antes de usar o certificado. A cadeia de confiança não foi verificada.";
                    using (var sha = SHA256.Create())
                        scan.Report.Findings.Add(new Finding("Revisar", title, detail, "", Protection.Credentials,
                            FileAnalyzer.HexDigest(sha.ComputeHash(data))));
                }
            }
            finally { CertFreeCertificateContext(context); }
        }

        [DllImport("crypt32.dll")]
        private static extern IntPtr CertCreateCertificateContext(uint encoding, byte[] data, int length);

        [DllImport("crypt32.dll")]
        private static extern bool CertFreeCertificateContext(IntPtr context);
    }
}

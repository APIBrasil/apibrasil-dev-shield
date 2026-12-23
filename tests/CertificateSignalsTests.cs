using System;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace DevShield
{
    // Somente a parte pública dos certificados sintéticos é entregue ao analisador.
    internal static class CertificateSignalsTests
    {
        public static void Run()
        {
            using (var key = RSA.Create())
            {
                key.KeySize = 2048;
                var request = new CertificateRequest("CN=oculto.invalid", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                var expired = Certificate(request, -300, -1);
                var valid = Certificate(request, -10, 90);
                var soon = Certificate(request, -2, 10);
                var future = Certificate(request, 1, 10);
                foreach (string path in new[] { "server.crt", "public.CER", "chain.pem", "cert.der" })
                {
                    Check.True(FileAnalyzer.Supports(path), "Incluir certificados públicos do projeto");
                    var report = FileAnalyzer.Analyze(path, valid + expired + future + soon);
                    Check.True(report.Findings.Count == 3 && report.Findings.Any(f => f.Title.Contains("vencido")) &&
                        report.Findings.Any(f => f.Title.Contains("ainda não")) &&
                        report.Findings.Any(f => f.Title.Contains("próximo")), "Conferir a validade de cada certificado da cadeia");
                    Check.True(report.Findings.All(f => f.Area == Protection.Credentials &&
                        !f.Detail.Contains("oculto") && !f.Detail.Contains("BEGIN") && f.Evidence.Length != 0),
                        "Não divulgar o titular nem o conteúdo do certificado");
                }
                Check.Equal(0, FileAnalyzer.Analyze("server.pem", valid).Findings.Count,
                    "Um certificado público válido não é uma chave exposta");
                Check.True(FileAnalyzer.Analyze("bundle.pem", valid + "-----BEGIN " + "PRIVATE KEY-----\n")
                    .Findings.Any(f => f.Level == "Alto" && f.Detail.Contains("Linha 4.")),
                    "Reconhecer material privado junto do certificado");
                foreach (var malformed in new[] { "incompleto", "-----BEGIN CERTIFICATE-----\n####\n-----END CERTIFICATE-----" })
                    Check.True(FileAnalyzer.Analyze("invalid.crt", malformed).Warning.Length != 0,
                        "Dados ilegíveis não podem confirmar a validade do certificado");
            }
        }

        private static string Certificate(CertificateRequest request, int start, int end)
        {
            var now = DateTimeOffset.UtcNow;
            using (var cert = request.CreateSelfSigned(now.AddDays(start), now.AddDays(end)))
                return "-----BEGIN CERTIFICATE-----\n" + Convert.ToBase64String(cert.RawData) + "\n-----END CERTIFICATE-----\n";
        }
    }
}

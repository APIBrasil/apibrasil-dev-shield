using System;
using System.Globalization;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace DevShield
{
    internal static class ScanPdfTests
    {
        public static void Run()
        {
            var root = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "shield-pdf-" + Guid.NewGuid()));
            try
            {
                ShowsCoverageAndPrioritizesCvesWithinSeverity(Path.Combine(root.FullName, "varredura.pdf"));
                KeepsUntrustedDataOutOfPdfCommands(Path.Combine(root.FullName, "dados.pdf"));
                ReferencesEveryPage(Path.Combine(root.FullName, "longo.pdf"));
                PublishesOnlyNewCompleteReports(root.FullName);
            }
            finally { root.Delete(true); }
        }

        private static string Save(string path, ManualScanResult result)
        {
            ScanPdf.Save(path, result, CancellationToken.None);
            return Encoding.GetEncoding(1252).GetString(File.ReadAllBytes(path));
        }

        private static void ShowsCoverageAndPrioritizesCvesWithinSeverity(string path)
        {
            var result = new ManualScanResult { Started = new DateTime(2026, 10, 20, 13, 35, 0), Scope = "Partição D",
                FileCount = 421, Incomplete = 7, QuarantineEnabled = true, Quarantined = 3, QuarantineFailures = 2,
                OsvEnabled = true };
            result.Notes.Add("Cobertura parcial do catálogo");
            result.Alerts.Add(new Alert("app.js", new Finding("Revisar", "Confira o script", "Leia antes de instalar.", "")));
            result.Alerts.Add(new Alert("app.js", new Finding("Alto", "CVE-2025-1234", "OSV · CVSS 7,9", "")));
            result.Alerts.Add(new Alert("app.js", new Finding("Crítico", "Arquivo suspeito", "Verifique a origem.", "")));
            result.Alerts.Add(new Alert(@"D\módulo\package.json",
                new Finding("Crítico", "CVE-2025-5678", "OSV · Corrigida em 3.2.0.", "npm/lib@3.1.0")));
            string pdf = Save(path, result);
            Check.True(pdf.Contains("Partição D") && pdf.Contains("20/10/2026") && pdf.Contains("421") &&
                pdf.Contains("Cobertura parcial do catálogo") && pdf.Contains("7 pendências"), "Resumo e cobertura");
            Check.True(pdf.Contains("3 em quarentena") && pdf.Contains("2 falhas"), "Distinguir isolamentos de falhas");
            Check.True(pdf.Contains(@"D\\módulo\\package.json") && pdf.Contains("npm/lib@3.1.0") &&
                pdf.Contains("Corrigida em 3.2.0."), "Manter caminho relativo, pacote e orientação de correção");
            int position = -1;
            foreach (string value in new[] { "CVE-2025-5678", "Arquivo suspeito", "CVE-2025-1234", "Confira o script" })
            {
                int next = pdf.IndexOf(value, StringComparison.Ordinal);
                Check.True(next > position, "Listar por gravidade e depois por CVE");
                position = next;
            }
        }

        private static void KeepsUntrustedDataOutOfPdfCommands(string path)
        {
            var result = new ManualScanResult { Scope = @"C:\privado\dados" };
            result.Notes.Add(@"Não foi possível ler C:\pessoal\pasta");
            result.Alerts.Add(new Alert(@"\\servidor\arquivo",
                new Finding("Alto", "senha=sigilosa", "https://site.invalid", "token=confidencial")));
            result.Alerts.Add(new Alert(@"teste\(v1).js",
                new Finding("Revisar", "fim) Tj ET (teste", "Bearer oculto", ""), "evidência interna"));
            string pdf = Save(path, result);
            foreach (string value in new[] { "privado", "pessoal", "servidor", "sigilosa", "site.invalid",
                "confidencial", "oculto", "evidência interna", "fim) Tj ET" })
                Check.True(!pdf.Contains(value), "Omitir dados sensíveis e impedir injeção no PDF");
            Check.True(pdf.Contains(@"teste\\\(v1\).js") && pdf.Contains(@"fim\) Tj ET \(teste"),
                "Parênteses e barras devem continuar pesquisáveis");
        }

        // Se o índice usar posições de caracteres ou ignorar uma página, leitores podem perder os últimos alertas.
        private static void ReferencesEveryPage(string path)
        {
            var result = new ManualScanResult { Scope = "PC inteiro" };
            for (int i = 0; i < 80; i++)
                result.Alerts.Add(new Alert(new string('M', 200) + "fim.js",
                    new Finding("Alto", "Alerta " + i.ToString("D2"), "Atenção à instalação.", "")));
            string pdf = Save(path, result);
            int pages = Regex.Matches(pdf, @"/Type /Page\b").Count;
            Check.True(pdf.StartsWith("%PDF-", StringComparison.Ordinal) && pages > 1 &&
                pdf.Contains("/Count " + pages) && pdf.Contains("Alerta 79") &&
                Regex.Matches(pdf, "fim.js").Count == 80, "Paginar sem truncar a lista ou caminhos longos");
            int index = Int32.Parse(Regex.Match(pdf, @"startxref\s+(\d+)").Groups[1].Value, CultureInfo.InvariantCulture);
            Check.Equal("xref", pdf.Substring(index, 4), "Localizar a tabela de referências");
            int id = 1;
            foreach (Match row in Regex.Matches(pdf.Substring(index), @"(\d{10}) 00000 n"))
            {
                int offset = Int32.Parse(row.Groups[1].Value, CultureInfo.InvariantCulture);
                string prefix = id++ + " 0 obj";
                Check.Equal(prefix, pdf.Substring(offset, prefix.Length), "Localizar objeto pelo índice");
            }
            Check.True(id > pages, "Indexar todas as páginas");
        }

        private static void PublishesOnlyNewCompleteReports(string root)
        {
            string path = Path.Combine(root, "final.pdf");
            var result = new ManualScanResult { Scope = "Pasta" };
            try
            {
                ScanPdf.Save(path, result, new CancellationToken(true));
                throw new InvalidOperationException("Propagar o cancelamento ao chamador");
            }
            catch (OperationCanceledException) { }
            Check.True(!File.Exists(path), "Cancelamento não deixa um PDF parcial");
            string pdf = Save(path, result);
            Check.True(pdf.Contains("Nenhum alerta") && pdf.Contains("desativada"), "Informar resultado sem alertas");
            File.WriteAllText(path, "original");
            try { ScanPdf.Save(path, result, CancellationToken.None); }
            catch (InvalidDataException)
            {
                Check.Equal("original", File.ReadAllText(path), "Preservar o destino já existente");
                return;
            }
            throw new InvalidOperationException("O PDF aceitou um destino já existente.");
        }
    }
}

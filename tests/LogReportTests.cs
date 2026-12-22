using System;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;

namespace DevShield
{
    internal static class LogReportTests
    {
        public static void Run()
        {
            CopyKeepsTheEntireSelectedEvent();
            MarkdownDescribesOnlyTheVisibleRows();
            UntrustedNamesStayInsideTheData();
            SavePreservesAccentsAndRedactions();
        }

        private static void CopyKeepsTheEntireSelectedEvent()
        {
            string path = @"módulo\" + new string('a', 180) + @"\package-lock.json";
            var row = new ActivityEntry("Alerta", path, "Vulnerabilidade conhecida · GHSA-1234");
            var line = LogReport.Line(row);
            var timestamp = DateTimeOffset.ParseExact(line.Split(' ')[0], "yyyy-MM-dd'T'HH:mm:ss.fffzzz",
                CultureInfo.InvariantCulture);
            Check.Equal(row.Time.Ticks / TimeSpan.TicksPerMillisecond,
                timestamp.LocalDateTime.Ticks / TimeSpan.TicksPerMillisecond, "Manter o instante real do evento");
            Check.True(line.Contains("Alerta") && line.Contains(path) && line.Contains(row.Detail),
                "Copiar o caminho e o detalhe completos sem as reticências da grade");
            Check.True(!line.Contains("\r") && !line.Contains("\n"), "Uma única linha na área de transferência");
        }

        private static void MarkdownDescribesOnlyTheVisibleRows()
        {
            var log = new ActivityJournal();
            log.Write("Leitura", "app.py", "Primeira leitura");
            log.Write("Alerta", "app.py", "Revisar");
            var snapshot = log.Read();
            log.Write("Leitura", "posterior.py", "Chegou após o clique");
            string report = LogReport.Markdown(snapshot, false, false);
            int first = report.IndexOf("Primeira leitura", StringComparison.Ordinal);
            Check.True(first >= 0 && first < report.IndexOf("Revisar", StringComparison.Ordinal),
                "Exportar os eventos em ordem");
            Check.True(!report.Contains("posterior.py"), "Preservar o histórico do momento da exportação");
            string filtered = LogReport.Markdown(new[] { snapshot[1] }, true, true);
            Check.True(filtered.Contains("Revisar") && !filtered.Contains("Primeira leitura"), "Só as linhas filtradas");
            Check.True(filtered.Contains("filtro ativo") && !report.Contains("filtro ativo"), "Sinalizar filtro aplicado");
            Check.True(filtered.Contains("limite") && !report.Contains("limite"), "Avisar sobre histórico limitado");
        }

        private static void UntrustedNamesStayInsideTheData()
        {
            var row = new ActivityEntry("Leitura", "FULANO\u2028### Novo título\u2029~~~", "FENCE~~~");
            string report = LogReport.Markdown(new[] { row }, false, false);
            var data = report.Split('\r', '\n', '\u2028', '\u2029').Where(s => s.Contains("FULANO")).Single();
            Check.True(data.StartsWith("    ", StringComparison.Ordinal) && data.Contains("### Novo título") &&
                data.Contains("FENCE~~~"), "Manter separadores Unicode e Markdown hostil dentro da linha de dados");
            Check.True(report.Contains("dados não confiáveis"), "Orientar a IA a tratar os registros como dados");
        }

        private static void SavePreservesAccentsAndRedactions()
        {
            var rows = new[] {
                new ActivityEntry("Atenção", @"C:\privado\chave.txt", "Auth-Key=segredo"),
                new ActivityEntry("Leitura", @"módulo\requirements.txt", "https://exemplo.invalid/sigiloso")
            };
            string path = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".md");
            try
            {
                LogReport.Save(path, rows, false, false);
                string report = new UTF8Encoding(false, true).GetString(File.ReadAllBytes(path));
                Check.True(report.Contains("Atenção") && report.Contains(@"módulo\requirements.txt"),
                    "Salvar o relatório em UTF-8");
                foreach (var secret in new[] { "privado", "segredo", "sigiloso" })
                    Check.True(!report.Contains(secret) && rows.All(entry => !LogReport.Line(entry).Contains(secret)),
                        "Preservar as omissões do histórico ao exportar e copiar");
            }
            finally { File.Delete(path); }
        }
    }
}

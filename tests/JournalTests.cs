using System;
using System.Linq;
using System.Threading.Tasks;

namespace DevShield
{
    internal static class JournalTests
    {
        public static void Run()
        {
            CheckRedaction();
            var log = new ActivityJournal();
            var reporter = log.BeginScan();
            reporter("Leitura", @"api\package.json", "2 pacotes");
            var entry = log.Read().Single();
            Check.Equal(@"api\package.json", entry.Path, "Caminho relativo visível");
            Check.True(entry.Time.Date == DateTime.Today, "Horário local");
            log.EndScan();
            reporter("Leitura", "atrasado", "texto");
            Check.Equal(1, log.Read().Length, "Excluir retornos tardios da pasta anterior");
            log.Write("URLhaus", @"C:\Users\segredo\lista.csv", "https://fora.invalid/token?key=privado");
            log.Write("OSV", "empresa\r\nfalsa", "Auth-Key=abc123");
            log.Write("Leitura", @"api\ghp_abc123456789123456789123456789\package.json", "ok");
            var summary = String.Join(" ", log.Read().Select(item => item.ToString()));
            foreach (string value in new[] { "segredo", "fora.invalid", "privado", "\r", "\n", "abc123" })
                Check.True(!summary.Contains(value), "Omitir dados confidenciais ou quebras");
            var write = log.BeginScan();
            Parallel.For(0, 10000, i => write("Leitura", @"app\package.json", i.ToString()));
            Check.Equal(2000, log.Read().Length, "Limite do histórico");
            log.Write("Monitor", "", "Último");
            var before = log.Version;
            Check.Equal("Último", log.Read().Last().Detail, "Manter o evento mais recente");
            log.Clear();
            Check.True(log.Version != before && log.Read().Length == 0, "Limpar também invalida a visualização");
            write("Leitura", "requirements.txt", "novo");
            Check.Equal(1, log.Read().Length, "Limpar não pausa a coleta");
        }

        private static void CheckRedaction()
        {
            foreach (string value in new[] { "ftp://host", "APIkey=demo", "ToKeN: valor", "senha  = teste",
                "ghp_123456789012", "npm_123456789012", "sk-123456789012", "pypi-123456789012",
                "Bearer abc", "Bearer\u00A0abc", "AKIA1234567890abcdef", @"dir\asia1234567890ABCDEF\file.py",
                "-----BEGIN PRIVATE KEY-----", "quebra\nlinha", "oculto\u200b" })
            {
                var row = new ActivityEntry("Arquivo", value, value);
                Check.True(row.Path != value && row.Detail != value, "Omitir dados sensíveis de nomes e detalhes");
            }
            var ordinary = new ActivityEntry("Leitura", @"src\api\modulo123.js", "Arquivo analisado");
            Check.Equal(@"src\api\modulo123.js", ordinary.Path, "Preservar caminhos comuns no histórico");
        }
    }
}

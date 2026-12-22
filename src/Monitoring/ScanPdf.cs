using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using System.Threading;

namespace DevShield
{
    internal sealed class ScanPdf
    {
        private const int Left = 42, Width = 511, Bottom = 60, Line = 15;
        private const string Ink = "0.08 0.12 0.22", Body = "0.20 0.26 0.36", Muted = "0.32 0.39 0.48";
        private const string Rule = "0.84 0.87 0.92";
        private const string Critical = "0.71 0.12 0.22", High = "0.60 0.31 0.02", Review = "0.04 0.35 0.56";
        private static readonly CultureInfo Locale = CultureInfo.GetCultureInfo("pt-BR");
        private static readonly Regex AbsolutePath = new Regex(@"[A-Za-z]:[\\/]|\\\\|(?:^|\s)[\\/]\S",
            RegexOptions.CultureInvariant);
        private readonly ManualScanResult result;
        private readonly PdfDocument pdf;
        private readonly CancellationToken token;
        private int y;
        private string group, color;

        private ScanPdf(Stream output, ManualScanResult result, CancellationToken token)
        {
            this.result = result;
            this.token = token;
            pdf = new PdfDocument(output);
        }

        internal static void Save(string path, ManualScanResult result, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            try
            {
                if (String.IsNullOrEmpty(path) || path.Length < 4 || path[1] != ':' || path[2] != '\\' ||
                    path.IndexOf(':', 2) != -1 || Path.GetFullPath(path) != path ||
                    Path.GetFileName(path).StartsWith(".env", StringComparison.OrdinalIgnoreCase) ||
                    !FolderIndex.IsLocal(Path.GetDirectoryName(path)) || File.Exists(path)) throw new InvalidDataException();
                string temp = Path.Combine(Path.GetDirectoryName(path), Path.GetRandomFileName());
                bool created = false;
                try
                {
                    using (var output = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                    {
                        created = true;
                        if (!FolderIndex.MatchesPath(output.SafeFileHandle, temp)) throw new InvalidDataException();
                        new ScanPdf(output, result, token).Write();
                    }
                    // A promoção no mesmo diretório não substitui um destino criado durante a exportação.
                    token.ThrowIfCancellationRequested();
                    File.Move(temp, path);
                    created = false;
                }
                finally { if (created) File.Delete(temp); }
            }
            catch (Exception error)
            {
                if (!LocalSource.Unavailable(error)) throw;
                throw new InvalidDataException("Escolha um nome novo em uma pasta local com permissão de gravação.");
            }
        }

        private void Write()
        {
            result.Sort();
            StartPage();
            Summary();
            int number = 0;
            foreach (var alert in result.Alerts)
            {
                token.ThrowIfCancellationRequested();
                FindingBlock(++number, alert);
            }
            pdf.Finish();
        }

        private void StartPage()
        {
            pdf.Rectangle(Left, 807, 24, 4, "0.07 0.61 0.48");
            pdf.Text(Left, 786, 12, Ink, "APIBrasil Dev Shield", true);
            pdf.Text(401, 786, 10, Muted, "Início   " + result.Started.ToString("dd/MM/yyyy   HH:mm:ss", Locale));
            pdf.Rectangle(Left, 49, Width, 1, Rule);
            pdf.Text(Left, 31, 9, Muted, "Verificação manual    /    Caminhos relativos ao escopo selecionado");
            pdf.Text(490, 31, 9, Muted, "Página " + pdf.PageNumber, true);
            y = 750;
        }

        private void Summary()
        {
            pdf.Text(Left, y, 24, Ink, "Verificação manual", true);
            y -= 25;
            Paragraph("Escopo    " + Safe(result.Scope));
            y -= 57;
            pdf.Rectangle(Left, y, Width, 60, "0.94 0.96 0.99");
            var alerts = result.Alerts;
            Metric(Left + 14, "Arquivos verificados", result.FileCount);
            Metric(Left + 184, "Alertas", alerts.Count);
            Metric(Left + 354, "Alertas com CVE", alerts.Count(a => a.IsCve));
            y -= 22;
            pdf.Text(Left + 14, y, 11, Critical, "Crítico   " + alerts.Count(a => a.Issue.Level == "Crítico"), true);
            pdf.Text(Left + 184, y, 11, High, "Alto   " + alerts.Count(a => a.Issue.Level == "Alto"), true);
            pdf.Text(Left + 354, y, 11, Review, "Revisar   " + alerts.Count(a => a.Issue.Level == "Revisar"), true);
            y -= 16;
            pdf.Rectangle(Left, y, Width, 1, Rule);
            y -= 26;
            pdf.Text(Left, y, 14, Ink, "Cobertura e quarentena", true);
            y -= 21;
            Paragraph("Consulta ao OSV " + (result.OsvEnabled ? "ativada" : "desativada") + "   ·   " +
                result.Incomplete + (result.Incomplete == 1 ? " pendência de leitura" : " pendências de leitura"));
            Paragraph(result.QuarantineEnabled ? result.Quarantined + " em quarentena   ·   " +
                result.QuarantineFailures + (result.QuarantineFailures == 1 ? " falha" : " falhas") :
                "Quarentena desativada");
            foreach (string note in result.Notes)
            {
                token.ThrowIfCancellationRequested();
                Paragraph(Safe(note));
            }
            y -= 14;
            if (alerts.Count == 0) Paragraph("Nenhum alerta nas verificações realizadas.");
        }

        private void Metric(int x, string label, int count)
        {
            pdf.Text(x, y + 40, 10, Muted, label);
            pdf.Text(x, y + 12, 19, Ink, count.ToString("N0", Locale), true);
        }

        private void FindingBlock(int number, Alert alert)
        {
            var issue = alert.Issue;
            string level = issue.Level == "Crítico" || issue.Level == "Alto" ? issue.Level : "Revisar";
            string section = level + (alert.IsCve ? "    /    CVEs" : "    /    Demais alertas");
            var title = Wrap(Safe(issue.Title), Width - 40, 12);
            var lines = Wrap("Local    " + ActivityEntry.SafePath(alert.RelativePath), Width - 40, 10);
            if (issue.Package.Length > 0) lines.AddRange(Wrap("Pacote    " + Safe(issue.Package), Width - 40, 10));
            if (issue.Detail.Length > 0) lines.AddRange(Wrap(Safe(issue.Detail), Width - 40, 10));
            if (alert.Fix != null) lines.AddRange(Wrap("Atualização sugerida    " + Safe(alert.Fix.Target), Width - 40, 10));

            bool newGroup = group != section;
            if (newGroup) group = null;
            // Reservar o alerta inteiro evita deixar só o título no final da página.
            EnsureSpace((title.Count + lines.Count) * Line + (newGroup ? 36 : 8));
            if (newGroup)
            {
                group = section;
                color = level == "Crítico" ? Critical : level == "Alto" ? High : Review;
                Heading();
            }
            pdf.Text(Left, y, 10, color, number.ToString("D2", Locale), true);
            foreach (string row in title) Row(Left + 40, row, true);
            foreach (string row in lines) Row(Left + 40, row, false);
            y -= 15;
        }

        private void Heading()
        {
            pdf.Rectangle(Left, y - 5, 3, 17, color);
            pdf.Text(Left + 11, y, 14, color, group, true);
            y -= 25;
        }

        private void EnsureSpace(int height)
        {
            if (y - height >= Bottom) return;
            pdf.EndPage();
            StartPage();
            if (group != null) Heading();
        }

        private void Paragraph(string text)
        {
            foreach (string row in Wrap(text, Width, 10)) Row(Left, row, false);
        }

        private void Row(int x, string text, bool title)
        {
            EnsureSpace(Line);
            pdf.Text(x, y, title ? 12 : 10, title ? Ink : Body, text, title);
            y -= Line;
        }

        private static string Safe(string value)
        {
            string text = ActivityEntry.SafeText(value, 650);
            return AbsolutePath.IsMatch(text) ? "[caminho omitido]" : text;
        }

        private static List<string> Wrap(string text, int width, int size)
        {
            var rows = new List<string>();
            for (int start = 0; start < text.Length; )
            {
                int end = start, space = -1, used = 0;
                // Limites conservadores em centésimos de em nas duas variantes de Helvetica.
                while (end < text.Length)
                {
                    char c = text[end];
                    used += " ilI.,:;'!".IndexOf(c) >= 0 ? 34 :
                        (c >= 'a' && c <= 'z' && c != 'm' && c != 'w') || Char.IsDigit(c) ? 62 : 100;
                    if (used * size > width * 100) break;
                    if (c == ' ') space = end;
                    end++;
                }
                if (end < text.Length && space > start) end = space;
                rows.Add(text.Substring(start, end - start));
                start = end;
                while (start < text.Length && text[start] == ' ') start++;
            }
            return rows;
        }
    }
}

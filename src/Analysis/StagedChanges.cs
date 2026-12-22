using System;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;

namespace DevShield
{
    // Consome apenas o diff unificado de stdin. Nenhum caminho do repositório é aberto.
    internal sealed class StagedChanges
    {
        private enum Section { Start, File, Mode, Metadata, Original, Destination, Hunk }
        private const int MaxBytes = 8 * 1024 * 1024;
        private const int MaxLine = 64 * 1024;
        private static readonly Regex Hunk = FileScan.Pattern(
            @"\A@@ -[0-9]{1,9}(?:,([0-9]{1,9}))? \+[0-9]{1,9}(?:,([0-9]{1,9}))? @@(?: |$)");
        private static readonly Regex EnvironmentPath = FileScan.Pattern(
            @"(?:^|/)\.env(?:\.(?!(?:example|sample|template)""?\t?$)[^/""\t]+)?""?\t?$");
        private readonly StringBuilder additions = new StringBuilder();
        private Section section;
        private int original;
        private int updated;
        private bool environment;
        private bool configuration;
        private bool blocked;

        private StagedChanges() { }

        public static int Check(Stream input)
        {
            if (input == null || !input.CanRead) return 2;
            try
            {
                var bytes = new byte[MaxBytes + 1];
                int total = 0;
                int read;
                while ((read = input.Read(bytes, total, bytes.Length - total)) > 0)
                {
                    total += read;
                    if (total > MaxBytes) return 2;
                }
                string diff = new UTF8Encoding(false, true).GetString(bytes, 0, total);
                using (var reader = new StringReader(diff.TrimStart('\uFEFF')))
                    return new StagedChanges().Read(reader);
            }
            catch (IOException) { return 2; }
            catch (ObjectDisposedException) { return 2; }
            catch (NotSupportedException) { return 2; }
            catch (DecoderFallbackException) { return 2; }
            catch (RegexMatchTimeoutException) { return 2; }
        }

        private int Read(StringReader reader)
        {
            string line;
            while ((line = reader.ReadLine()) != null)
            {
                if (line.Length > MaxLine || line.IndexOf('\0') >= 0 || !Accept(line)) return 2;
                if (additions.Length >= MaxLine) InspectAdditions();
            }
            if (!Complete()) return 2;
            InspectAdditions();
            return blocked ? 1 : 0;
        }

        private bool Complete()
        {
            return original == 0 && updated == 0 &&
                (section == Section.Start || section == Section.Metadata || section == Section.Hunk);
        }

        private bool Accept(string line)
        {
            if (section == Section.Hunk && line.StartsWith("\\ ", StringComparison.Ordinal)) return true;
            // Uma linha adicionada que começa com "++ " também tem o prefixo de um cabeçalho.
            if (original > 0 || updated > 0) return AcceptLine(line);
            if (line.StartsWith("diff --git ", StringComparison.Ordinal))
            {
                if (!Complete()) return false;
                InspectAdditions();
                configuration = false;
                section = Section.File;
                environment = EnvironmentPath.IsMatch(line);
                return true;
            }
            if (section == Section.Destination || section == Section.Hunk)
            {
                Match header = Hunk.Match(line);
                if (!header.Success) return false;
                original = header.Groups[1].Success ? Int32.Parse(header.Groups[1].Value) : 1;
                updated = header.Groups[2].Success ? Int32.Parse(header.Groups[2].Value) : 1;
                section = Section.Hunk;
                return original > 0 || updated > 0;
            }
            if (section == Section.Original)
            {
                if (!line.StartsWith("+++ ", StringComparison.Ordinal)) return false;
                string destination = line.Substring(4);
                blocked |= EnvironmentPath.IsMatch(destination);
                configuration = CredentialSignals.AllowsBareValues(destination.TrimEnd('\t', '"'));
                section = Section.Destination;
                return true;
            }
            if (line.StartsWith("--- ", StringComparison.Ordinal))
            {
                section = Section.Original;
                return true;
            }
            if (section == Section.Start) return false;
            return AcceptMetadata(line);
        }

        private bool AcceptLine(string line)
        {
            if (line.Length == 0) return false;
            switch (line[0])
            {
                case '+':
                    if (!blocked) additions.AppendLine(line.Substring(1));
                    return --updated >= 0;
                case '-': return --original >= 0;
                case ' ': return --original >= 0 && --updated >= 0;
                default: return false;
            }
        }

        private bool AcceptMetadata(string line)
        {
            if (line.StartsWith("new file mode ", StringComparison.Ordinal)
                || line.StartsWith("deleted file mode ", StringComparison.Ordinal))
            {
                blocked |= environment && line.StartsWith("new ", StringComparison.Ordinal);
                section = Section.Mode;
                return true;
            }
            if (section == Section.Mode && line.StartsWith("index ", StringComparison.Ordinal))
            {
                section = Section.Metadata;
                return true;
            }
            if (line.StartsWith("new mode ", StringComparison.Ordinal))
                blocked |= environment;
            else if (line.StartsWith("rename to ", StringComparison.Ordinal))
                blocked |= EnvironmentPath.IsMatch(line.Substring(10));
            else if (line.StartsWith("copy to ", StringComparison.Ordinal))
                blocked |= EnvironmentPath.IsMatch(line.Substring(8));
            else
                return line.StartsWith("index ", StringComparison.Ordinal)
                    || line.StartsWith("old mode ", StringComparison.Ordinal)
                    || line.StartsWith("similarity index ", StringComparison.Ordinal)
                    || line.StartsWith("dissimilarity index ", StringComparison.Ordinal)
                    || line.StartsWith("rename from ", StringComparison.Ordinal)
                    || line.StartsWith("copy from ", StringComparison.Ordinal);
            section = Section.Metadata;
            return true;
        }

        private void InspectAdditions()
        {
            if (blocked || additions.Length == 0) return;
            var scan = new FileScan();
            CredentialSignals.Read(additions.ToString(), scan, configuration);
            blocked = scan.Report.Findings.Count != 0;
            additions.Clear();
        }
    }
}

using System;
using System.Text.RegularExpressions;

namespace DevShield
{
    internal sealed class ActivityEntry
    {
        private static readonly Regex Sensitive = new Regex(
            @"(?:https?|ftp)://|(?:auth[-_]?key|api[-_]?key|token|secret|password|senha)\s*[:=]|" +
            @"\b(?:gh[pousr]_|github_pat_|npm_|pypi-|sk-(?:proj-)?)[a-z0-9_-]{12,}|\bBearer\s+\S+|" +
            @"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|-----BEGIN [A-Z ]*PRIVATE KEY-----",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled, TimeSpan.FromMilliseconds(30));

        public readonly DateTime Time;
        public readonly string Kind;
        public readonly string Path;
        public readonly string Detail;

        public ActivityEntry(string kind, string path, string detail)
            : this(DateTime.Now, kind, path, detail) { }

        internal ActivityEntry(DateTime time, string kind, string path, string detail)
        {
            Time = time;
            Kind = SafeText(kind, 32);
            Path = SafePath(path);
            Detail = SafeText(detail, 650);
        }

        internal static string SafePath(string path)
        {
            return !String.IsNullOrEmpty(path) && (path[0] == '\\' || path[0] == '/' || path.Contains(":"))
                ? "[caminho omitido]" : SafeText(path, 500);
        }

        public static ActivityEntry FromAlert(Alert alert, bool previous = false)
        {
            var issue = alert.Issue;
            string package = issue.Package.Length == 0 ? "" : " · " + SafeText(issue.Package, 250);
            string prefix = previous && issue.Detail.StartsWith("OSV ·", StringComparison.Ordinal)
                ? "Consulta anterior · " : "";
            return new ActivityEntry("Alerta", alert.RelativePath, prefix + issue.Level + " · " + issue.Title +
                package + " · " + issue.Detail);
        }

        internal static string SafeText(string value, int limit)
        {
            if (String.IsNullOrEmpty(value)) return "";
            if (value.Length > limit) return "[texto omitido]";
            if (IsPlainText(value)) return value;
            try
            {
                if (Sensitive.IsMatch(value)) return "[dado omitido]";
            }
            catch (RegexMatchTimeoutException) { return "[dado omitido]"; }
            foreach (var c in value)
                if (Char.IsControl(c) || Char.GetUnicodeCategory(c) == System.Globalization.UnicodeCategory.Format)
                    return "[texto omitido]";
            return value;
        }

        // Evitar a expressão em rótulos e caminhos ASCII simples. Todos os formatos de Sensitive
        // exigem um separador ou um identificador AWS de 20 caracteres iniciado por A.
        private static bool IsPlainText(string value)
        {
            for (int i = 0; i < value.Length; i++)
            {
                char c = value[i];
                if (c <= ' ' || c >= 127 || c == ':' || c == '=' || c == '_' || c == '-') return false;
                if ((c == 'A' || c == 'a') && value.Length - i >= 20) return false;
            }
            return true;
        }

        public override string ToString()
        {
            return Time.ToString("HH:mm:ss") + "   " + Kind + "   " + Path + "   " + Detail;
        }
    }

    // Uma operação por arquivo no histórico, sem despachar uma mensagem do Windows por arquivo.
    internal sealed class ActivityJournal
    {
        internal const int Capacity = 2000;
        private readonly ActivityEntry[] buffer = new ActivityEntry[Capacity];
        private int next, count;
        private long version;
        private int generation;
        internal event Action<ActivityEntry> Recorded;

        public long Version { get { lock (buffer) return version; } }
        public ActivityEntry[] Read()
        {
            long ignored;
            return Read(out ignored);
        }

        internal ActivityEntry[] Read(out long atVersion)
        {
            lock (buffer)
            {
                atVersion = version;
                var entries = new ActivityEntry[count];
                int first = (next - count + Capacity) % Capacity;
                int tail = Math.Min(count, Capacity - first);
                Array.Copy(buffer, first, entries, 0, tail);
                if (tail < count) Array.Copy(buffer, 0, entries, tail, count - tail);
                return entries;
            }
        }

        // A visão geral precisa de poucos caminhos, em ordem inversa e só da pasta atual.
        internal int ReadLatestFiles(long since, ActivityEntry[] destination, out long atVersion)
        {
            lock (buffer)
            {
                atVersion = version;
                int written = 0;
                long available = Math.Min(count, version - since);
                for (int i = 1; i <= available && written < destination.Length; i++)
                {
                    var entry = buffer[(next - i + Capacity) % Capacity];
                    if (entry.Path.Length > 0) destination[written++] = entry;
                }
                Array.Clear(destination, written, destination.Length - written);
                return written;
            }
        }

        public Action<string,string,string> BeginScan()
        {
            int current;
            lock (buffer) current = ++generation;
            return (kind, path, detail) => Add(new ActivityEntry(kind, path, detail), current);
        }

        public void EndScan() { lock (buffer) generation++; }

        public void Write(string kind, string path, string detail)
        {
            Add(new ActivityEntry(kind, path, detail), null);
        }

        public void WriteAlert(Alert alert, bool previous) { Add(ActivityEntry.FromAlert(alert, previous), null); }

        private void Add(ActivityEntry item, int? writer)
        {
            lock (buffer)
            {
                if (writer.HasValue && generation != writer.Value) return;
                buffer[next] = item;
                next = (next + 1) % Capacity;
                if (count < Capacity) count++;
                version++;
                // Entrega em ordem somente para a fila em memória. Nenhum acesso ao disco sob este lock.
                if (Recorded != null) Recorded(item);
            }
        }

        public void Clear()
        {
            lock (buffer)
            {
                Array.Clear(buffer, 0, count);
                next = count = 0;
                version++;
            }
        }
    }
}

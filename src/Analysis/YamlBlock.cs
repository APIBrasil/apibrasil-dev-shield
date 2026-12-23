using System;
using System.Collections.Generic;

namespace DevShield
{
    // Navega pelos campos imediatos dos blocos conhecidos. Não expande aliases, expressões ou variáveis.
    internal sealed class YamlBlock
    {
        internal sealed class Row
        {
            public int Number, Depth;
            public string Text;
            public bool Item { get { return Text == "-" || Text.StartsWith("- ", StringComparison.Ordinal); } }
        }

        private readonly List<Row> rows;
        private readonly int begin, end;
        internal readonly int Line;
        internal readonly string Key, Value;

        internal YamlBlock(List<Row> rows)
        {
            this.rows = rows;
            end = rows.Count;
            Key = Value = "";
        }

        private YamlBlock(string text, int line, bool item, List<Row> rows = null, int begin = 0, int end = 0)
        {
            this.rows = rows;
            this.begin = begin;
            this.end = end;
            Line = line;
            int colon = item ? -1 : text.IndexOf(':');
            Key = colon < 0 ? "" : Unquote(text.Substring(0, colon));
            Value = text.Substring(colon + 1).Trim();
        }

        internal IEnumerable<YamlBlock> Children(bool items = false)
        {
            string inline = Value;
            if (inline.StartsWith("&", StringComparison.Ordinal))
            {
                int space = inline.IndexOf(' ');
                inline = space < 0 ? "" : inline.Substring(space + 1).TrimStart();
            }
            if (inline.Length != 0)
            {
                if (inline[0] == (items ? '[' : '{') && inline[inline.Length - 1] == (items ? ']' : '}'))
                {
                    foreach (string member in Split(inline, ','))
                        yield return new YamlBlock(member, Line, items);
                    yield break;
                }
                // O primeiro campo de um mapa pode estar junto ao marcador de lista.
                if (!items && Key == "" && inline.IndexOf(':') >= 0)
                    yield return new YamlBlock(inline, Line, false);
                else yield break;
            }
            int i = begin;
            while (i < end)
            {
                var row = rows[i++];
                int start = i;
                while (i < end && (rows[i].Depth > row.Depth ||
                    (!row.Item && rows[i].Depth == row.Depth && rows[i].Item))) i++;
                if (items != row.Item || (!items && row.Text.IndexOf(':') < 0)) continue;
                string content = items ? row.Text.Substring(1).Trim() : row.Text;
                yield return new YamlBlock(content, row.Number, items, rows, start, i);
            }
        }

        private static IEnumerable<string> Split(string value, char separator)
        {
            int start = 1, depth = 0;
            char quote = '\0';
            for (int i = 1; i < value.Length - 1; i++)
            {
                char c = value[i];
                if (quote == '"' && c == '\\') { i++; continue; }
                if (quote != '\0') { if (quote == c) quote = '\0'; continue; }
                if (c == '"' || c == '\'') quote = c;
                else if (c == '[' || c == '{') depth++;
                else if (c == ']' || c == '}') depth--;
                else if (depth == 0 && c == separator)
                {
                    yield return value.Substring(start, i - start).Trim();
                    start = i + 1;
                }
            }
            if (start < value.Length - 1) yield return value.Substring(start, value.Length - 1 - start).Trim();
        }

        internal static string WithoutComment(string value)
        {
            char quote = '\0';
            for (int i = 0; i < value.Length; i++)
            {
                char c = value[i];
                if (quote == '"' && c == '\\') { i++; continue; }
                if (quote != '\0') { if (quote == c) quote = '\0'; continue; }
                if (c == '#' && (i == 0 || Char.IsWhiteSpace(value[i-1]))) return value.Substring(0, i);
                if (c == '"' || c == '\'') quote = c;
            }
            return value;
        }

        internal static string Unquote(string value)
        {
            value = value.Trim();
            if (value.Length >= 2 && (value[0] == '"' || value[0] == '\'') && value[0] == value[value.Length-1])
                return value.Substring(1, value.Length - 2);
            return value;
        }
    }
}

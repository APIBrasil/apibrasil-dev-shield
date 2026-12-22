using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;

namespace DevShield
{
    // As fontes padrão do PDF dispensam impressora e instalação de fontes na máquina de origem.
    internal sealed class PdfDocument
    {
        // Sem a conversão aproximada do Windows, um caractere Unicode não vira um delimitador após o escape.
        private static readonly Encoding WinAnsi = Encoding.GetEncoding(1252,
            new EncoderReplacementFallback("?"), DecoderFallback.ExceptionFallback);
        private readonly Stream output;
        private readonly StringBuilder page = new StringBuilder();
        private readonly List<long> offsets = new List<long> { 0 };
        private readonly List<int> pages = new List<int>();

        public int PageNumber { get { return pages.Count + 1; } }

        public PdfDocument(Stream output)
        {
            this.output = output;
            Write("%PDF-1.4\n%âãÏÓ\n");
            AddObject("<< /Type /Catalog /Pages 2 0 R /Lang (pt-BR) >>");
            offsets.Add(0); // A árvore de páginas só fica completa no final.
            AddFont("Helvetica");
            AddFont("Helvetica-Bold");
        }

        public void Rectangle(int x, int y, int width, int height, string color)
        {
            page.AppendFormat(CultureInfo.InvariantCulture, "{0} rg {1} {2} {3} {4} re f\n", color, x, y, width, height);
        }

        public void Text(int x, int y, int size, string color, string text, bool bold = false)
        {
            var value = text.Replace("\\", "\\\\").Replace("(", "\\(").Replace(")", "\\)");
            page.AppendFormat(CultureInfo.InvariantCulture, "{0} rg BT /{1} {2} Tf {3} {4} Td ({5}) Tj ET\n",
                color, bold ? "B" : "R", size, x, y, value);
        }

        public void EndPage()
        {
            // Os comprimentos e as referências do PDF contam bytes, inclusive com texto acentuado.
            byte[] content = WinAnsi.GetBytes(page.ToString());
            page.Clear();
            int stream = offsets.Count;
            offsets.Add(output.Position);
            Write(stream + " 0 obj\n<< /Length " + content.Length + " >>\nstream\n");
            output.Write(content, 0, content.Length);
            Write("endstream\nendobj\n");
            pages.Add(AddObject("<< /Type /Page /Parent 2 0 R /Contents " + stream + " 0 R >>"));
        }

        public void Finish()
        {
            EndPage();
            offsets[2] = output.Position;
            Write("2 0 obj\n<< /Type /Pages /MediaBox [0 0 595 842] /Resources << /Font << /R 3 0 R /B 4 0 R >> >>" +
                " /Count " + pages.Count + " /Kids [");
            foreach (int id in pages) Write(id + " 0 R ");
            Write("] >>\nendobj\n");
            long index = output.Position;
            Write("xref\n0 " + offsets.Count + "\n0000000000 65535 f \n");
            for (int id = 1; id < offsets.Count; id++)
                Write(offsets[id].ToString("D10", CultureInfo.InvariantCulture) + " 00000 n \n");
            Write("trailer\n<< /Size " + offsets.Count + " /Root 1 0 R >>\nstartxref\n" + index + "\n%%EOF\n");
        }

        private void AddFont(string name)
        {
            AddObject("<< /Type /Font /Subtype /Type1 /BaseFont /" + name + " /Encoding /WinAnsiEncoding >>");
        }

        private int AddObject(string body)
        {
            int id = offsets.Count;
            offsets.Add(output.Position);
            Write(id + " 0 obj\n" + body + "\nendobj\n");
            return id;
        }

        private void Write(string value)
        {
            byte[] bytes = WinAnsi.GetBytes(value);
            output.Write(bytes, 0, bytes.Length);
        }
    }
}

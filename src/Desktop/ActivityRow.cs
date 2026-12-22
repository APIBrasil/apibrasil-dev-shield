using System;
using System.Drawing;

namespace DevShield
{
    internal static class ActivityRow
    {
        private static readonly Color Alternate = Color.FromArgb(
            (Theme.Paper.R + Theme.Raised.R) / 2,
            (Theme.Paper.G + Theme.Raised.G) / 2,
            (Theme.Paper.B + Theme.Raised.B) / 2);

        internal static Color Background(int index, bool selected)
        {
            return selected ? Theme.Selected : index % 2 == 0 ? Theme.Paper : Alternate;
        }

        internal static void MarkSelection(Graphics g, Rectangle area)
        {
            using (var marker = new SolidBrush(Theme.Accent))
                g.FillRectangle(marker, area.Left, area.Top, (int)Math.Round(3 * g.DpiX / 96f), area.Height);
        }

        internal static Color ColorFor(string kind)
        {
            switch (kind)
            {
                case "Leitura": return Theme.Mint;
                case "Atenção":
                case "Remoção": return Theme.Amber;
                case "Alerta": return Theme.Coral;
                case "Monitor": return Theme.Accent;
                default: return Theme.Sky;
            }
        }
    }
}

using System;
using System.Drawing;
using System.Linq;
using System.Windows.Forms;

namespace DevShield
{
    internal static class SeverityPaintTests
    {
        public static void Run()
        {
            using (var panel = new SeveritySummary())
            using (var probe = new PaintProbe())
            {
                panel.Size = new Size(455, 130);
                panel.ShowTotals(0, 1644, 0);
                var buttons = panel.Controls.OfType<Button>().ToArray();
                Check.Equal(3, buttons.Length, "Legenda dos três níveis");
                foreach (var button in buttons) probe.Compare(button);
                var high = buttons[1];
                string filter = high.AccessibleDefaultActionDescription;
                panel.SelectLevel(2);
                probe.Compare(high);
                Check.True(!String.IsNullOrWhiteSpace(filter) &&
                    !String.IsNullOrWhiteSpace(high.AccessibleDefaultActionDescription) &&
                    high.AccessibleDefaultActionDescription != filter, "Anunciar a ação de limpar o filtro ativo");
                panel.ShowTotals(1, 0, 1);
                Check.True(high.Enabled && high.AccessibleName.Contains("filtro ativo"),
                    "Permitir limpar o filtro mesmo quando o nível ficou sem alertas");
                panel.SelectLevel(0);
                Check.True(!high.Enabled && high.AccessibleDefaultActionDescription == filter,
                    "Restaurar a ação de filtrar ao limpar a seleção");
                panel.Size = new Size(312, 130);
                panel.SelectLevel(2);
                panel.ShowTotals(1, 726, 2539);
                foreach (var button in buttons) probe.Compare(button);
                panel.ShowTotals(100000, 2, 9);
                probe.CheckSmallSlice(panel);
            }
        }

        private sealed class PaintProbe : Control
        {
            public void CheckSmallSlice(SeveritySummary panel)
            {
                using (var image = new Bitmap(panel.Width, panel.Height))
                using (var g = Graphics.FromImage(image))
                using (var paint = new PaintEventArgs(g, panel.ClientRectangle))
                {
                    InvokePaint(panel, paint);
                    int highlighted = 0;
                    for (int y = 0; y < panel.Height / 4; y++)
                        for (int x = 0; x < panel.Height; x++)
                        {
                            var pixel = image.GetPixel(x, y);
                            if (pixel.G - pixel.B > (Theme.Amber.G - Theme.Amber.B) / 3) highlighted++;
                        }
                    Check.True(highlighted > 0, "Manter visível no gráfico um nível com menos de um pixel de arco");
                }
            }

            public void Compare(Button button)
            {
                using (var full = new Bitmap(button.Width, button.Height))
                using (var partial = new Bitmap(button.Width, button.Height))
                {
                    var bounds = button.ClientRectangle;
                    PaintRegion(button, full, bounds, Color.Lime);
                    var clip = Rectangle.FromLTRB(0, 3, bounds.Right, bounds.Bottom - 2);
                    PaintRegion(button, partial, clip, Color.Magenta);
                    for (int y = clip.Top; y < clip.Bottom; y++)
                        for (int x = clip.Left; x < clip.Right; x++)
                            if (partial.GetPixel(x,y) != full.GetPixel(x,y))
                                throw new InvalidOperationException("Resíduo do buffer anterior no nível " + button.Text +
                                    " em " + x + ", " + y);
                    Check.True(partial.GetPixel(0,0).ToArgb() == Color.Magenta.ToArgb(),
                        "A pintura parcial deve respeitar a faixa invalidada");
                }
            }

            private void PaintRegion(Button button, Bitmap bitmap, Rectangle clip, Color previous)
            {
                using (var g = Graphics.FromImage(bitmap))
                using (var paint = new PaintEventArgs(g, clip))
                {
                    g.Clear(previous);
                    g.SetClip(clip);
                    InvokePaint(button, paint);
                }
            }
        }
    }
}

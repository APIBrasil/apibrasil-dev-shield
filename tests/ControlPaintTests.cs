using System;
using System.Drawing;
using System.Windows.Forms;

namespace DevShield
{
    internal static class ControlPaintTests
    {
        public static void Run()
        {
            using (var panel = new Panel { BackColor = Theme.Canvas })
            using (var probe = new PaintProbe())
            {
                var secondary = Theme.ButtonAt(panel, "Pausar", 20, 10, 110);
                var primary = Theme.ButtonAt(panel, "Trocar pasta", 150, 10, 158, true);
                probe.CheckEdges(secondary, 96);
                secondary.Enabled = false;
                probe.CheckEdges(secondary, 96);
                primary.Size = new Size(237, 59);
                probe.CheckEdges(primary, 144);
                var folder = Theme.ButtonAt(panel, "Escolher pasta", 0, 0, 312, true, Theme.FolderIcon);
                folder.Height = 78;
                probe.CheckEdges(folder, 192);
                var filter = Theme.Place(panel, new SeverityFilter(), 0, 0, 178, 35);
                CheckFilter(filter);
                probe.CheckEdges(filter, 96);
                filter.Enabled = false;
                probe.CheckEdges(filter, 96);
            }
        }

        private static void CheckFilter(SeverityFilter filter)
        {
            int changes = 0;
            filter.SelectedIndexChanged += (s,e) => changes++;
            Check.Equal("Todos os níveis", filter.Text, "Filtro inicial sem restrição");
            Check.True(filter.TabStop && filter.AccessibleRole == AccessibleRole.ButtonDropDown,
                "Anunciar um botão de lista acessível por teclado");
            Press(filter, Keys.Down);
            Check.Equal("Crítico", filter.Text, "Avançar para o primeiro nível com a seta");
            Check.True(filter.AccessibleName.Contains("Crítico"), "Anunciar o nível escolhido");
            Press(filter, Keys.End);
            Check.Equal("Revisar", filter.Text, "Escolher o último nível");
            Press(filter, Keys.Up);
            Check.Equal("Alto", filter.Text, "Voltar para o nível anterior");
            filter.SelectedIndex = 2;
            Check.Equal(3, changes, "Não atualizar a lista para o mesmo nível");
            Press(filter, Keys.Home);
            Check.Equal(0, filter.SelectedIndex, "Restaurar todos os níveis");
            Check.Equal(4, changes, "Uma atualização da lista por mudança de nível");
        }

        private static void Press(Control control, Keys key)
        {
            const int keyDown = 0x100;
            var message = Message.Create(control.Handle, keyDown, (IntPtr)key, IntPtr.Zero);
            control.PreProcessMessage(ref message);
        }

        private sealed class PaintProbe : Control
        {
            public void CheckEdges(Button button, int dpi)
            {
                using (var image = new Bitmap(button.Width, button.Height))
                {
                    image.SetResolution(dpi, dpi);
                    using (var g = Graphics.FromImage(image))
                    using (var paint = new PaintEventArgs(g, button.ClientRectangle))
                    {
                        // A superfície pode conter resíduos de foco, de outro tamanho ou do botão anterior.
                        g.Clear(Color.White);
                        InvokePaint(button, paint);
                    }
                    int expected = button.Parent.BackColor.ToArgb();
                    Check.True(image.GetPixel(0, 0).ToArgb() == expected &&
                        image.GetPixel(button.Width-1, 0).ToArgb() == expected &&
                        image.GetPixel(0, button.Height-1).ToArgb() == expected &&
                        image.GetPixel(button.Width-1, button.Height-1).ToArgb() == expected,
                        "Pintar todos os cantos até após uma troca de estado");
                    Check.True(image.GetPixel(button.Width-1, button.Height/2).ToArgb() == expected &&
                        image.GetPixel(button.Width/2, button.Height-1).ToArgb() == expected,
                        "Não deixar traços nas bordas direita e inferior");
                }
            }
        }
    }
}

using System.Drawing;
using System.Windows.Forms;

namespace DevShield
{
    internal static class HistoryFolderFilterTests
    {
        public static void Run()
        {
            using (var side = new Panel { BackColor = Theme.Raised })
            {
                ComboBox filter = Theme.Place(side, new HistoryFolderFilter(), 14, 42, 252, 32);
                filter.Items.Add("Todas as pastas");
                for (int i = 1; i <= 500; i++) filter.Items.Add(@"C:\Projetos\Loja " + i);
                string folder = @"C:\Projetos\Atendimento & Vendas\" + new string('x', 100) + @"\Aplicação";
                filter.Items.Add(folder);
                filter.SelectedIndex = 501;
                Check.True(filter.TabStop && filter.AccessibleName.Contains("pasta") &&
                    filter.DropDownStyle == ComboBoxStyle.DropDownList, "Manter seleção nativa e acessível");
                Check.True(filter.DropDownWidth > filter.Width && filter.MaxDropDownItems < filter.Items.Count,
                    "Ampliar a lista e rolar inventários extensos");
                Check.Equal(folder, filter.Text, "Preservar o caminho completo na seleção de pastas longas");
                CheckSurface(filter);
                filter.SelectedIndex = 0;
                Check.Equal("Todas as pastas", filter.Text, "Retornar do fim da lista para todas as pastas");
                filter.Items.Clear();
                filter.Enabled = false;
                CheckSurface(filter);
            }
        }

        private static void CheckSurface(ComboBox filter)
        {
            using (var image = new Bitmap(filter.Width, filter.Height))
            {
                filter.DrawToBitmap(image, filter.ClientRectangle);
                int edge = filter.Parent.BackColor.ToArgb();
                Check.True(image.GetPixel(0, 0).ToArgb() == edge &&
                    image.GetPixel(filter.Width - 1, filter.Height - 1).ToArgb() == edge,
                    "São os cantos do painel que ficam visíveis ao redor do seletor");
                Check.True(image.GetPixel(filter.Width - 7, filter.Height / 2).GetBrightness() < .4f,
                    "Manter o fundo da seta escuro, inclusive durante a recarga");
                if (filter.Enabled)
                {
                    int middle = filter.Height / 2;
                    bool visible = false;
                    for (int x = 0; x < 5; x++)
                        visible |= image.GetPixel(x, middle).GetBrightness() >= Theme.ControlEdge.GetBrightness() - .02f;
                    Check.True(visible, "Distinguir o contorno do filtro de pasta mesmo sem foco ou ponteiro");
                }
            }
        }
    }
}

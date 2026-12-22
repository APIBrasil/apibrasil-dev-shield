using System.Windows.Forms;

namespace DevShield
{
    // A lista nativa compõe a linha inteira antes de mostrá-la, inclusive com OwnerDraw.
    internal sealed class BufferedListView : ListView
    {
        public BufferedListView() { DoubleBuffered = true; }
    }
}

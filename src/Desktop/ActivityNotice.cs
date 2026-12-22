using System.Drawing;
using System.Windows.Forms;

namespace DevShield
{
    internal sealed class ActivityNotice : Panel
    {
        private readonly Label symbol, hint;
        internal readonly Label Title;

        public ActivityNotice()
        {
            BackColor = Theme.Paper;
            Size = new Size(600, 128);
            symbol = Theme.Place(this, new Label { Font = new Font("Segoe MDL2 Assets", 21),
                AccessibleRole = AccessibleRole.None }, 0, 8, Width, 40);
            Title = Theme.TextAt(this, "", 0, 52, Width, 30, 14, Theme.Ink, true);
            Title.AccessibleRole = AccessibleRole.StatusBar;
            hint = Theme.TextAt(this, "", 0, 86, Width, 42, 10.5f, Theme.Muted);
            symbol.TextAlign = Title.TextAlign = ContentAlignment.MiddleCenter;
            hint.TextAlign = ContentAlignment.TopCenter;
            symbol.Anchor = Title.Anchor = hint.Anchor = AnchorStyles.Left | AnchorStyles.Right;
        }

        internal void Display(string icon, string title, string help, bool warning = false)
        {
            symbol.Text = icon;
            symbol.ForeColor = warning ? Theme.Amber : Theme.Accent;
            Title.Text = title;
            hint.Text = help;
        }
    }
}

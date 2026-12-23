using System;
using System.Collections.Generic;
using System.Linq;
using System.Windows.Forms;

namespace DevShield
{
    internal static class PanelChoices
    {
        internal static string Pick(Form owner, string title, string help, Dictionary<string,int> groups, string confirm)
        {
            var labels = groups.OrderByDescending(pair => pair.Value).ThenBy(pair => pair.Key).ToArray();
            int selected = Pick(owner, title, help, labels.Select(g => g.Value.ToString("N0") + "    " + g.Key), confirm);
            return selected < 0 ? null : labels[selected].Key;
        }

        internal static int Pick(Form owner, string title, string help, IEnumerable<string> labels, string confirm)
        {
            using (var dialog = new Form())
            {
                var body = new DialogBody(dialog, title, "\uE8FD", 530);
                body.Paragraph(help);
                var list = body.Row(new ListBox {
                    BackColor = Theme.Raised, ForeColor = Theme.Ink, Font = Theme.Face(11, false),
                    AccessibleName = title, BorderStyle = BorderStyle.None, Height = 282, HorizontalScrollbar = true
                }, 12);
                list.Items.AddRange(labels.Cast<object>().ToArray());
                var footer = DialogFields.Footer(dialog);
                var open = DialogFields.FooterButton(footer, confirm, 188, 0, true);
                var cancel = DialogFields.FooterButton(footer, "Cancelar", 120, 200);
                open.Enabled = list.Items.Count > 0;
                if (open.Enabled) list.SelectedIndex = 0;
                list.DoubleClick += (s,e) => open.PerformClick();
                dialog.AcceptButton = open;
                dialog.CancelButton = cancel;
                open.DialogResult = DialogResult.OK;
                cancel.DialogResult = DialogResult.Cancel;
                return dialog.ShowDialog(owner) == DialogResult.OK ? list.SelectedIndex : -1;
            }
        }
    }
}

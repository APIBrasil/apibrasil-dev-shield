using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace DevShield
{
    internal sealed partial class Dashboard
    {
        private readonly ContextMenuStrip rowMenu = new ShieldMenu { AccessibleName = "Ações do alerta" };
        private Button showLocation;
        private ToolStripMenuItem locate;
        private Font linkFont;
        private int hoveredAlert = -1;
        internal readonly AlertLocation Explorer = new AlertLocation();
        internal Action<string> Navigate = url => Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });

        private void ConfigurePackageLinks()
        {
            showLocation = Theme.ButtonAt(content, "Mostrar no Explorador", content.Width - 212, 332, 212, glyph: Theme.FolderIcon);
            showLocation.Anchor = AnchorStyles.Bottom | AnchorStyles.Right;
            showLocation.Height = 34;
            showLocation.Visible = false;
            var inspect = (ToolStripMenuItem)rowMenu.Items.Add(details.Text, null, (s,e) => ShowFullDetail());
            inspect.ShortcutKeyDisplayString = "Enter";
            locate = (ToolStripMenuItem)rowMenu.Items.Add(showLocation.Text);
            locate.ShortcutKeyDisplayString = "Ctrl+Shift+E";
            showLocation.Click += (s,e) => ShowFileLocation();
            locate.Click += (s,e) => ShowFileLocation();
            linkFont = new Font(Rows.Font, FontStyle.Underline);
            Rows.MouseMove += (s,e) => {
                var hit = Rows.HitTest(e.Location);
                HoverAlert(hit.Item == null ? -1 : hit.Item.Index);
                Rows.Cursor = hit.SubItem != null && hit.SubItem.Tag is string ? Cursors.Hand : Cursors.Default;
            };
            Rows.MouseLeave += (s,e) => HoverAlert(-1);
            Rows.MouseWheel += (s,e) => HoverAlert(-1);
            Rows.MouseClick += (s,e) => {
                if (e.Button == MouseButtons.Left) OpenPackage(PackageAt(e.Location));
            };
            Rows.MouseDoubleClick += (s,e) => {
                if (e.Button == MouseButtons.Left && Rows.GetItemAt(e.X, e.Y) != null && PackageAt(e.Location) == null)
                    ShowFullDetail();
            };
            Rows.MouseDown += (s,e) => {
                if (e.Button != MouseButtons.Right) return;
                var row = Rows.GetItemAt(e.X, e.Y);
                if (row == null) Rows.SelectedIndices.Clear();
                else row.Selected = true;
            };
            var open = rowMenu.Items.Add("Abrir página do pacote", null, (s,e) => OpenPackage(SelectedLink));
            var copyLink = rowMenu.Items.Add("Copiar link do pacote", null, (s,e) => CopyText(SelectedLink));
            var copy = (ToolStripMenuItem)rowMenu.Items.Add("Copiar linha", null, (s,e) => CopyRow());
            copy.ShortcutKeyDisplayString = "Ctrl+C";
            ((ToolStripMenuItem)open).ShortcutKeyDisplayString = "Ctrl+Enter";
            ((ToolStripMenuItem)copyLink).ShortcutKeyDisplayString = "Ctrl+Shift+C";
            rowMenu.Opening += (s,e) => {
                e.Cancel = Rows.SelectedIndices.Count == 0;
                UpdateLocationAction(Selection);
                open.Enabled = copyLink.Enabled = SelectedLink != null;
            };
            Rows.ContextMenuStrip = rowMenu;
            Rows.KeyDown += (s,e) => {
                if (e.KeyData == (Keys.Control | Keys.Enter)) OpenPackage(SelectedLink);
                else if (e.KeyData == (Keys.Control | Keys.Shift | Keys.E)) ShowFileLocation();
                else if (e.KeyData == (Keys.Control | Keys.Shift | Keys.C)) CopyText(SelectedLink);
                else if (e.KeyData == (Keys.Control | Keys.C)) CopyRow();
                else if (e.KeyData == Keys.Enter) ShowFullDetail();
                else return;
                e.SuppressKeyPress = true;
            };
            Rows.AccessibleDescription = "Enter mostra detalhes. Ctrl+Shift+E mostra o arquivo no Explorador. Ctrl+Enter abre a versão do pacote. " +
                "Ctrl+Shift+C copia o link. Ctrl+C copia a linha.";
        }

        private void HoverAlert(int index)
        {
            if (index == hoveredAlert) return;
            int previous = hoveredAlert;
            hoveredAlert = index;
            if (previous >= 0 && previous < Rows.Items.Count) Rows.Invalidate(Rows.GetItemRect(previous));
            if (index >= 0) Rows.Invalidate(Rows.GetItemRect(index));
        }

        private string UpdateLocationAction(Alert alert)
        {
            showLocation.Visible = alert != null && !ShowingCoverage;
            string path = current == null || ShowingCoverage ? null : AlertLocation.Resolve(current.Root, alert);
            showLocation.Enabled = locate.Enabled = path != null;
            string hint = path != null ? "Selecionar o arquivo sem abri-lo (Ctrl+Shift+E)." :
                "Não há um arquivo local disponível para este alerta.";
            tips.SetToolTip(showLocation, hint);
            locate.ToolTipText = showLocation.AccessibleDescription = hint;
            return path;
        }

        private void ShowFileLocation()
        {
            string path = UpdateLocationAction(Selection);
            if (path != null && !Explorer.Select(path))
                tips.SetToolTip(showLocation, "O Explorador não conseguiu selecionar este arquivo.");
        }

        private void AttachPackageLink(ListViewItem row, string label)
        {
            string url = PackageLink.For(label);
            if (url == null) return;
            var cell = row.SubItems[2];
            cell.Tag = url;
            cell.Font = linkFont;
            cell.ForeColor = Theme.Sky;
            row.ToolTipText += "\nClique no pacote para abrir " + url;
        }

        private string SelectedLink
        {
            get { var row = SelectedRow; return row == null ? null : row.SubItems[2].Tag as string; }
        }

        internal string PackageAt(Point point)
        {
            var hit = Rows.HitTest(point);
            return hit.SubItem == null ? null : hit.SubItem.Tag as string;
        }

        internal void OpenPackage(string url)
        {
            if (url == null) return;
            try { Navigate(url); }
            catch (Exception error)
            {
                if (!(error is Win32Exception || error is InvalidOperationException ||
                      error is System.Security.SecurityException)) throw;
                MessageBox.Show(this, "Use o botão direito para copiar o link e abri-lo no navegador.",
                    "Não foi possível abrir o pacote", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }

        private void CopyRow()
        {
            var alert = Selection;
            if (alert == null) return;
            var row = ActivityEntry.FromAlert(alert, usingPrevious);
            CopyText(row.Kind + " | " + row.Path + " | " + row.Detail);
        }

        private void CopyText(string value)
        {
            if (String.IsNullOrEmpty(value)) return;
            try { Clipboard.SetText(value); }
            catch (ExternalException)
            {
                MessageBox.Show(this, "A área de transferência está ocupada. Tente novamente.", "Dev Shield");
            }
        }
    }
}

using System;
using System.Collections.Generic;
using System.Drawing;
using System.Windows.Forms;

namespace DevShield
{
    internal sealed partial class Dashboard
    {
        private bool bindingAlerts;
        private HashSet<string> clearedKeys, undoKeys;
        private bool CanUndo { get { return undoKeys != null && undoKeys.Count > 0; } }
        internal Predicate<Alert> Ignored { get; set; }
        private List<Alert> panelAlerts;
        private readonly List<Alert> visibleAlerts = new List<Alert>();
        private bool hasPackages;
        // O Windows consulta a mesma linha mais de uma vez, inclusive para desenhar cada coluna.
        private readonly ListViewItem[] rowCache = new ListViewItem[64];

        private ListViewItem SelectedRow
        {
            get { return Rows.SelectedIndices.Count == 0 ? null : Rows.Items[Rows.SelectedIndices[0]]; }
        }

        private void SetPanelAlerts(List<Alert> alerts)
        {
            if (alerts != null && (clearedKeys != null || Ignored != null))
                alerts = alerts.FindAll(a => (clearedKeys == null || !clearedKeys.Contains(a.Identity)) &&
                    (Ignored == null || !Ignored(a)));
            panelAlerts = alerts;
            Areas.UpdateCounts(alerts);
            Overview.LoadResult(current, alerts);
        }

        private void ResetCleared()
        {
            clearedKeys = undoKeys = null;
        }

        internal void RefreshDecisions()
        {
            if (current == null) return;
            SetPanelAlerts(current.Alerts);
            RefreshRows();
        }

        private void UndoClear()
        {
            if (!CanUndo || current == null) return;
            clearedKeys.ExceptWith(undoKeys);
            undoKeys = null;
            if (clearedKeys.Count == 0) clearedKeys = null;
            SetPanelAlerts(current.Alerts);
            ClearFilters();
        }

        private void ClearArea()
        {
            var area = Areas.Active;
            if (current == null || ShowingCoverage || Areas.CountFor(area) == 0) return;
            // Guardar somente as ocorrências da limpeza permite integrar novas CVEs da mesma leitura.
            undoKeys = new HashSet<string>();
            foreach (var alert in panelAlerts)
                if (AreaMenu.Includes(area, alert)) undoKeys.Add(alert.Identity);
            if (clearedKeys == null) clearedKeys = new HashSet<string>();
            clearedKeys.UnionWith(undoKeys);
            SetPanelAlerts(current.Alerts);
            ClearFilters();
            Areas.Focus();
        }

        private void ClearAlertRows()
        {
            if (Rows.VirtualMode)
            {
                Rows.SelectedIndices.Clear();
                Rows.VirtualListSize = 0;
                Array.Clear(rowCache, 0, rowCache.Length);
            }
            else Rows.Items.Clear();
            visibleAlerts.Clear();
        }

        private int BindAlerts(Protection area, bool fromHistory)
        {
            var top = Rows.IsHandleCreated && Rows.Items.Count > 0 ? Rows.TopItem : null;
            var selected = Selection;
            bindingAlerts = true;
            try
            {
                int total = FillAlerts(area);
                if (total == 0) return 0;
                Rows.Items[Math.Max(0, AlertIndex(selected, fromHistory))].Selected = true;
                int restore = top == null ? -1 : AlertIndex((Alert)top.Tag, fromHistory);
                if (restore >= 0 && Rows.IsHandleCreated) Rows.TopItem = Rows.Items[restore];
                return total;
            }
            finally { bindingAlerts = false; }
        }

        private int FillAlerts(Protection area)
        {
            int total = 0;
            bool packages = false;
            hoveredAlert = -1;
            string level = filter.SelectedIndex == 0 ? null : filter.Text;
            Rows.BeginUpdate();
            try
            {
                ClearAlertRows();
                foreach (var alert in panelAlerts)
                {
                    if (!AreaMenu.Includes(area, alert) || (onlyCves && !alert.IsCve)) continue;
                    if (level != null && alert.Issue.Level != level) continue;
                    if (browser.Active && !browser.Matches(current, alert)) continue;
                    total++;
                    visibleAlerts.Add(alert);
                    if (!String.IsNullOrEmpty(alert.Issue.Package)) packages = true;
                }
                Rows.VirtualMode = visibleAlerts.Count > rowCache.Length;
                if (Rows.VirtualMode) Rows.VirtualListSize = visibleAlerts.Count;
                else foreach (var alert in visibleAlerts) Rows.Items.Add(AlertRow(alert));
            }
            finally { Rows.EndUpdate(); }
            if (packages != hasPackages) columnsWidth = 0;
            hasPackages = packages;
            return total;
        }

        private int AlertIndex(Alert previous, bool fromHistory)
        {
            if (previous == null) return -1;
            // A prévia salva pode ter campos omitidos, mas conserva a chave do alerta original.
            if (fromHistory) return visibleAlerts.FindIndex(a => a.NotificationKey == previous.NotificationKey);
            return visibleAlerts.FindIndex(a => a.Identity == previous.Identity);
        }

        private ListViewItem VirtualAlertRow(int index)
        {
            int slot = index % rowCache.Length;
            var alert = visibleAlerts[index];
            if (rowCache[slot] == null || rowCache[slot].Tag != alert)
                rowCache[slot] = AlertRow(alert);
            return rowCache[slot];
        }

        private void FindAlertLevel(object sender, SearchForVirtualItemEventArgs e)
        {
            if (!e.IsTextSearch) return;
            for (int offset = 0; offset < visibleAlerts.Count; offset++)
            {
                int index = (Math.Max(0, e.StartIndex) + offset) % visibleAlerts.Count;
                string level = visibleAlerts[index].Issue.Level;
                if (e.IsPrefixSearch ? level.StartsWith(e.Text, StringComparison.CurrentCultureIgnoreCase)
                                     : level.Equals(e.Text, StringComparison.CurrentCultureIgnoreCase))
                {
                    e.Index = index;
                    return;
                }
            }
        }

        private ListViewItem AlertRow(Alert alert)
        {
            var issue = alert.Issue;
            var row = new ListViewItem(new[] { issue.Level, issue.Title,
                String.IsNullOrEmpty(issue.Package) ? "—" : issue.Package, alert.RelativePath });
            row.Tag = alert;
            row.ToolTipText = AlertBrowser.Origin(alert.RelativePath) + " · " + issue.Title + "\n" + issue.Detail + "\n" + alert.RelativePath;
            row.UseItemStyleForSubItems = false;
            foreach (ListViewItem.ListViewSubItem cell in row.SubItems) cell.ForeColor = Theme.Ink;
            AttachPackageLink(row, issue.Package);
            row.SubItems[0].ForeColor = Theme.LevelColor(issue.Level);
            if (String.IsNullOrEmpty(issue.Package)) row.SubItems[2].ForeColor = Theme.Muted;
            row.SubItems[3].ForeColor = Theme.Body;
            return row;
        }

        private void DrawDetailGuide(object sender, PaintEventArgs e)
        {
            if (!detail.Visible || !Rows.Visible || Selection == null) return;
            var level = Selection.Issue.Level;
            using (var brush = new SolidBrush(Theme.LevelColor(level)))
                e.Graphics.FillRectangle(brush, 1, detail.Top + 6, 3, location.Bottom - detail.Top - 10);
        }
    }
}

using System;
using System.Drawing;
using System.Linq;
using System.IO;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace DevShield
{
    internal sealed class LogPanel : Panel
    {
        private const AnchorStyles Wide = AnchorStyles.Left | AnchorStyles.Top | AnchorStyles.Right;
        private readonly ActivityJournal journal;
        private readonly Label size;
        private readonly ActivityNotice empty;
        private readonly Panel columns;
        private readonly Font mono = new Font("Consolas", 10.5f);
        private readonly Font strong = Theme.Face(10.5f, true);
        private ActivityEntry[] snapshot = new ActivityEntry[0];
        private long version = -1;
        private readonly ShieldMenu actions = new ShieldMenu();
        private readonly ToolTip tips = new ToolTip();
        private readonly Timer feedback = new Timer { Interval = 2600 };
        private readonly Button clear;
        internal readonly Button Copy, Export;
        internal readonly TextBox Search;
        internal readonly CheckBox Follow;
        internal readonly ListBox Entries;

        public LogPanel(ActivityJournal source)
        {
            journal = source;
            BackColor = Theme.Paper;
            Size = new Size(992, 364);
            Search = ActivitySearch.Place(this, 16, 12, 232, "Buscar nos logs", tips, SelectFirst);
            size = Theme.TextAt(this, "", 260, 12, 144, 39, 10.5f, Theme.Body);
            size.AccessibleRole = AccessibleRole.StatusBar;
            size.Anchor = Wide;
            Follow = Theme.Place(this, new DialogCheckBox { Text = "Seguir ao vivo", Checked = true,
                ForeColor = Theme.Mint, Font = Theme.Face(10.5f, true), Cursor = Cursors.Hand,
                AccessibleDescription = "Desmarque para congelar a visualização sem pausar o monitor." },
                414, 12, 142, 39);
            Follow.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            Copy = Theme.ButtonAt(this, "Copiar linha", 564, 12, 126, glyph: "\uE8C8");
            clear = Theme.ButtonAt(this, "Limpar logs", 698, 12, 108);
            Export = Theme.ButtonAt(this, "Exportar para IA", 814, 12, 162, true, "\uE74E");
            clear.AccessibleDescription = "Limpar todos os eventos ao vivo, inclusive os que estão fora da busca. O Histórico será preservado.";
            tips.SetToolTip(clear, clear.AccessibleDescription);
            clear.AccessibleName = "Limpar somente os logs ao vivo";
            clear.Anchor = Copy.Anchor = Export.Anchor = Follow.Anchor;
            tips.SetToolTip(Copy, "Copiar a linha selecionada (Ctrl+C)");
            tips.SetToolTip(Export, "Salvar os eventos da busca em Markdown, sem enviar dados. Revise o arquivo antes de compartilhar.");
            tips.SetToolTip(Follow, "Desmarque para ler eventos anteriores sem interromper a varredura.");
            Copy.Click += (s,e) => CopySelected(Clipboard.SetText);
            Export.Click += (s,e) => ExportReport();
            feedback.Tick += (s,e) => { feedback.Stop(); UpdateSize(); };
            clear.Click += (s,e) => ClearEntries();
            columns = Theme.Place(this, new Panel { BackColor = Theme.Raised }, 0, 64, Width, 36);
            columns.Anchor = Wide;
            columns.Paint += (s,e) => PaintColumns(e.Graphics, columns.ClientRectangle, null, false);
            Entries = Theme.Place(this, new EventList { BackColor = Theme.Paper, ForeColor = Theme.Ink,
                AccessibleName = "Logs ao vivo", DrawMode = DrawMode.OwnerDrawFixed, ItemHeight = 36,
                AccessibleDescription = "Enter abre os detalhes. Ctrl+C copia a linha selecionada.",
                BorderStyle = BorderStyle.None, IntegralHeight = false, Font = Theme.Face(10.5f, false)
            }, 0, columns.Bottom, Width, Height - columns.Bottom);
            Entries.Anchor = Wide | AnchorStyles.Bottom;
            Entries.DrawItem += DrawEntry;
            Entries.HandleCreated += (s,e) => ScrollToLatest();
            Entries.VisibleChanged += (s,e) => ScrollToLatest();
            Entries.Resize += (s,e) => ScrollToLatest();
            Entries.MouseWheel += (s,e) => { if (e.Delta > 0) Follow.Checked = false; };
            actions.Items.Add(new ToolStripMenuItem("Ver detalhes", null, (s,e) => ShowEntry())
                { ShortcutKeyDisplayString = "Enter" });
            actions.Items.Add(new ToolStripMenuItem("Copiar linha", null, (s,e) => CopySelected(Clipboard.SetText))
                { ShortcutKeyDisplayString = "Ctrl+C" });
            actions.Opening += (s,e) => e.Cancel = Entries.SelectedIndex < 0;
            Entries.ContextMenuStrip = actions;
            Entries.MouseDown += (s,e) => {
                int row = Entries.IndexFromPoint(e.Location);
                if (row >= 0) Follow.Checked = false;
                if (e.Button == MouseButtons.Right) Entries.SelectedIndex = row;
            };
            Entries.SelectedIndexChanged += (s,e) => {
                Copy.Enabled = Entries.SelectedIndex >= 0;
                if (Copy.Enabled) Follow.Checked = false;
            };
            Entries.DoubleClick += (s,e) => ShowEntry();
            Entries.KeyDown += (s,e) => {
                if (e.KeyData == (Keys.Control | Keys.C)) {
                    e.SuppressKeyPress = true;
                    CopySelected(Clipboard.SetText);
                }
                if (e.KeyData == Keys.Enter) { e.SuppressKeyPress = true; ShowEntry(); }
                if (e.KeyCode == Keys.Up || e.KeyCode == Keys.PageUp || e.KeyCode == Keys.Home)
                    Follow.Checked = false;
            };
            empty = Theme.Place(this, new ActivityNotice(), 16, Entries.Top, Width - 32, Entries.Height);
            empty.Anchor = Wide | AnchorStyles.Bottom;
            Search.TextChanged += (s,e) => { feedback.Stop(); Populate(); };
            Follow.CheckedChanged += (s,e) => {
                Follow.ForeColor = Follow.Checked ? Theme.Mint : Theme.Amber;
                if (Follow.Checked) { version = -1; RefreshEntries(); }
                else UpdateSize();
            };
            SizeChanged += (s,e) => { Entries.Invalidate(); columns.Invalidate(); UpdateSize(); };
            RefreshEntries();
        }

        private void SelectFirst()
        {
            if (Entries.Items.Count == 0) return;
            Entries.Focus();
            Entries.SelectedIndex = 0;
        }

        public void RefreshEntries()
        {
            long next = journal.Version;
            if (!Follow.Checked || next == version) return;
            long before = version;
            var previous = snapshot;
            snapshot = journal.Read(out version);
            Populate(previous, version - before);
        }

        public void ResetFolder()
        {
            feedback.Stop();
            ClearEntries();
            Search.Clear();
            Follow.Checked = true;
        }

        internal ActivityEntry[] VisibleEntries()
        {
            return Entries.Items.Cast<ActivityEntry>().ToArray();
        }

        internal void CopySelected(Action<string> copy)
        {
            var entry = Entries.SelectedItem as ActivityEntry;
            if (entry == null) return;
            try
            {
                copy(LogReport.Line(entry));
                ShowFeedback("Linha copiada", Theme.Mint);
            }
            catch (ExternalException) { ShowFeedback("Falha ao copiar", Theme.Amber); }
        }

        private void ShowFeedback(string text, Color color)
        {
            feedback.Stop();
            size.ForeColor = color;
            size.Text = text;
            feedback.Start();
        }

        private void ExportReport()
        {
            // Congelar os dados no clique, mesmo que outra varredura termine com a caixa de diálogo aberta.
            var rows = VisibleEntries();
            if (rows.Length == 0) return;
            bool filtered = Search.Text.Trim().Length > 0;
            bool atCapacity = snapshot.Length == ActivityJournal.Capacity;
            using (var dialog = new SaveFileDialog {
                Title = "Salvar relatório local para IA · " + rows.Length + (rows.Length == 1 ? " evento" : " eventos"),
                Filter = "Relatório Markdown (*.md)|*.md", DefaultExt = "md", AddExtension = true,
                FileName = "Dev-Shield-" + DateTime.Now.ToString("yyyy-MM-dd-HHmmss") + ".md",
                OverwritePrompt = true, RestoreDirectory = true })
            {
                if (dialog.ShowDialog(this) != DialogResult.OK) return;
                if (!String.Equals(Path.GetExtension(dialog.FileName), ".md", StringComparison.OrdinalIgnoreCase))
                {
                    MessageBox.Show(this, "Escolha um nome de arquivo com a extensão .md.", "Exportar para IA");
                    return;
                }
                try
                {
                    LogReport.Save(dialog.FileName, rows, filtered, atCapacity);
                    ShowFeedback("Arquivo salvo", Theme.Mint);
                }
                catch (Exception error)
                {
                    if (!(error is IOException || error is UnauthorizedAccessException || error is ArgumentException ||
                        error is NotSupportedException || error is System.Security.SecurityException)) throw;
                    MessageBox.Show(this, "Confira o nome do arquivo e a permissão para gravar na pasta.",
                        "Não foi possível salvar o relatório", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                }
            }
        }

        public void ClearEntries()
        {
            feedback.Stop();
            journal.Clear();
            snapshot = new ActivityEntry[0];
            version = -1;
            Populate();
        }

        // A busca não muda entre leituras. Só os eventos que saíram do diário podem sair do filtro.
        private int ExpiredRows(ActivityEntry[] previous, long added)
        {
            if (previous == null || added <= 0 || added >= snapshot.Length) return -1;
            int retained = snapshot.Length - (int)added;
            int expired = previous.Length - retained;
            if (expired < 0 || previous[expired] != snapshot[0]) return -1;

            // Cada remoção no início desloca a ListBox inteira. Para lotes grandes, repor de uma vez.
            const int maxRemovals = 32;
            var items = Entries.Items;
            int removed = 0;
            for (int i = 0; i < expired && removed < items.Count; i++)
            {
                if (previous[i] != items[removed]) continue;
                removed++;
                if (removed > maxRemovals) return -1;
            }
            return removed;
        }

        private void Populate(ActivityEntry[] previous = null, long added = 0)
        {
            string term = Search.Text.Trim();
            int expired = ExpiredRows(previous, added);
            int start = NextMatch(expired < 0 ? 0 : snapshot.Length - (int)added, term);
            clear.Enabled = snapshot.Length > 0;
            if (expired == 0 && start == snapshot.Length)
            {
                if (previous.Length != snapshot.Length) UpdateSize();
                return;
            }
            var items = Entries.Items;
            Entries.BeginUpdate();
            try
            {
                if (expired < 0) items.Clear();
                else for (int i = 0; i < expired; i++) items.RemoveAt(0);
                for (int i = start; i < snapshot.Length; i = NextMatch(i + 1, term))
                    items.Add(snapshot[i]);
                // Mudar o topo com a pintura liberada força o Windows a desenhar cada lote imediatamente.
                ScrollToLatest();
            }
            finally { Entries.EndUpdate(); }
            Copy.Enabled = Entries.SelectedIndex >= 0;
            Export.Enabled = items.Count > 0;
            empty.Visible = items.Count == 0;
            Entries.Visible = items.Count != 0;
            UpdateSize();
        }

        private int NextMatch(int index, string term)
        {
            if (term.Length == 0) return index;
            while (index < snapshot.Length &&
                snapshot[index].ToString().IndexOf(term, StringComparison.OrdinalIgnoreCase) < 0) index++;
            return index;
        }

        private void ScrollToLatest()
        {
            if (!Follow.Checked || Entries.Items.Count == 0 || Entries.ClientSize.Height < 1) return;
            int shown = Math.Max(1, Entries.ClientSize.Height / Entries.ItemHeight);
            Entries.TopIndex = Math.Max(0, Entries.Items.Count - shown);
        }

        private void UpdateSize()
        {
            var total = Entries.Items.Count;
            if (total == 0) ShowEmptyState();
            if (feedback.Enabled) return;
            bool limited = snapshot.Length == ActivityJournal.Capacity;
            bool filtered = total < snapshot.Length;
            string count = filtered ? String.Format("{0:N0} de {1:N0}", total, snapshot.Length) : total.ToString("N0");
            string noun = snapshot.Length == 1 ? " evento" : " eventos";
            string detail = Follow.Checked ? (limited ? "  ·  limite atingido" : "") : "  ·  em pausa";
            string full = count + noun + detail;
            size.ForeColor = Follow.Checked ? Theme.Body : Theme.Amber;
            var caption = full;
            if (TextRenderer.MeasureText(caption, size.Font).Width > size.Width)
            {
                caption = count + (Follow.Checked ? noun : detail);
                if (TextRenderer.MeasureText(caption, size.Font).Width > size.Width) caption = count;
            }
            size.Text = caption;
            tips.SetToolTip(size, full + (limited ? " · Veja eventos anteriores no Histórico" : ""));
        }

        private void ShowEmptyState()
        {
            if (!String.IsNullOrWhiteSpace(Search.Text))
                empty.Display("\uE721", "Nenhum evento corresponde à busca", "Tente outro termo ou pressione Esc no campo de busca.");
            else if (!Follow.Checked)
                empty.Display("\uE769", "Visualização em pausa", "Marque Seguir ao vivo para acompanhar os próximos eventos.");
            else
                empty.Display("\uE9D9", "Ainda não há eventos", "Escolha uma pasta ou inicie uma verificação para acompanhar os logs.");
        }

        private void DrawEntry(object sender, DrawItemEventArgs args)
        {
            if (args.Index < 0 || args.Index >= Entries.Items.Count) return;
            bool selected = (args.State & DrawItemState.Selected) != 0;
            using (var brush = new SolidBrush(ActivityRow.Background(args.Index, selected)))
                args.Graphics.FillRectangle(brush, args.Bounds);
            PaintColumns(args.Graphics, args.Bounds, (ActivityEntry)Entries.Items[args.Index], selected);
            if (selected) ActivityRow.MarkSelection(args.Graphics, args.Bounds);
            if ((args.State & DrawItemState.Focus) != 0) args.DrawFocusRectangle();
        }

        private void PaintColumns(Graphics g, Rectangle line, ActivityEntry item, bool selected)
        {
            float scale = g.DpiX / 96f;
            int x1 = (int)(16*scale), x2 = (int)(144*scale), x3 = (int)(268*scale);
            int x4 = x3 + (int)((Entries.ClientSize.Width - x3) * 0.52);
            if (item == null)
            {
                Cell(g, line, x1, x2, "Horário", strong, Theme.Body);
                Cell(g, line, x2, x3, "Evento", strong, Theme.Body);
                Cell(g, line, x3, x4, "Arquivo", strong, Theme.Body);
                Cell(g, line, x4, line.Width, "Detalhe", strong, Theme.Body);
                return;
            }
            Cell(g, line, x1, x2, item.Time.ToString("HH:mm:ss.fff"), mono, Theme.Muted);
            Cell(g, line, x2, x3, item.Kind, strong, ActivityRow.ColorFor(item.Kind));
            Cell(g, line, x3, x4, item.Path.Length == 0 ? "—" : item.Path, mono,
                item.Path.Length == 0 ? Theme.Muted : Theme.Ink, true);
            Cell(g, line, x4, line.Width, item.Detail, Entries.Font, selected ? Theme.Ink : Theme.Body);
        }

        private static void Cell(Graphics graphics, Rectangle row, int start, int end, string text,
            Font font, Color color, bool path = false)
        {
            var flags = TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix | TextFormatFlags.SingleLine |
                        TextFormatFlags.NoPadding | TextFormatFlags.EndEllipsis | (path ? TextFormatFlags.PathEllipsis : 0);
            TextRenderer.DrawText(graphics, text, font,
                new Rectangle(start, row.Top, Math.Max(1, end-start-10), row.Height), color, flags);
        }

        private void ShowEntry()
        {
            var entry = Entries.SelectedItem as ActivityEntry;
            if (entry == null) return;
            using (var dialog = new DetailDialog("Detalhes do evento", entry.Kind, entry.Time.ToString("HH:mm:ss.fff"),
                entry.Detail, entry.Path, ActivityRow.ColorFor(entry.Kind))) dialog.ShowDialog(this);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing) { feedback.Dispose(); tips.Dispose(); actions.Dispose(); mono.Dispose(); strong.Dispose(); }
            base.Dispose(disposing);
        }

        private sealed class EventList : ListBox
        {
            protected override void OnResize(EventArgs args) { base.OnResize(args); Invalidate(); }
        }
    }
}

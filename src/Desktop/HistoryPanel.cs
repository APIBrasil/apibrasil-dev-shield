using System;
using System.Drawing;
using System.Linq;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace DevShield
{
    internal sealed class HistoryPanel : Panel
    {
        private const AnchorStyles TopRight = AnchorStyles.Top | AnchorStyles.Right;
        private const AnchorStyles Wide = TopRight | AnchorStyles.Left;
        private const AnchorStyles FillArea = Wide | AnchorStyles.Bottom;
        private readonly Panel side, main;
        private readonly ActivityNotice empty;
        private readonly Label heading, count, total;
        private readonly SectionButton[] tabs;
        private readonly Font strong = Theme.Face(10.5f, true);
        private readonly Font mono = new Font("Consolas", 10.5f);
        private readonly ImageList lineSize = new ImageList { ImageSize = new Size(1, 36) };
        private readonly Timer searchDelay = new Timer { Interval = 180 };
        private readonly ToolTip tips = new ToolTip();
        private HistoryStore source;
        private HistoryRun[] history = new HistoryRun[0];
        private HistoryData data;
        private ActivityEntry[] visible = new ActivityEntry[0];
        private string current = "";
        private bool binding, selectAfterSearch;
        private int revision;
        internal readonly ComboBox Folders;
        internal readonly ListBox Runs;
        internal readonly TextBox Search;
        internal readonly ListView Rows;
        internal readonly Button Reload, Erase, Details;
        internal readonly SectionButton Logs, Files, Packages, Alerts;
        internal readonly Label Summary, Notice;

        public HistoryPanel()
        {
            BackColor = Theme.Paper;
            Size = new Size(1144, 444);
            side = Theme.Place(this, new Panel { BackColor = Theme.Raised }, 0, 0, 288, Height);
            side.Anchor = AnchorStyles.Left | AnchorStyles.Top | AnchorStyles.Bottom;
            total = Theme.TextAt(side, "Varreduras salvas", 13, 8, 256, 32, 12, Theme.Ink, true);
            Folders = Theme.Place(side, new HistoryFolderFilter(), 15, 46, 258, 36);
            Runs = Theme.Place(side, new ListBox { BorderStyle = BorderStyle.None, IntegralHeight = false,
                BackColor = Theme.Raised, ForeColor = Theme.Ink, AccessibleName = "Varreduras salvas",
                DrawMode = DrawMode.OwnerDrawFixed, ItemHeight = 64, Font = Theme.Face(10.5f, false),
                Cursor = Cursors.Hand, FormattingEnabled = true }, 0, 92, side.Width, Height - 92);
            Runs.Anchor = FillArea;
            Runs.Format += (s,e) => {
                var run = e.ListItem as HistoryRun;
                if (run != null) e.Value = String.Format("{0:G}  {1}  {2}  {3}", run.Started, run.Kind, run.Folder, run.Status);
            };
            Runs.DrawItem += DrawRun;
            Folders.SelectedIndexChanged += (s,e) => {
                tips.SetToolTip(Folders, Folders.Text);
                if (!binding) BindRuns(0);
            };
            Runs.SelectedIndexChanged += (s,e) => { if (!binding) ReadSelection(); };

            main = Theme.Place(this, new Panel { BackColor = Theme.Paper }, side.Width, 0, Width - side.Width, Height);
            main.Anchor = FillArea;
            heading = Theme.Place(main, new FolderPath(), 15, 8, 540, 30);
            Summary = Theme.TextAt(main, "", 16, 36, 540, 24, 10.5f, Theme.Body);
            heading.Anchor = Summary.Anchor = Wide;
            Reload = Theme.ButtonAt(main, "Atualizar", 564, 14, 116, glyph: "\uE72C");
            Erase = Theme.ButtonAt(main, "Apagar histórico", 688, 14, 152);
            Reload.Anchor = Erase.Anchor = TopRight;
            Reload.Click += (s,e) => Open(source, current);
            Erase.Click += (s,e) => ConfirmErase();
            Erase.AccessibleDescription = "Apagar todo o histórico local de todas as pastas.";
            tips.SetToolTip(Erase, "Apagar todo o histórico local de todas as pastas");

            Logs = Tab(main, "Logs", 12, 68);
            Files = Tab(main, "Arquivos", 84, 96);
            Packages = Tab(main, "Pacotes", 184, 88);
            Alerts = Tab(main, "Alertas", 276, 84);
            tabs = new[] { Logs, Files, Packages, Alerts };
            Logs.Selected = true;
            Search = ActivitySearch.Place(main, 580, 68, 260, "Buscar na seção desta varredura", tips, SelectFirst);
            Search.Parent.Anchor = TopRight;
            Search.TextChanged += (s,e) => { if (data != null) Filter(); };
            Search.LostFocus += (s,e) => selectAfterSearch = false;
            searchDelay.Tick += (s,e) => ApplySearch();

            Rows = Theme.Place(main, new BufferedListView { AccessibleName = "Registros da varredura",
                View = View.Details, VirtualMode = true, FullRowSelect = true, MultiSelect = false,
                HeaderStyle = ColumnHeaderStyle.Nonclickable, BorderStyle = BorderStyle.None, OwnerDraw = true,
                AccessibleDescription = "Selecione um registro e pressione Enter para ver os detalhes.",
                HideSelection = false, Font = Theme.Face(10.5f, false), BackColor = Theme.Paper, ForeColor = Theme.Ink,
                SmallImageList = lineSize }, 0, 116, main.Width, Height - 172);
            Rows.Anchor = FillArea;
            Rows.RetrieveVirtualItem += (s,e) => e.Item = Row(e.ItemIndex);
            Rows.DrawColumnHeader += (s,e) => Cell(e.Graphics, e.Bounds, e.Header.Text, strong, Theme.Body, Theme.Raised);
            Rows.DrawSubItem += DrawCell;
            Rows.Resize += (s,e) => {
                ResizeColumns();
                if (Rows.IsHandleCreated) Rows.BeginInvoke((Action)ResizeColumns);
            };
            Rows.ItemActivate += (s,e) => ShowDetails();
            empty = Theme.Place(main, new ActivityNotice(), 16, Rows.Top, main.Width - 32, Rows.Height);
            empty.Anchor = FillArea;
            Notice = empty.Title;
            count = Theme.TextAt(main, "", 13, Height - 44, 676, 32, 10.5f, Theme.Muted);
            count.AccessibleRole = AccessibleRole.StatusBar;
            count.Anchor = AnchorStyles.Left | AnchorStyles.Right | AnchorStyles.Bottom;
            Details = Theme.ButtonAt(main, "Ver detalhes", main.Width - 148, Height - 48, 132);
            Details.Anchor = AnchorStyles.Bottom | AnchorStyles.Right;
            Details.Click += (s,e) => ShowDetails();
            tips.SetToolTip(Details, "Ver detalhes do registro selecionado (Enter)");
            Rows.SelectedIndexChanged += (s,e) => Details.Enabled = Rows.SelectedIndices.Count > 0;
            Rows.VirtualItemsSelectionRangeChanged += (s,e) => Details.Enabled = Rows.SelectedIndices.Count > 0;
            Open(null, "");
        }

        private SectionButton Tab(Control parent, string title, int x, int width)
        {
            var tab = Theme.Place(parent, new SectionButton(title) { BackColor = Theme.Paper, Selected = false },
                x, 66, width, 46);
            tab.FlatAppearance.MouseOverBackColor = Theme.Raised;
            tab.Click += (s,e) => {
                if (tab.Selected) return;
                foreach (var item in tabs) item.Selected = item == tab;
                Filter();
            };
            return tab;
        }

        protected override bool ProcessCmdKey(ref Message msg, Keys keyData)
        {
            if (keyData == Keys.Left || keyData == Keys.Right)
            {
                int currentTab = Array.FindIndex(tabs, tab => tab.Focused);
                if (currentTab >= 0)
                {
                    var next = tabs[(currentTab + (keyData == Keys.Left ? -1 : 1) + tabs.Length) % tabs.Length];
                    next.Focus();
                    next.PerformClick();
                    return true;
                }
            }
            return base.ProcessCmdKey(ref msg, keyData);
        }

        private static string Folder(string path)
        {
            return (path ?? "").TrimEnd('\\', '/');
        }

        private string SelectedFolder
        {
            get { return Folders.SelectedIndex > 0 ? Folder((string)Folders.SelectedItem) : ""; }
        }

        // Os lotes do SQLite podem terminar fora de ordem, inclusive após trocar de pasta.
        private void Query<T>(Func<T> work, Action<T> apply)
        {
            int request = ++revision;
            if (IsDisposed || Handle == IntPtr.Zero) return;
            Task.Run(() => {
                T result;
                try { result = work(); }
                catch (Exception) { result = default(T); }
                try
                {
                    BeginInvoke((Action)(() => {
                        if (!IsDisposed && request == revision) apply(result);
                    }));
                }
                catch (InvalidOperationException) { /* A janela já foi encerrada. */ }
            });
        }

        public void Open(HistoryStore store, string currentFolder)
        {
            bool keep = source == store && String.Equals(current, Folder(currentFolder), StringComparison.OrdinalIgnoreCase);
            var selected = keep ? Runs.SelectedItem as HistoryRun : null;
            current = Folder(currentFolder);
            var folder = keep && Folders.SelectedIndex >= 0 ? SelectedFolder : current;
            source = store;
            revision++;
            Reset(store == null ? "Histórico local indisponível" : "Carregando varreduras…", selected != null);
            if (store == null) return;
            Query(() => store.Runs(), result => BindHistory(result, folder, selected == null ? 0 : selected.Id));
        }

        private void BindHistory(HistoryRun[] result, string folder, long selectedId)
        {
            Reload.Enabled = true;
            ShowHistory(result != null && result.Length > 0);
            if (result == null)
            {
                Message("Não foi possível consultar o histórico", "Clique em Atualizar para tentar novamente.", true);
                return;
            }
            if (result.Length == 0)
            {
                Message("Nenhuma varredura salva", "Verifique uma pasta e clique em Atualizar para consultar os registros.");
                return;
            }
            history = result;
            binding = true;
            var folders = history.Select(r => r.Folder).Where(p => !String.IsNullOrWhiteSpace(p))
                .GroupBy(Folder, StringComparer.OrdinalIgnoreCase).Select(group => group.First())
                .OrderBy(p => p, StringComparer.OrdinalIgnoreCase).ToArray();
            Folders.Items.Add("Todas as pastas");
            Folders.Items.AddRange(folders);
            Folders.SelectedIndex = 1 + Array.FindIndex(folders, p =>
                String.Equals(Folder(p), folder, StringComparison.OrdinalIgnoreCase));
            binding = false;
            Folders.Enabled = Runs.Enabled = Erase.Enabled = true;
            BindRuns(selectedId);
        }

        private void ShowHistory(bool available)
        {
            side.Visible = Search.Parent.Visible = Erase.Visible = available;
            foreach (var tab in tabs) tab.Visible = available;
            int left = available ? side.Width : 0;
            main.SetBounds(left, 0, Width - left, Height);
            int gap = (main.Width - Erase.Right) / 2;
            Reload.Left = (available ? Erase.Left - gap : Erase.Right) - Reload.Width;
        }

        private void Reset(string message, bool refreshing = false)
        {
            binding = true;
            Reload.Enabled = Folders.Enabled = Runs.Enabled = Erase.Enabled = false;
            Reload.Visible = source != null;
            history = new HistoryRun[0];
            Folders.Items.Clear();
            tips.SetToolTip(Folders, "");
            Runs.Items.Clear();
            total.Text = "Varreduras salvas";
            heading.Text = "Histórico local";
            Summary.Text = "";
            tips.SetToolTip(heading, "");
            tips.SetToolTip(Summary, "");
            binding = false;
            if (!refreshing) ShowHistory(false);
            Message(message);
        }

        private void BindRuns(long id)
        {
            string folder = SelectedFolder;
            var runs = history.Where(r => folder.Length == 0 ||
                String.Equals(Folder(r.Folder), folder, StringComparison.OrdinalIgnoreCase)).ToArray();
            binding = true;
            Runs.BeginUpdate();
            Runs.Items.Clear();
            Runs.Items.AddRange(runs);
            Runs.SelectedIndex = Math.Max(0, Array.FindIndex(runs, r => r.Id == id));
            Runs.EndUpdate();
            binding = false;
            total.Text = runs.Length == 1 ? "1 varredura salva" : runs.Length.ToString("N0") + " varreduras salvas";
            ReadSelection();
        }

        private static string Title(HistoryRun run)
        {
            return String.IsNullOrWhiteSpace(run.Folder) ? "Monitor sem pasta selecionada" : run.Folder;
        }

        private void ReadSelection()
        {
            var run = Runs.SelectedItem as HistoryRun;
            if (run == null) return;
            Message("Carregando registros…");
            heading.Text = Title(run);
            Summary.Text = String.Join(" · ", run.Status, Quantity(run.FileCount, "arquivo"),
                Quantity(run.PackageCount, "pacote"), Quantity(run.AlertCount, "alerta"));
            if (run.Incomplete > 0) Summary.Text += " · " + Quantity(run.Incomplete, "incompleto");
            tips.SetToolTip(heading, heading.Text);
            tips.SetToolTip(Summary, Summary.Text);
            var store = source;
            Query(() => store.Read(run.Id), BindData);
        }

        private static string Quantity(int size, string name)
        {
            return size.ToString("N0") + " " + name + (size == 1 ? "" : "s");
        }

        private void BindData(HistoryData result)
        {
            if (result == null)
            {
                Message("Não foi possível abrir esta varredura", "Atualize o histórico e tente novamente.", true);
                return;
            }
            data = result;
            foreach (var tab in tabs) tab.Enabled = true;
            Search.Parent.Enabled = true;
            Filter();
        }

        private void Message(string message, string help = "", bool error = false)
        {
            data = null;
            selectAfterSearch = false;
            searchDelay.Stop();
            foreach (var tab in tabs) tab.Enabled = false;
            Search.Parent.Enabled = false;
            ShowRows(new ActivityEntry[0]);
            count.Text = "";
            empty.Display(error ? "\uE7BA" : "\uE81C", message, help, error);
        }

        private ActivityEntry[] Entries()
        {
            if (Logs.Selected) return data.Logs;
            if (Files.Selected) return data.Files;
            if (Packages.Selected) return data.Packages;
            return data.Alerts;
        }

        private void Filter()
        {
            revision++;
            selectAfterSearch = false;
            searchDelay.Stop();
            if (String.IsNullOrWhiteSpace(Search.Text)) ShowRows(Entries());
            else
            {
                ShowRows(new ActivityEntry[0]);
                empty.Display("\uE721", "Buscando…", "");
                count.Text = "";
                searchDelay.Start();
            }
        }

        private void SelectFirst()
        {
            if (data == null) return;
            if (Rows.VirtualListSize == 0)
            {
                // Enter pode chegar antes do timer ou durante a filtragem em segundo plano.
                selectAfterSearch = true;
                if (searchDelay.Enabled) ApplySearch();
                return;
            }
            Rows.Focus();
            Rows.SelectedIndices.Add(0);
            Rows.Items[0].Focused = true;
            Rows.EnsureVisible(0);
        }

        private void ApplySearch()
        {
            searchDelay.Stop();
            if (data == null) return;
            var entries = Entries();
            string term = Search.Text.Trim();
            Query(() => entries.Where(entry => entry.ToString().IndexOf(term, StringComparison.OrdinalIgnoreCase) >= 0)
                .ToArray(), result => {
                if (result == null)
                {
                    Message("Não foi possível realizar a busca", "Atualize o histórico e tente novamente.", true);
                    return;
                }
                ShowRows(result);
                if (selectAfterSearch && result.Length > 0 && Search.Focused) SelectFirst();
                selectAfterSearch = false;
            });
        }

        private void ShowRows(ActivityEntry[] items)
        {
            Rows.Visible = items.Length != 0;
            Rows.BeginUpdate();
            Rows.SelectedIndices.Clear();
            Rows.VirtualListSize = 0;
            visible = items;
            Rows.Columns.Clear();
            if (Logs.Selected) Rows.Columns.Add("Horário");
            Rows.Columns.Add(Logs.Selected ? "Evento" : Packages.Selected ? "Origem" : "Tipo");
            Rows.Columns.Add("Arquivo");
            Rows.Columns.Add(Packages.Selected ? "Pacote e versão" : "Detalhe");
            ResizeColumns();
            Rows.VirtualListSize = items.Length;
            Rows.EndUpdate();
            Details.Enabled = false;
            Details.Visible = items.Length != 0;
            empty.Visible = items.Length == 0;
            if (items.Length == 0 && data != null)
            {
                if (!String.IsNullOrWhiteSpace(Search.Text))
                    empty.Display("\uE721", "Nenhum resultado nesta seção",
                        "Tente outro termo ou pressione Esc no campo de busca.");
                else
                    empty.Display("\uE81C", "Nenhum registro em " + tabs.First(tab => tab.Selected).Text,
                        "Escolha outra seção ou selecione uma varredura diferente.");
            }
            int size = data == null ? 0 : Entries().Length;
            count.Text = size == items.Length ? Quantity(size, "registro") :
                String.Format("{0:N0} de {1:N0} registros", items.Length, size);
        }

        private ListViewItem Row(int index)
        {
            if (index < 0 || index >= visible.Length) return new ListViewItem();
            var item = visible[index];
            string path = item.Path.Length == 0 ? "—" : item.Path;
            return new ListViewItem(Logs.Selected ? new[] { item.Time.ToString("HH:mm:ss"), item.Kind, path, item.Detail }
                : new[] { item.Kind, path, item.Detail });
        }

        private void ResizeColumns()
        {
            if (Rows.IsDisposed || Rows.Columns.Count < 3) return;
            int width = Math.Max(300, Rows.Width - SystemInformation.VerticalScrollBarWidth - 2);
            int first = Rows.Columns.Count - 3;
            // Sem reduzir a última coluna antes do ajuste, a lista virtual mantém a rolagem da largura anterior.
            Rows.Columns[first + 2].Width = 1;
            if (first == 1) Rows.Columns[0].Width = width * 15 / 100;
            Rows.Columns[first].Width = width * 16 / 100;
            Rows.Columns[first + 1].Width = width * (first == 1 ? 29 : 38) / 100;
            Rows.Columns[first + 2].Width = -2;
        }

        private void DrawRun(object sender, DrawItemEventArgs e)
        {
            if (e.Index < 0 || e.Index >= Runs.Items.Count) return;
            var run = (HistoryRun)Runs.Items[e.Index];
            bool selected = (e.State & DrawItemState.Selected) != 0;
            var g = e.Graphics;
            var area = Rectangle.Inflate(e.Bounds, -e.Bounds.Height / 4, -e.Bounds.Height / 8);
            using (var fill = new SolidBrush(selected ? Theme.Selected : Theme.Raised))
                g.FillRectangle(fill, e.Bounds);
            int half = area.Height / 2;
            int dateWidth = area.Width * 3 / 5;
            const TextFormatFlags flags = TextFormatFlags.NoPadding | TextFormatFlags.SingleLine |
                TextFormatFlags.NoPrefix | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis;
            TextRenderer.DrawText(g, run.Started.ToString("dd/MM/yyyy  HH:mm:ss"), strong,
                new Rectangle(area.Left, area.Top, dateWidth, half), Theme.Ink, flags);
            TextRenderer.DrawText(g, run.Kind, strong,
                new Rectangle(area.Left + dateWidth, area.Top, area.Width - dateWidth, half),
                selected ? Theme.Accent : Theme.Muted, flags | TextFormatFlags.Right);
            TextRenderer.DrawText(g, Title(run), Runs.Font, new Rectangle(area.Left, area.Top + half, area.Width, half),
                selected ? Theme.Body : Theme.Muted, flags | TextFormatFlags.PathEllipsis);
            if (selected) ActivityRow.MarkSelection(g, e.Bounds);
            if ((e.State & DrawItemState.Focus) != 0) e.DrawFocusRectangle();
        }

        private void DrawCell(object sender, DrawListViewSubItemEventArgs e)
        {
            bool path = e.ColumnIndex == Rows.Columns.Count - 2;
            bool kind = e.ColumnIndex == Rows.Columns.Count - 3;
            bool time = Logs.Selected && e.ColumnIndex == 0;
            var color = kind ? ActivityRow.ColorFor(e.SubItem.Text) :
                time ? Theme.Muted : path || e.Item.Selected ? Theme.Ink : Theme.Body;
            Cell(e.Graphics, e.Bounds, e.SubItem.Text, kind ? strong : path || time ? mono : Rows.Font, color,
                ActivityRow.Background(e.ItemIndex, e.Item.Selected), path);
            if (e.Item.Selected && e.ColumnIndex == 0) ActivityRow.MarkSelection(e.Graphics, e.Bounds);
        }

        private static void Cell(Graphics graphics, Rectangle bounds, string text, Font font, Color color,
            Color background, bool path = false)
        {
            using (var brush = new SolidBrush(background)) graphics.FillRectangle(brush, bounds);
            bounds.Inflate(-(int)Math.Round(12 * graphics.DpiX / 96f), 0);
            if (bounds.Width < 1) return;
            TextRenderer.DrawText(graphics, text, font, bounds, color, TextFormatFlags.SingleLine |
                TextFormatFlags.NoPrefix | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPadding |
                TextFormatFlags.EndEllipsis | (path ? TextFormatFlags.PathEllipsis : 0));
        }

        private void ShowDetails()
        {
            if (Rows.SelectedIndices.Count == 0) return;
            var entry = visible[Rows.SelectedIndices[0]];
            string timestamp = Files.Selected || Packages.Selected ? "Última leitura em " : "Registro de ";
            using (var dialog = new DetailDialog("Detalhes do registro", entry.Kind,
                timestamp + entry.Time.ToString("dd/MM/yyyy HH:mm:ss"), entry.Detail, entry.Path,
                ActivityRow.ColorFor(entry.Kind))) dialog.ShowDialog(this);
        }

        private void ConfirmErase()
        {
            if (MessageBox.Show(this, "Apagar permanentemente o histórico local de todas as pastas?\n\n" +
                "Todas as varreduras, logs, listas de arquivos, pacotes e alertas salvos serão apagados. " +
                "Os arquivos dos projetos e os logs ao vivo serão preservados. Verificações em andamento " +
                "serão salvas quando terminarem.", "Apagar todo o histórico",
                MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;
            var store = source;
            Reset("Apagando o histórico local…");
            Search.Clear();
            Query(() => store.Clear(), ok => {
                if (ok) Open(store, current);
                else
                {
                    Reload.Enabled = true;
                    Message("Não foi possível apagar o histórico", "Atualize o histórico e tente novamente.", true);
                }
            });
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                revision++;
                searchDelay.Dispose();
                tips.Dispose();
                strong.Dispose();
                mono.Dispose();
                lineSize.Dispose();
            }
            base.Dispose(disposing);
        }
    }
}

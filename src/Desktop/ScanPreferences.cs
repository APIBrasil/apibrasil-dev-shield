using System;
using System.Drawing;
using System.Linq;
using System.Windows.Forms;

namespace DevShield
{
    // O botão Aplicar devolve um rascunho. Só Salvar na janela principal altera o monitor.
    internal sealed class ScanPreferences : Form
    {
        private readonly NumericUpDown parallelism, cpu, memory;
        private readonly CheckBox economy;
        private readonly ListBox folders;
        private readonly Label selection;
        private readonly Button remove;

        public ScanPreferences(Settings original)
        {
            SuspendLayout();
            var body = new DialogBody(this, "Desempenho e exclusões", "\uE9D9", 840);
            body.Section("Leitura de arquivos");
            body.Paragraph("O monitor e a varredura manual compartilham estes recursos.");
            parallelism = Number(body, "Arquivos em paralelo", 1, ScanBudget.MaxWorkers, original.Parallelism);
            economy = body.Row(new DialogCheckBox {
                Text = "Modo econômico", Checked = original.EconomyMode, ForeColor = Theme.Ink,
                AutoSize = true, MinimumSize = new Size(0, 36), Font = Theme.Face(10.5f, true), Cursor = Cursors.Hand
            }, 8);
            economy.AccessibleDescription = "Reduz a leitura e faz pausas ao atingir as metas. " +
                "O aplicativo pode ultrapassá-las por alguns instantes.";
            body.Paragraph(economy.AccessibleDescription, 0, 32);
            cpu = Number(body, "Meta de CPU (%)", 1, 100, original.CpuPercent);
            memory = Number(body, "Meta de memória (MiB)", ScanBudget.MinMemory, ScanBudget.MaxMemory, original.MemoryMiB);
            memory.Increment = 64;
            cpu.Enabled = memory.Enabled = economy.Checked;
            economy.CheckedChanged += (s,e) => cpu.Enabled = memory.Enabled = economy.Checked;

            body.Section("Pastas ignoradas", true);
            body.Paragraph("O monitor e a varredura manual pulam estas pastas e suas subpastas. " +
                "Os comandos do terminal continuam verificando o destino solicitado.");
            folders = body.Row(new ListBox {
                AccessibleName = "Pastas ignoradas", BackColor = Theme.Raised, ForeColor = Theme.Ink,
                BorderStyle = BorderStyle.None, Font = Theme.Face(10.5f, false), IntegralHeight = false,
                Height = 96, FormattingEnabled = true
            }, 12);
            folders.Format += (s,e) => e.Value = ActivityEntry.SafeText(e.ListItem as string, 500);
            folders.Items.AddRange(original.ExcludedFolders);
            selection = body.Paragraph("");
            selection.AccessibleRole = AccessibleRole.StatusBar;
            var actions = body.Actions();
            var add = Theme.ButtonAt(actions, "Adicionar pasta", 0, 0, 180, glyph: Theme.FolderIcon);
            remove = Theme.ButtonAt(actions, "Remover", 0, 0, 116);
            add.Click += (s,e) => AddFolder();
            remove.Click += (s,e) => RemoveFolder();
            folders.SelectedIndexChanged += (s,e) => DescribeSelection();
            if (folders.Items.Count > 0) folders.SelectedIndex = 0;
            DescribeSelection();
            var footer = DialogFields.Footer(this);
            var cancel = DialogFields.FooterButton(footer, "Cancelar", 124, 144);
            var apply = DialogFields.FooterButton(footer, "Aplicar", 132, primary: true);
            CancelButton = cancel;
            AcceptButton = apply;
            cancel.DialogResult = DialogResult.Cancel;
            apply.DialogResult = DialogResult.OK;
            ActiveControl = parallelism;
            ResumeLayout(true);
        }

        private static NumericUpDown Number(DialogBody body, string label, int min, int max, int value)
        {
            body.Paragraph(label, 8).ForeColor = Theme.Body;
            var input = body.Row(new NumericUpDown {
                AccessibleName = label, Minimum = min, Maximum = max, Value = value,
                ForeColor = Theme.Ink, BackColor = Theme.Raised, BorderStyle = BorderStyle.FixedSingle,
                Width = 136, Font = Theme.Face(11, false)
            }, 4);
            input.Anchor = AnchorStyles.Left;
            return input;
        }

        private void AddFolder()
        {
            using (var picker = new FolderBrowserDialog { ShowNewFolderButton = false,
                Description = "Escolha uma pasta local para ignorar nas varreduras" })
            {
                if (picker.ShowDialog(this) != DialogResult.OK) return;
                string path = picker.SelectedPath;
                try
                {
                    if (!FolderIndex.IsLocal(path)) throw new System.IO.InvalidDataException();
                }
                catch (Exception error)
                {
                    if (!LocalSource.Unavailable(error)) throw;
                    MessageBox.Show(this, "Escolha uma pasta local acessível, sem links ou junções.", "Pasta indisponível");
                    return;
                }
                int existing = folders.FindStringExact(path);
                folders.SelectedIndex = existing >= 0 ? existing : folders.Items.Add(path);
                DescribeSelection();
                folders.Focus();
            }
        }

        private void RemoveFolder()
        {
            int index = folders.SelectedIndex;
            if (index < 0) return;
            folders.Items.RemoveAt(index);
            if (folders.Items.Count > 0) folders.SelectedIndex = Math.Min(index, folders.Items.Count - 1);
            DescribeSelection();
        }

        private void DescribeSelection()
        {
            folders.Visible = folders.Items.Count != 0;
            remove.Enabled = folders.SelectedIndex >= 0;
            selection.Text = remove.Enabled ? ActivityEntry.SafeText((string)folders.SelectedItem, 500) :
                folders.Items.Count == 0 ? "Nenhuma pasta ignorada." : "Selecione uma pasta para ver o caminho.";
        }

        internal void ApplyTo(Settings target)
        {
            target.Parallelism = (int)parallelism.Value;
            target.CpuPercent = (int)cpu.Value;
            target.MemoryMiB = (int)memory.Value;
            target.EconomyMode = economy.Checked;
            target.ExcludedFolders = folders.Items.Cast<string>().ToArray();
        }
    }
}

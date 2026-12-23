using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace DevShield
{
    internal sealed class ScanDialog : Form
    {
        private sealed class DrivePicker : PanelFilter
        {
            public DrivePicker() : base("Unidade de disco") { }
        }

        private Settings settings;
        private readonly PackageQuarantine vault;
        private readonly Func<Settings, ManualScan> createScan;
        private readonly Panel options;
        private readonly ScanResultsPanel results;
        private readonly Button browse, close, manage, openPdf;
        private readonly Label allDrives, policy, status, guidance;
        private string TargetHint
        {
            get
            {
                int count = settings.ExcludedFolders.Length;
                return count == 0 ? "A varredura lê arquivos de projeto compatíveis e mantém a pasta monitorada." :
                    (count == 1 ? "1 pasta ignorada" : count + " pastas ignoradas") +
                    ". Confira em Fontes e ajustes > Desempenho e exclusões.";
            }
        }
        private readonly System.Windows.Forms.Timer timer = new System.Windows.Forms.Timer { Interval = 250 };
        private CancellationTokenSource pending;
        private ManualScan scan;
        private Task execution;
        private bool stopping;
        private int revision;
        private string[] available = new string[0];
        internal readonly RadioButton Folder, Drive, Computer;
        internal readonly ComboBox Drives;
        internal readonly TextBox FolderPath;
        internal readonly CheckBox Quarantine, Pdf, Osv;
        internal readonly Button StartScan;
        internal ManualScanResult Result { get; private set; }
        internal bool Scanning { get { return pending != null; } }
        internal event Action<ManualScanResult> BackgroundCompleted;

        internal void UpdateSettings(Settings updated)
        {
            if (settings.Osv != updated.Osv) Osv.Checked = updated.Osv;
            settings = updated.Copy();
            if (!Scanning) guidance.Text = TargetHint;
        }

        internal ScanDialog(Settings original, SettingsStore store, Func<Settings, ManualScan> createScan)
        {
            settings = original.Copy();
            this.createScan = createScan;
            vault = new PackageQuarantine(store.DataDirectory);
            SuspendLayout();
            Theme.Setup(this, "Escanear", 744, 592);
            StartPosition = FormStartPosition.CenterParent;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MinimizeBox = MaximizeBox = ShowInTaskbar = false;
            DialogFields.Header(this, "\uE721", "Escanear projetos");
            options = Theme.Place(this, new Panel(), 0, 72, 744, 384);
            Theme.TextAt(options, "Onde escanear?", 26, 12, 692, 32, 12, Theme.Ink, true);
            Folder = Choice("Pasta", 26, 156);
            Drive = Choice("Unidade de disco", 194, 222);
            Computer = Choice("PC completo", 428, 208);
            FolderPath = DialogFields.Input(options, "Pasta a escanear", original.Folder, 26, 90, 528,
                hint: @"Escolha uma pasta ou digite o caminho local");
            browse = Theme.ButtonAt(options, "Procurar…", 566, 90, 152, glyph: "\uE838");
            Drives = Theme.Place(options, new DrivePicker(), 26, 93, 250, 36);
            allDrives = Theme.TextAt(options, "", 26, 90, 692, 39, 10.5f, Theme.Body);
            guidance = Theme.TextAt(options, TargetHint, 26, 132, 692, 32, 10, Theme.Muted);

            Osv = Toggle("Consultar CVEs e malware no OSV", 180, original.Osv);
            Osv.AccessibleDescription = "Envia nome, versão e ecossistema ao OSV, inclusive de pacotes privados.";
            Theme.TextAt(options, Osv.AccessibleDescription, 60, 211, 656, 25, 10, Theme.Muted);
            Quarantine = Toggle("Enviar malware para a quarentena automaticamente", 248, true);
            policy = Theme.TextAt(options, "", 60, 279, 656, 25, 10, Theme.Muted);
            Pdf = Toggle("Gerar relatório em PDF ao concluir", 316, true);
            Theme.TextAt(options, "Separa os alertas por gravidade e destaca as CVEs de cada nível.",
                60, 347, 656, 25, 10, Theme.Muted);
            status = Theme.TextAt(this, "", 26, 456, 692, 52, 10.5f, Theme.Sky);
            status.AccessibleRole = AccessibleRole.StatusBar;
            results = Theme.Place(this, new ScanResultsPanel { Visible = false }, 0, 72, 744, 440);
            var footer = DialogFields.Footer(this);
            manage = Theme.ButtonAt(footer, "Quarentena", 26, 20, 152, glyph: "\uE72E");
            openPdf = Theme.ButtonAt(footer, "Abrir PDF", 190, 20, 132, glyph: "\uE8A5");
            openPdf.Visible = false;
            close = Theme.ButtonAt(footer, "Fechar", 402, 20, 120);
            StartScan = Theme.ButtonAt(footer, "Iniciar", 534, 20, 184, true, "\uE768");
            CancelButton = close;
            AcceptButton = StartScan;
            Folder.CheckedChanged += (s,e) => { if (Folder.Checked) UpdateTarget(); };
            Drive.CheckedChanged += (s,e) => { if (Drive.Checked) UpdateTarget(); };
            Computer.CheckedChanged += (s,e) => { if (Computer.Checked) UpdateTarget(); };
            FolderPath.TextChanged += (s,e) => UpdateTarget();
            Osv.CheckedChanged += (s,e) => ExplainIsolation();
            Quarantine.CheckedChanged += (s,e) => ExplainIsolation();
            browse.Click += (s,e) => ChooseFolder();
            manage.Click += (s,e) => { using (var dialog = new QuarantineDialog(vault)) dialog.ShowDialog(this); };
            openPdf.Click += (s,e) => OpenPdf();
            close.Click += (s,e) => { if (pending == null) Close(); else CancelReading(); };
            StartScan.Click += (s,e) => { if (Result == null) execution = Run(); else Configure(); };
            timer.Tick += (s,e) => ShowProgress();
            Folder.Checked = true;
            ExplainIsolation();
            ResumeLayout(true);
        }

        private RadioButton Choice(string text, int x, int width)
        {
            return Theme.Place(options, new DialogRadioButton { Text = text, Cursor = Cursors.Hand,
                Font = Theme.Face(10.5f, false) }, x, 44, width, 38);
        }

        private CheckBox Toggle(string text, int y, bool active)
        {
            return Theme.Place(options, new DialogCheckBox { Text = text, Checked = active, ForeColor = Theme.Ink,
                Cursor = Cursors.Hand, Font = Theme.Face(10.5f, true) }, 26, y, 692, 32);
        }

        private void ExplainIsolation()
        {
            bool unavailable = Quarantine.Checked && !Osv.Checked;
            policy.ForeColor = unavailable ? Theme.Amber : Theme.Muted;
            policy.Text = unavailable ? "Ative a consulta ao OSV para identificar pacotes maliciosos e isolá-los." :
                "Só isola pacotes npm instalados e identificados pelo OSV. Você pode restaurá-los.";
            Quarantine.AccessibleDescription = policy.Text;
        }

        private async void UpdateTarget()
        {
            int request = ++revision;
            status.Text = "";
            FolderPath.Parent.Visible = browse.Visible = Folder.Checked;
            Drives.Visible = Drive.Checked;
            allDrives.Visible = Computer.Checked;
            if (Folder.Checked)
            {
                StartScan.Enabled = !String.IsNullOrWhiteSpace(FolderPath.Text);
                return;
            }
            var selected = Drives.SelectedItem;
            Drives.Items.Clear();
            StartScan.Enabled = false;
            allDrives.Text = "Verificando as unidades disponíveis…";
            string[] drives;
            try { drives = await Task.Run(() => ManualScanOptions.LocalDrives()); }
            catch (Exception error)
            {
                if (!LocalSource.Unavailable(error)) throw;
                drives = new string[0];
            }
            if (IsDisposed || request != revision) return;
            available = drives;
            Drives.Items.AddRange(available);
            StartScan.Enabled = Drives.Items.Count > 0;
            if (!StartScan.Enabled)
            {
                status.ForeColor = Theme.Amber;
                status.Text = "Nenhuma unidade local disponível. Confira a conexão do disco.";
                allDrives.Text = "";
                return;
            }
            Drives.SelectedIndex = selected != null && Drives.Items.Contains(selected) ? Drives.Items.IndexOf(selected) : 0;
            allDrives.Text = "Unidades locais e removíveis disponíveis   " + String.Join("   ", drives);
        }

        private void ChooseFolder()
        {
            using (var picker = new FolderBrowserDialog { Description = "Escolha a pasta que deseja escanear",
                SelectedPath = FolderPath.Text.Trim(), ShowNewFolderButton = false })
                if (picker.ShowDialog(this) == DialogResult.OK) FolderPath.Text = picker.SelectedPath;
        }

        internal ManualScanOptions Selection()
        {
            return new ManualScanOptions {
                Scope = Computer.Checked ? ScanScope.Computer : Drive.Checked ? ScanScope.Drive : ScanScope.Folder,
                Target = Folder.Checked ? FolderPath.Text.Trim() : Drives.SelectedItem as string,
                Quarantine = Quarantine.Checked, Pdf = Pdf.Checked
            };
        }

        private void Configure()
        {
            Result = null;
            results.Visible = openPdf.Visible = false;
            results.Clear();
            options.Visible = status.Visible = true;
            StartScan.Text = StartScan.AccessibleName = "Iniciar";
            ((ActionButton)StartScan).Glyph = "\uE768";
            AcceptButton = StartScan;
            UpdateTarget();
        }

        private async Task Run()
        {
            if (pending != null) return;
            var selection = Selection();
            var drives = available;
            settings.Osv = Osv.Checked;
            scan = createScan(settings);
            var source = new CancellationTokenSource();
            pending = source;
            foreach (Control item in options.Controls)
                if (!(item is Label)) item.Enabled = false;
            StartScan.Enabled = manage.Enabled = false;
            guidance.Text = "O X mantém a varredura em segundo plano. Clique em Escanear para acompanhar.";
            status.ForeColor = Theme.Sky;
            close.Text = close.AccessibleName = "Cancelar";
            close.Focus();
            ShowProgress();
            timer.Start();
            try
            {
                var completed = await Task.Run(() => scan.Run(selection, source.Token, drives));
                if (IsDisposed) return;
                options.Visible = status.Visible = false;
                results.Visible = true;
                results.Display(completed);
                Result = completed;
                openPdf.Visible = completed.PdfPath != null;
                StartScan.Text = StartScan.AccessibleName = "Nova varredura";
                ((ActionButton)StartScan).Glyph = "\uE72C";
                AcceptButton = null;
            }
            catch (OperationCanceledException)
            {
                if (!IsDisposed)
                {
                    status.ForeColor = Theme.Sky;
                    status.Text = "Varredura cancelada. Nenhum pacote foi movido.";
                }
            }
            catch (Exception error)
            {
                if (IsDisposed) return;
                status.ForeColor = Theme.Amber;
                status.Text = LocalSource.Unavailable(error)
                    ? "Não foi possível ler o destino. Escolha uma pasta ou unidade local acessível, sem links."
                    : "Não foi possível concluir a varredura. Confira o destino e a quarentena antes de tentar de novo.";
            }
            finally
            {
                bool canceled = source.IsCancellationRequested;
                pending = null;
                source.Dispose();
                if (!IsDisposed)
                {
                    timer.Stop();
                    guidance.Text = TargetHint;
                    options.Visible = status.Visible = Result == null;
                    results.Visible = Result != null;
                    foreach (Control item in options.Controls) item.Enabled = true;
                    manage.Enabled = StartScan.Enabled = close.Enabled = true;
                    close.Text = close.AccessibleName = "Fechar";
                    if (!Visible && !stopping && !canceled && BackgroundCompleted != null)
                        BackgroundCompleted(Result);
                }
            }
        }

        private void ShowProgress()
        {
            if (pending == null) return;
            close.Enabled = !scan.Finishing && !pending.IsCancellationRequested;
            status.Text = pending.IsCancellationRequested ? "Cancelando a leitura…" : scan.Status();
        }

        internal async Task StopAsync()
        {
            if (pending == null) return;
            stopping = true;
            CancelReading();
            await execution;
        }

        private void CancelReading()
        {
            if (!scan.Finishing) pending.Cancel();
            ShowProgress();
        }

        private void OpenPdf()
        {
            try
            {
                using (LocalSource.Open(Result.PdfPath))
                    Process.Start(new ProcessStartInfo(Result.PdfPath) { UseShellExecute = true });
            }
            catch (Exception error)
            {
                if (!LocalSource.Unavailable(error) && !(error is Win32Exception)) throw;
                MessageBox.Show(this, "Confira o leitor de PDF e o arquivo em\r\n" + Result.PdfPath, "Não foi possível abrir o PDF");
            }
        }

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            if (pending != null && e.CloseReason == CloseReason.UserClosing)
            {
                e.Cancel = true;
                Hide();
            }
            base.OnFormClosing(e);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                timer.Dispose();
                if (pending != null && !scan.Finishing) pending.Cancel();
            }
            base.Dispose(disposing);
        }
    }
}

using System;
using System.Collections.Generic;
using System.IO;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace DevShield
{
    internal sealed partial class ShieldContext : ApplicationContext
    {
        private readonly SettingsStore store;
        private readonly HistoryRecorder history;
        private readonly Func<IEnumerable<Package>, CancellationToken, Dictionary<string,string[]>> query;
        private readonly System.Windows.Forms.Timer timer = new System.Windows.Forms.Timer { Interval = 250 };
        private readonly NotifyIcon tray;
        private readonly ToolStripItem pauseItem;
        private readonly FeedUpdater updater;
        private readonly HttpClient http;
        internal Func<string, bool> ConfirmRepair { get; set; }
        private Preferences preferences;
        private ScanDialog scanDialog;
        private bool scanNotice;
        private bool refreshList;
        private bool started;
        private Settings settings;
        private FolderChanges changes;
        private FolderChanges extensionChanges;
        private Inspection inspection;
        private AlertChanges notices = new AlertChanges();
        private CancellationTokenSource pending;
        private EventWaitHandle signal;
        private DateTime nextScan;
        private bool closed;
        public readonly Dashboard View = new Dashboard();
        public bool Paused { get; private set; }
        public bool Busy { get { return pending != null; } }

        internal event Action<int> NewAlerts;

        public ShieldContext(SettingsStore store, bool enableTray,
            Func<IEnumerable<Package>, CancellationToken, Dictionary<string,string[]>> query = null, FeedUpdater feed = null,
            HttpClient http = null)
        {
            this.store = store;
            this.query = query;
            this.http = http;
            ConfirmRepair = text => MessageBox.Show(View, text, "Confirmar reparo", MessageBoxButtons.YesNo,
                MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) == DialogResult.Yes;
            settings = store.Load();
            history = new HistoryRecorder(store.History, settings.Folder);
            View.Journal.Recorded += history.Add;
            View.HistoryStore = store.History;
            View.Exclusions = settings.ExcludedFolders;
            View.InvestigationRequested += InvestigateSelected;
            updater = feed ?? new FeedUpdater(store, http ?? SourceHttp.Client);
            updater.Changed += TransferChanged;
            // O Windows precisa criar a janela antes de receber o primeiro resultado em segundo plano.
            var handle = View.Handle;
            View.Choose.Click += (s,e) => ChooseFolder();
            View.Pause.Click += (s,e) => TogglePause();
            View.Rescan.Click += (s,e) => { if (!Busy && !Paused) Scan(null); };
            View.Scan.Click += (s,e) => OpenScan();
            View.Options.Click += (s,e) => ChangeOptions();
            View.UpdateApp.Click += (s,e) => UpdateApplication();
            View.AreaAction.Click += (s,e) => RunAreaAction();
            View.Repair.Click += (s,e) => RepairSelected();
            View.FormClosing += OnClosing;
            if (enableTray)
            {
                var menu = new ShieldMenu { AccessibleName = "APIBrasil Dev Shield" };
                menu.Items.Add("Abrir Dev Shield", null, (s,e) => Open());
                menu.Items.Add("Escanear", null, (s,e) => { Open(); OpenScan(); });
                menu.Items.Add("Logs ao vivo", null, (s,e) => { Open(); View.OpenLogs(); });
                menu.Items.Add("Histórico", null, (s,e) => { Open(); View.OpenHistory(); });
                menu.Items.Add(new ToolStripSeparator());
                pauseItem = menu.Items.Add("Pausar", null, (s,e) => TogglePause());
                pauseItem.Enabled = false;
                menu.Items.Add("Sair", null, async (s,e) => {
                    if (scanDialog != null) await scanDialog.StopAsync();
                    if (!closed) ExitThread();
                });
                tray = new NotifyIcon { Icon = View.Icon, Text = "APIBrasil Dev Shield",
                                        ContextMenuStrip = menu, Visible = true };
                tray.DoubleClick += (s,e) => Open();
                tray.BalloonTipClicked += (s,e) => OpenTrayNotice();
                NewAlerts += added => ShowTrayNotice("APIBrasil Dev Shield",
                    added == 1 ? "Novo alerta. Abra o painel para revisar." :
                    added + " novos alertas. Abra o painel para revisar.", ToolTipIcon.Warning);
            }
            timer.Tick += (s,e) => Tick();
            timer.Start();
        }

        public void Start(bool hidden, EventWaitHandle activation)
        {
            signal = activation;
            if (!String.IsNullOrEmpty(settings.Folder)) Begin();
            else ShowSourceState();
            if (!hidden || String.IsNullOrEmpty(settings.Folder)) Open();
            if (store.ReadError)
                View.Notice("Não foi possível ler as preferências. As consultas externas estão desligadas.");
            started = true;
            updater.CheckForUpdates(settings);
        }

        private void Open()
        {
            if (closed) return;
            View.Show();
            if (View.WindowState == FormWindowState.Minimized) View.WindowState = FormWindowState.Normal;
            View.Activate();
        }

        private void OnClosing(object sender, FormClosingEventArgs args)
        {
            if (closed) return;
            if (args.CloseReason == CloseReason.UserClosing && tray != null)
            {
                args.Cancel = true;
                if (preferences != null) preferences.Close();
                if (scanDialog != null) scanDialog.Hide();
                View.Hide();
                return;
            }
            ExitThread();
        }

        private void OpenScan()
        {
            if (installing) return;
            scanNotice = false;
            if (scanDialog == null)
            {
                scanDialog = new ScanDialog(settings, store, options => new ManualScan(options, store, query, http));
                scanDialog.BackgroundCompleted += NotifyScanResult;
                scanDialog.FormClosed += (s,e) => scanDialog = null;
            }
            if (!scanDialog.Visible) scanDialog.Show(View);
            scanDialog.Activate();
        }

        private void NotifyScanResult(ManualScanResult result)
        {
            bool partial = result != null && result.Incomplete > 0;
            string title = result == null ? "Falha na varredura" : partial ? "Leitura parcial" : "Varredura concluída";
            string text = result == null ? "Abra Escanear para conferir o erro." :
                result.Alerts.Count.ToString("N0") + (result.Alerts.Count == 1 ? " alerta." : " alertas.") +
                " Abra Escanear para ver o resultado.";
            ShowTrayNotice(title, text, result == null || partial ? ToolTipIcon.Warning : ToolTipIcon.Info, true);
        }

        private void ShowTrayNotice(string title, string text, ToolTipIcon icon, bool forScan = false)
        {
            scanNotice = forScan;
            if (tray != null) tray.ShowBalloonTip(5000, title, text, icon);
        }

        internal void OpenTrayNotice()
        {
            Open();
            if (scanNotice && scanDialog != null) OpenScan();
            else View.OpenNotification();
        }

        private void ChooseFolder()
        {
            using (var picker = new FolderBrowserDialog { Description = "Escolha a pasta local dos projetos",
                SelectedPath = settings.Folder ?? "", ShowNewFolderButton = false })
            {
                if (picker.ShowDialog(View) != DialogResult.OK) return;
                try { Monitor(picker.SelectedPath); }
                catch (Exception)
                {
                    MessageBox.Show(View, "Escolha uma pasta local acessível, sem links ou junções. " +
                        "Confira as permissões para salvar as preferências.", "Não foi possível trocar a pasta");
                }
            }
        }

        internal void Monitor(string folder)
        {
            if (!FolderIndex.IsLocal(folder)) throw new IOException();
            var candidate = settings.Copy();
            candidate.Folder = folder;
            store.Save(candidate);
            settings = candidate;
            notices = new AlertChanges();
            Begin(true);
            View.OpenAlerts();
            View.Areas.SelectedIndex = 0;
        }

        private void Begin(bool newFolder = false)
        {
            Stop();
            if (newFolder) View.Logs.ResetFolder();
            Paused = false;
            try
            {
                if (newFolder || View.Current == null)
                {
                    View.LoadDecisions(store.DataDirectory, settings.Folder);
                    var saved = store.History.LatestDashboard(settings.Folder);
                    View.BeginFolder(saved);
                    if (saved != null && saved.Dashboard != null) notices.Update(saved.Dashboard, ignored: View.Ignored);
                }
                ShowSourceState();
                inspection = new Inspection(settings, store, query, View.Journal.BeginScan(), http);
                inspection.EnableCache();
                changes = new FolderChanges(settings.Folder, settings);
                if (settings.WatchExtensions && !new ScanBudget(settings).Excludes(ExtensionIndex.DirectoryPath) &&
                    FolderIndex.IsLocal(ExtensionIndex.DirectoryPath))
                {
                    try { extensionChanges = new FolderChanges(ExtensionIndex.DirectoryPath, settings); }
                    catch (IOException) { /* A leitura periódica ainda cobre a pasta. */ }
                    catch (UnauthorizedAccessException) { /* O painel indica a cobertura da leitura. */ }
                }
                Scan(null);
            }
            catch (Exception) { Unavailable(); }
        }

        private void Unavailable()
        {
            Stop();
            Paused = true;
            State("Pasta indisponível");
            View.Journal.Write("Atenção", "", "Pasta indisponível. Monitoramento pausado.");
            View.Notice("Confira o acesso à pasta e clique em Retomar, ou escolha outra pasta.");
            if (tray != null && !View.Visible)
                ShowTrayNotice("Monitoramento pausado", "Confira o acesso à pasta.", ToolTipIcon.Warning);
        }

        internal void TogglePause()
        {
            if (String.IsNullOrEmpty(settings.Folder)) return;
            if (Paused) { View.Journal.Write("Monitor", "", "Monitoramento retomado"); Begin(); return; }
            Stop();
            Paused = true;
            State("Pausado");
            View.Journal.Write("Monitor", "", "Monitoramento pausado");
            View.Notice("Monitoramento pausado. Ao retomar, o aplicativo verifica toda a pasta.");
        }

        private void State(string status)
        {
            View.SetMonitor(settings.Folder, status, Paused, Busy);
            if (tray == null) return;
            pauseItem.Enabled = !String.IsNullOrEmpty(settings.Folder);
            pauseItem.Text = Paused ? "Retomar" : "Pausar";
            tray.Text = "Dev Shield · " + status;
        }

        private void Tick()
        {
            if (signal != null && signal.WaitOne(0)) Open();
            if (closed) return;
            if (started) updater.CheckForUpdates(settings);
            if (View.Visible && View.LogsOpen && View.WindowState != FormWindowState.Minimized)
                View.Logs.RefreshEntries();
            if (Busy && inspection != null && View.Visible && View.WindowState != FormWindowState.Minimized)
                View.ShowProgress(inspection.Progress.Read());
            if (Busy || Paused || changes == null) return;
            string[] batch;
            if (DateTime.UtcNow >= nextScan || (extensionChanges != null && extensionChanges.TryTake(out batch))) Scan(null);
            else if (changes.TryTake(out batch)) Scan(batch);
            else if (refreshList) Scan(new string[0]);
        }

        private async void Scan(string[] batch)
        {
            if (Busy || inspection == null) return;
            var worker = inspection;
            if (refreshList) { worker.InvalidateList(); refreshList = false; }
            var scanAlerts = batch == null ? new AlertChanges() : null;
            history.Begin(settings.Folder, batch == null ? "Completa" : batch.Length == 0 ? "Reavaliação" : "Alterações");
            View.Journal.Write("Monitor", "", batch == null ? "Varredura completa iniciada" :
                batch.Length == 0 ? "Conferindo as listas locais atualizadas" : "Verificando alterações na pasta");
            var source = new CancellationTokenSource();
            pending = source;
            State("Verificando…");
            View.StartingScan(batch == null);
            try
            {
                var progress = new Progress<Snapshot>(local => {
                    if (!closed && pending == source) Present(local, scanAlerts, true);
                });
                var completed = await Task.Run(() => worker.RunTracked(batch, source.Token,
                    ((IProgress<Snapshot>)progress).Report, monitor: true));
                if (closed || pending != source) return;
                Present(completed, scanAlerts);
                int total = completed.Result.Alerts.Count;
                int files = completed.Result.FileCount;
                View.Journal.Write("Monitor", "", "Varredura concluída · " + files +
                    (files == 1 ? " arquivo · " : " arquivos · ") + total + (total == 1 ? " alerta" : " alertas") +
                    (completed.Result.Incomplete > 0 ? " · leituras incompletas" : ""));
                if (batch == null) nextScan = DateTime.UtcNow.AddMinutes(15);
                bool saved = await history.Finish(completed, saveDashboard: true);
                if (!closed && pending == source && !saved)
                    View.Notice("Verificação concluída. Não foi possível gravar o histórico local.");
            }
            catch (OperationCanceledException) { /* A pasta ou o estado do monitor mudou. */ }
            catch (Exception)
            {
                if (!closed && pending == source) Unavailable();
            }
            finally
            {
                if (!closed && pending == source) { pending = null; State("Monitorando"); }
                source.Dispose();
            }
        }

        private void Present(Snapshot snapshot, AlertChanges scanAlerts, bool preview = false)
        {
            // Preservar a seleção e a posição da última lista de CVEs enquanto as fontes respondem.
            if (preview && View.Current != null && View.Current.Alerts.Exists(a => a.FromOsv))
                View.SetSources(snapshot.OsvStatus + " · Exibindo a leitura anterior", snapshot.UrlStatus);
            else View.Display(snapshot.Result, snapshot.OsvStatus, snapshot.UrlStatus, DateTime.Now, snapshot.UsingPrevious,
                preview ? null : inspection.Progress.Read());
            // Em uma verificação completa o relatório volta a incluir os alertas ainda presentes.
            Action<Alert> report = alert => View.Journal.WriteAlert(alert, snapshot.UsingPrevious);
            if (scanAlerts != null) scanAlerts.Update(snapshot.Result, report, preview);
            int added = notices.Update(snapshot.Result, scanAlerts == null ? report : null, preview, View.Ignored);
            if (added > 0 && NewAlerts != null) NewAlerts(added);
        }

        private void TransferChanged(string status, bool updated)
        {
            if (closed || status.Length == 0) return;
            View.SetTransfer(status, updater.Failed);
            string kind = updater.Source == FeedSource.None ? "Listas" : updater.Source.Label();
            View.Journal.Write(updater.Failed ? "Atenção" : kind, "", status);
            if (!updated) return;
            refreshList = true;
            if (Paused || inspection == null) ShowSourceState();
        }

        private void ChangeOptions()
        {
            if (preferences != null) { preferences.Activate(); return; }
            bool previouslyEnabled;
            try { previouslyEnabled = Startup.Enabled(); }
            catch (Exception) { previouslyEnabled = false; }
            preferences = new Preferences(updater, settings, previouslyEnabled);
            preferences.Saving += () => SavePreferences(previouslyEnabled);
            preferences.FormClosed += (s,e) => preferences = null;
            preferences.Show(View);
        }

        private bool SavePreferences(bool previouslyEnabled)
        {
            var updated = settings.Copy();
            updated.Key = preferences.AuthKey;
            updated.Osv = preferences.Osv;
            updated.PackageMaintenance = preferences.PackageMaintenance;
            bool scanChanged = preferences.ApplyScanOptions(updated);
            updated.WatchExtensions = preferences.WatchExtensions;
            updated.AutoUpdateLists = preferences.AutoUpdateLists;
            try { store.Save(updated); }
            catch (Exception)
            {
                MessageBox.Show(preferences, "Não foi possível salvar as preferências.", "Dev Shield");
                return false;
            }
            bool restart = scanChanged || updated.Osv != settings.Osv || updated.WatchExtensions != settings.WatchExtensions;
            if (updated.AutoUpdateLists != settings.AutoUpdateLists || updated.Key != (settings.Key ?? ""))
                updater.ResetSchedule();
            settings = updated;
            View.Exclusions = settings.ExcludedFolders;
            if (scanDialog != null) scanDialog.UpdateSettings(settings);
            if (restart)
            {
                if (Paused || String.IsNullOrEmpty(settings.Folder)) ShowSourceState();
                else Begin();
            }
            try
            {
                if (previouslyEnabled != preferences.AutoStart) Startup.Update(preferences.AutoStart);
            }
            catch (Exception)
            {
                MessageBox.Show(preferences, "Preferências salvas. O Windows recusou a mudança na inicialização.", "Dev Shield");
            }
            return true;
        }

        private void ShowSourceState()
        {
            var available = new List<string>();
            foreach (var source in FeedCatalog.All)
                if (File.Exists(store.PathFor(source))) available.Add(source.Label());
            View.SetSources(settings.Osv ? "OSV · GitHub Advisory · CISA KEV ativados" : "OSV desativado",
                available.Count == 0 ? "Sem listas locais" : "Listas locais de " + String.Join(", ", available));
        }

        private void Stop()
        {
            View.Journal.EndScan();
            history.Finish(null);
            if (pending != null) { pending.Cancel(); pending = null; }
            if (changes != null) { changes.Dispose(); changes = null; }
            if (extensionChanges != null) { extensionChanges.Dispose(); extensionChanges = null; }
            inspection = null;
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing && !closed)
            {
                closed = true;
                if (appUpdate != null) appUpdate.Cancel();
                timer.Dispose();
                if (preferences != null) preferences.Dispose();
                if (scanDialog != null) scanDialog.Dispose();
                updater.Changed -= TransferChanged;
                updater.Dispose();
                Stop();
                View.Journal.Recorded -= history.Add;
                store.History.Flush();
                if (tray != null)
                {
                    tray.Visible = false;
                    tray.ContextMenuStrip.Dispose();
                    tray.Dispose();
                }
                View.Dispose();
            }
            base.Dispose(disposing);
        }
    }
}

using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace DevShield
{
    internal sealed class ShieldContext : ApplicationContext
    {
        private readonly SettingsStore store;
        private readonly Func<IEnumerable<Package>, CancellationToken, Dictionary<string,string[]>> query;
        private readonly System.Windows.Forms.Timer timer = new System.Windows.Forms.Timer { Interval = 500 };
        private readonly NotifyIcon tray;
        private readonly ToolStripItem pauseItem;
        private Settings settings;
        private FolderChanges changes;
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
            Func<IEnumerable<Package>, CancellationToken, Dictionary<string,string[]>> query = null)
        {
            this.store = store;
            this.query = query ?? new OsvClient().Query;
            settings = store.Load();
            // O Windows precisa criar a janela antes de receber o primeiro resultado em segundo plano.
            var handle = View.Handle;
            View.Choose.Click += (s,e) => ChooseFolder();
            View.Pause.Click += (s,e) => TogglePause();
            View.Rescan.Click += (s,e) => { if (!Busy && !Paused) Scan(null); };
            View.Options.Click += (s,e) => ChangeOptions();
            View.FormClosing += OnClosing;
            if (enableTray)
            {
                var menu = new ContextMenuStrip();
                menu.Items.Add("Abrir Dev Shield", null, (s,e) => Open());
                pauseItem = menu.Items.Add("Pausar", null, (s,e) => TogglePause());
                pauseItem.Enabled = false;
                menu.Items.Add("Sair", null, (s,e) => ExitThread());
                tray = new NotifyIcon { Icon = View.Icon, Text = "APIBrasil Dev Shield",
                                        ContextMenuStrip = menu, Visible = true };
                tray.DoubleClick += (s,e) => Open();
                tray.BalloonTipClicked += (s,e) => Open();
                NewAlerts += added => tray.ShowBalloonTip(5000, "APIBrasil Dev Shield",
                    added == 1 ? "Novo alerta de dependência. Abra o painel para revisar." :
                    added + " novos alertas de dependências. Abra o painel para revisar.", ToolTipIcon.Warning);
            }
            timer.Tick += (s,e) => Tick();
            timer.Start();
        }

        public void Start(bool hidden, EventWaitHandle activation)
        {
            signal = activation;
            if (!hidden || String.IsNullOrEmpty(settings.Folder)) Open();
            if (!String.IsNullOrEmpty(settings.Folder)) Begin();
            else ShowSourceState();
            if (store.ReadError)
                View.Notice("Não foi possível ler as preferências. As consultas externas estão desligadas.");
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
                View.Hide();
                return;
            }
            ExitThread();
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
            var candidate = new Settings { Folder = folder, Key = settings.Key, Osv = settings.Osv };
            store.Save(candidate);
            settings = candidate;
            notices = new AlertChanges();
            Begin();
        }

        private void Begin()
        {
            Stop();
            Paused = false;
            View.BeginFolder();
            ShowSourceState();
            try
            {
                inspection = new Inspection(settings, store, query);
                changes = new FolderChanges(settings.Folder);
                Scan(null);
            }
            catch (Exception) { Unavailable(); }
        }

        private void Unavailable()
        {
            Stop();
            Paused = true;
            State("Pasta indisponível");
            View.Notice("Confira o acesso à pasta e clique em Retomar, ou escolha outra pasta.");
            if (tray != null && !View.Visible)
                tray.ShowBalloonTip(4000, "Monitoramento pausado", "Confira o acesso à pasta.", ToolTipIcon.Warning);
        }

        internal void TogglePause()
        {
            if (String.IsNullOrEmpty(settings.Folder)) return;
            if (Paused) { Begin(); return; }
            Stop();
            Paused = true;
            State("Pausado");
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
            if (closed || Busy || Paused || changes == null) return;
            string[] batch;
            if (DateTime.UtcNow >= nextScan) Scan(null);
            else if (changes.TryTake(out batch)) Scan(batch);
        }

        private async void Scan(string[] batch)
        {
            if (Busy || inspection == null) return;
            var worker = inspection;
            var source = new CancellationTokenSource();
            pending = source;
            State("Verificando…");
            try
            {
                var progress = new Progress<Snapshot>(local => {
                    if (!closed && pending == source) Present(local);
                });
                var completed = await Task.Run(() => worker.Run(batch, source.Token, ((IProgress<Snapshot>)progress).Report));
                if (closed || pending != source) return;
                Present(completed);
                if (batch == null) nextScan = DateTime.UtcNow.AddMinutes(15);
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

        private void Present(Snapshot snapshot)
        {
            View.Display(snapshot.Result, snapshot.OsvStatus, snapshot.UrlStatus, DateTime.Now);
            int added = notices.Update(snapshot.Result);
            if (added > 0 && NewAlerts != null) NewAlerts(added);
        }

        private void ChangeOptions()
        {
            bool previouslyEnabled;
            try { previouslyEnabled = Startup.Enabled(); }
            catch (Exception) { previouslyEnabled = false; }
            using (var dialog = new Preferences(store, settings, previouslyEnabled))
            {
                bool refresh = false;
                if (dialog.ShowDialog(View) == DialogResult.OK)
                {
                    try
                    {
                        store.Save(dialog.Updated);
                        settings = dialog.Updated;
                        refresh = true;
                        if (previouslyEnabled != dialog.AutoStart) Startup.Update(dialog.AutoStart);
                    }
                    catch (Exception)
                    {
                        MessageBox.Show(View, refresh ? "Preferências salvas. O Windows recusou a mudança na inicialização." :
                            "Não foi possível salvar as preferências.", "Dev Shield");
                    }
                }
                if (!refresh && !dialog.ListChanged) return;
                if (Paused || String.IsNullOrEmpty(settings.Folder)) ShowSourceState();
                else Begin();
            }
        }

        private void ShowSourceState()
        {
            View.SetSources(settings.Osv ? "OSV ativado" : "OSV desativado",
                File.Exists(store.ListPath) ? "URLhaus com lista local" : "URLhaus sem lista");
        }

        private void Stop()
        {
            if (pending != null) { pending.Cancel(); pending = null; }
            if (changes != null) { changes.Dispose(); changes = null; }
            inspection = null;
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing && !closed)
            {
                closed = true;
                timer.Dispose();
                Stop();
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

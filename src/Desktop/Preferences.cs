using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.Linq;
using System.Windows.Forms;

namespace DevShield
{
    internal sealed class Preferences : Form
    {
        private const string PrivacyPolicy = "https://github.com/APIBrasil/apibrasil-dev-shield/blob/stable/docs/privacidade.md";
        private readonly CheckBox startup, osv, extensions, autoUpdateLists, maintenance;
        private readonly Settings scanOptions;
        private readonly TextBox key;
        private readonly Label note, keyLabel, description;
        private readonly RadioButton[] choices = new RadioButton[FeedCatalog.All.Length];
        private FeedSource selected;
        private readonly Button import;
        private readonly FeedUpdater updater;
        internal readonly Button Download;
        internal Action<string> Navigate = url => Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });
        public bool AutoStart { get { return startup != null && startup.Checked; } }
        public bool WatchExtensions { get { return extensions.Checked; } }
        public bool AutoUpdateLists { get { return autoUpdateLists.Checked; } }
        public bool Osv { get { return osv.Checked; } }
        public bool PackageMaintenance { get { return maintenance.Checked; } }
        public string AuthKey { get { return key.Text.Trim(); } }
        public event Func<bool> Saving;

        public Preferences(FeedUpdater updater, Settings original, bool autoStart, WindowsPackage package = null)
        {
            this.updater = updater;
            scanOptions = original.Copy();
            SuspendLayout();
            var body = new DialogBody(this, "Fontes e ajustes", "\uE713", 888, columns: 2);
            Control first;
            if ((package ?? WindowsPackage.Current).HasIdentity)
            {
                first = Link(body, "Configurar a inicialização no Windows", "ms-settings:startupapps",
                    "Não foi possível abrir os ajustes. No Windows, acesse Configurações > Aplicativos > Inicialização.", 0);
                body.Paragraph("Ative o APIBrasil Dev Shield para iniciar na bandeja ao entrar no Windows.");
            }
            else
            {
                startup = Toggle(body, "Iniciar na bandeja quando eu entrar no Windows", autoStart);
                first = startup;
            }
            extensions = Toggle(body, @"Incluir extensões locais de %USERPROFILE%\.vscode\extensions", original.WatchExtensions);
            osv = Toggle(body, "Verificar CVEs com OSV, GitHub Advisory e CISA KEV", original.Osv);
            osv.AccessibleDescription = "O OSV recebe nome, versão e ecossistema, inclusive de pacotes privados. " +
                "O GitHub recebe IDs públicos e fornece a lista da CISA.";
            body.Paragraph(osv.AccessibleDescription, 0, 32);
            maintenance = Toggle(body, "Permitir consultas de manutenção no npm e no PyPI", original.PackageMaintenance);
            maintenance.AccessibleDescription = "Ao clicar em Consultar manutenção em Investigar, você pode enviar " +
                "nome e versão, inclusive de pacotes privados. A resposta vale por 24 horas.";
            body.Paragraph(maintenance.AccessibleDescription, 0, 32);
            Link(body, "Política de privacidade", PrivacyPolicy,
                "Não foi possível abrir a política. Confira o navegador padrão e tente de novo.", 32);
            var configure = Theme.ButtonAt(body.Actions(), "Desempenho e exclusões", 0, 0, 264, glyph: "\uE9D9");
            var summary = body.Paragraph(ScanSummary());
            configure.Click += (s,e) => {
                using (var dialog = new ScanPreferences(scanOptions))
                {
                    if (dialog.ShowDialog(this) != DialogResult.OK) return;
                    dialog.ApplyTo(scanOptions);
                    summary.Text = ScanSummary();
                }
            };
            body.Section("Listas de URLs e pacotes", true);
            autoUpdateLists = Toggle(body, "Atualizar listas automaticamente a cada 24 horas", original.AutoUpdateLists);
            autoUpdateLists.AccessibleDescription = "Baixa as cinco listas públicas e, com a chave salva, a do URLhaus. " +
                "Listas importadas ou de origem desconhecida só mudam quando você as baixa manualmente.";
            body.Paragraph(autoUpdateLists.AccessibleDescription, 0, 32);
            body.Paragraph("Escolha uma lista para baixar ou importar. O monitor usa todas as listas salvas.", 8);
            for (int i = 0; i < choices.Length; i++)
            {
                var source = FeedCatalog.All[i];
                var choice = body.Row(new DialogRadioButton {
                    Text = source.Label(), Font = Theme.Face(10.5f, true), ForeColor = Theme.Ink,
                    Cursor = Cursors.Hand, Height = 34
                }, i < body.ColumnCount ? 8 : 2, column: i % body.ColumnCount);
                choices[i] = choice;
                choice.CheckedChanged += (s,e) => { if (choice.Checked) SelectSource(source); };
            }
            keyLabel = body.Paragraph("Auth-Key do URLhaus", 8);
            keyLabel.ForeColor = Theme.Body;
            key = DialogFields.Input(body, keyLabel.Text, original.Key, 0, 0, body.Width, hint: "Cole a chave do URLhaus");
            body.Row(key.Parent, 4);
            key.UseSystemPasswordChar = true;
            key.MaxLength = 256;
            description = body.Paragraph("", 8);
            var actions = body.Actions();
            import = Theme.ButtonAt(actions, "Importar TXT ou CSV", 0, 0, 208, glyph: "\uE8E5");
            Download = Theme.ButtonAt(actions, "Baixar com chave", 0, 0, 190, glyph: "\uE896");
            note = body.Paragraph("", 8);
            note.AccessibleRole = AccessibleRole.StatusBar;
            var footer = DialogFields.Footer(this);
            var close = DialogFields.FooterButton(footer, "Fechar", 120, 144);
            var save = DialogFields.FooterButton(footer, "Salvar", 136, primary: true);
            CancelButton = close;
            AcceptButton = save;
            import.Click += (s,e) => ImportList();
            Download.Click += (s,e) => DownloadList();
            save.Click += (s,e) => { if (Saving == null || Saving()) Close(); };
            close.Click += (s,e) => Close();
            updater.Changed += ShowProgress;
            int last = Array.IndexOf(FeedCatalog.All, updater.PreferredSource());
            choices[Math.Max(0, last)].Checked = true;
            ActiveControl = first;
            ResumeLayout(true);
        }

        private string ScanSummary()
        {
            int count = scanOptions.ExcludedFolders.Length;
            return (scanOptions.Parallelism == 1 ? "1 leitor" : scanOptions.Parallelism + " leitores") +
                (scanOptions.EconomyMode ? " · Modo econômico" : "") + " · " +
                (count == 0 ? "Nenhuma pasta ignorada" : count == 1 ? "1 pasta ignorada" : count + " pastas ignoradas");
        }

        public bool ApplyScanOptions(Settings target)
        {
            bool changed = target.Parallelism != scanOptions.Parallelism || target.EconomyMode != scanOptions.EconomyMode ||
                target.CpuPercent != scanOptions.CpuPercent || target.MemoryMiB != scanOptions.MemoryMiB ||
                !target.ExcludedFolders.SequenceEqual(scanOptions.ExcludedFolders, StringComparer.OrdinalIgnoreCase);
            target.Parallelism = scanOptions.Parallelism;
            target.EconomyMode = scanOptions.EconomyMode;
            target.CpuPercent = scanOptions.CpuPercent;
            target.MemoryMiB = scanOptions.MemoryMiB;
            target.ExcludedFolders = scanOptions.ExcludedFolders;
            return changed;
        }

        private LinkLabel Link(DialogBody body, string caption, string url, string failure, int indent)
        {
            var link = body.Row(new LinkLabel {
                Text = caption, AutoSize = true, TabStop = true, Font = Theme.Face(10.5f, false),
                LinkColor = Theme.Sky, ActiveLinkColor = Theme.Accent, VisitedLinkColor = Theme.Sky,
                MinimumSize = new Size(0, 24), TextAlign = ContentAlignment.MiddleLeft
            }, 4, indent);
            var error = body.Paragraph(failure, 4, indent);
            error.AccessibleRole = AccessibleRole.Alert;
            error.ForeColor = Theme.Amber;
            error.Visible = false;
            link.LinkClicked += (s,e) => {
                try { Navigate(url); error.Visible = false; }
                catch (Exception ex)
                {
                    if (!(ex is Win32Exception || ex is InvalidOperationException ||
                          ex is System.Security.SecurityException)) throw;
                    error.Visible = true;
                    body.ScrollControlIntoView(error);
                }
            };
            return link;
        }

        private static CheckBox Toggle(DialogBody body, string label, bool value)
        {
            return body.Row(new DialogCheckBox { Text = label, Checked = value, ForeColor = Theme.Ink,
                Font = Theme.Face(10.5f, true), Cursor = Cursors.Hand, AutoSize = true, MinimumSize = new Size(0, 36) });
        }

        private void SelectSource(FeedSource source)
        {
            selected = source;
            bool urlhaus = source == FeedSource.URLhaus;
            keyLabel.Visible = key.Parent.Visible = urlhaus;
            description.Text = Description(source);
            import.Text = urlhaus ? "Importar TXT ou CSV" : source.Ecosystem() == null ? "Importar TXT" : "Importar JSON";
            Download.Text = urlhaus ? "Baixar com chave" : "Baixar sem chave";
            import.AccessibleName = import.Text + " de " + source.Label();
            Download.AccessibleName = Download.Text + " de " + source.Label();
            ShowProgress(updater.Busy ? updater.Status : "", false);
        }

        private static string Description(FeedSource source)
        {
            switch (source)
            {
                case FeedSource.URLhaus: return "O Windows protege a chave do URLhaus ao salvar.";
                case FeedSource.Phishunt: return "URLs suspeitas de phishing. O Phishunt gera alertas de nível Revisar.";
                case FeedSource.TweetFeed: return "URLs relatadas nos últimos 30 dias. O TweetFeed gera alertas de nível Revisar.";
                case FeedSource.PhishingDatabase: return "URLs de phishing marcadas como ativas. Cada correspondência pede revisão.";
                default: return "Pacotes maliciosos do " + source.Ecosystem() +
                    ". A comparação é local e gera alertas de nível Crítico.";
            }
        }

        private string LocalStatus()
        {
            var saved = new List<string>();
            DateTime? modified = null;
            foreach (var source in FeedCatalog.All)
            {
                var date = updater.ModifiedUtc(source);
                if (!date.HasValue) continue;
                saved.Add(source.Label());
                if (source == selected) modified = date;
            }
            if (saved.Count == 0)
                return "Nenhuma lista salva. Baixe ou importe uma lista para começar a comparação local.";
            string title = saved.Count == 1 ? "Lista salva" : "Listas salvas";
            string detail = modified.HasValue
                ? String.Format("Arquivo de {0} modificado em {1:dd/MM/yyyy} às {1:HH:mm}.", selected.Label(), modified.Value.ToLocalTime())
                : "Ainda não há uma lista local de " + selected.Label() + ".";
            return title + " · " + String.Join(", ", saved) + "\n" + detail;
        }

        private void ImportList()
        {
            string filter = selected == FeedSource.URLhaus ? "Lista de URLs|*.csv;*.txt" : "Lista de URLs|*.txt";
            if (selected.Ecosystem() != null) filter = "Manifesto de pacotes|*.json";
            using (var dialog = new OpenFileDialog { Title = "Importar lista de " + selected.Label(), Filter = filter })
                if (dialog.ShowDialog(this) == DialogResult.OK) updater.StartImport(dialog.FileName, selected);
        }

        internal void DownloadList()
        {
            if (selected == FeedSource.URLhaus)
            {
                if (!updater.StartDownload(selected, AuthKey)) key.Focus();
            }
            else updater.StartDownload(selected);
        }

        private void ShowProgress(string status, bool updated)
        {
            if (IsDisposed) return;
            import.Enabled = Download.Enabled = !updater.Busy;
            foreach (var choice in choices) choice.Enabled = !updater.Busy;
            note.ForeColor = status.Length == 0 ? Theme.Muted : updater.Failed ? Theme.Amber : updated ? Theme.Mint : Theme.Sky;
            note.Text = status.Length == 0 ? LocalStatus() : status;
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing) updater.Changed -= ShowProgress;
            base.Dispose(disposing);
        }
    }
}

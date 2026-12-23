using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Threading;

namespace DevShield
{
    // A leitura manual não muda a raiz, os observadores ou o painel salvo do monitor.
    internal sealed class ManualScan
    {
        private readonly Settings settings;
        private readonly SettingsStore store;
        private readonly Func<IEnumerable<Package>, CancellationToken, Dictionary<string,string[]>> query;
        private readonly HttpClient http;
        private volatile ScanProgress progress;
        private volatile int done;
        private volatile string stage = "Preparando a leitura…";
        private volatile bool finishing;
        public bool Finishing { get { return finishing; } }

        public ManualScan(Settings settings, SettingsStore store,
            Func<IEnumerable<Package>, CancellationToken, Dictionary<string,string[]>> query = null, HttpClient http = null)
        {
            this.settings = settings.Copy();
            this.settings.WatchExtensions = false;
            this.store = store;
            this.query = query;
            this.http = http;
        }

        public string Status()
        {
            var current = progress;
            if (current == null) return stage;
            var batch = current.Read();
            int count = done + batch.Files;
            return stage + "   ·   " + count.ToString("N0") + (count == 1 ? " arquivo" : " arquivos") +
                "\r\n" + batch.Timing;
        }

        public ManualScanResult Run(ManualScanOptions options, CancellationToken token, string[] drives = null)
        {
            token.ThrowIfCancellationRequested();
            var roots = options.Roots(drives ?? new string[0]);
            if (roots.Length == 0) throw new InvalidDataException("Escolha uma pasta ou unidade disponível.");
            var summary = new ManualScanResult {
                Scope = ScopeName(options.Scope, roots[0]),
                QuarantineEnabled = options.Quarantine, OsvEnabled = settings.Osv
            };
            var reads = new List<ScanResult>();
            foreach (string root in roots)
            {
                token.ThrowIfCancellationRequested();
                string label = options.Scope == ScanScope.Folder ? summary.Scope : DriveName(root);
                foreach (var folder in settings.ExcludedFolders)
                {
                    if (ScanBudget.InFolder(folder, root))
                        summary.Notes.Add(label + " · Destino inteiro excluído nos ajustes.");
                    else if (ScanBudget.InFolder(root, folder))
                        summary.Notes.Add(label + " · Pasta ignorada · " +
                            ActivityEntry.SafePath(folder.Substring(Path.GetFullPath(root).TrimEnd('\\').Length + 1)));
                }
                stage = "Lendo " + label;
                try
                {
                    if (!FolderIndex.IsLocal(root)) throw new InvalidDataException();
                    settings.Folder = root;
                    var inspection = new Inspection(settings, store, query, null, http);
                    inspection.EnableCache();
                    var read = new ScanResult { Root = Path.GetFullPath(root).TrimEnd('\\') + "\\" };
                    reads.Add(read);
                    progress = inspection.Progress;
                    inspection.RunBatches(token, snapshot => {
                        Include(summary, read, snapshot, label);
                    });
                    summary.Notes.Add(label + " · " + progress.Read().Timing);
                }
                catch (Exception error)
                {
                    if (!LocalSource.Unavailable(error)) throw;
                    summary.Incomplete++;
                    summary.Notes.Add(label + " · Não foi possível concluir a leitura. Confira o acesso.");
                }
                finally { progress = null; done = summary.FileCount; }
            }

            // Depois de iniciar os movimentos, mostrar o resultado das ações inclusive se o PDF falhar.
            if (reads.Count == 0) throw new InvalidDataException("Nenhum destino acessível.");
            finishing = true;
            token.ThrowIfCancellationRequested();
            stage = "Consolidando os resultados…";
            if (summary.Unresolved > 0)
                summary.Notes.Add(summary.Unresolved.ToString("N0") + (summary.Unresolved == 1
                    ? " dependência sem versão exata. Não foi possível verificar os avisos dessa versão."
                    : " dependências sem versão exata. Não foi possível verificar os avisos dessas versões."));
            if (options.Quarantine && !settings.Osv)
                summary.Notes.Add("OSV desligado. Não foi possível identificar pacotes para a quarentena.");
            foreach (var read in reads)
            {
                if (options.Quarantine && settings.Osv) Isolate(read, summary);
                if (options.Scope != ScanScope.Computer) summary.Alerts.AddRange(read.Alerts);
                else
                {
                    string prefix = DriveName(read.Root) + @"\";
                    foreach (var alert in read.Alerts)
                        summary.Alerts.Add(new Alert(prefix + alert.RelativePath, alert.Issue, malwareId: alert.MalwareId) { Fix = alert.Fix });
                }
            }
            if (options.Pdf) WritePdf(summary);
            if (summary.PdfPath == null) summary.Sort();
            return summary;
        }

        private static string DriveName(string root) { return "Unidade " + Char.ToUpperInvariant(root[0]); }

        private static string ScopeName(ScanScope scope, string root)
        {
            if (scope == ScanScope.Computer) return "PC completo";
            if (scope == ScanScope.Drive) return DriveName(root);
            string name = Path.GetFileName(root.TrimEnd('\\'));
            return name.Length == 0 || name.EndsWith(":") ? DriveName(root) : "Pasta · " + ActivityEntry.SafePath(name);
        }

        private static void Include(ManualScanResult summary, ScanResult read, Snapshot snapshot, string label)
        {
            var batch = snapshot.Result;
            summary.FileCount += batch.FileCount;
            summary.Unresolved += batch.Unresolved;
            summary.Incomplete += batch.Incomplete + batch.Unresolved;
            if (batch.SourceFailed) summary.Incomplete++;
            var note = label + " · " + snapshot.OsvStatus + " · " + snapshot.UrlStatus;
            if (!summary.Notes.Contains(note)) summary.Notes.Add(note);
            foreach (var alert in batch.Alerts)
            {
                // Um catálogo auxiliar desatualizado não invalida um MAL da consulta atual de versões.
                if (snapshot.UsingPrevious && alert.FromOsv && (snapshot.StalePackageIds || alert.MalwareId.Length == 0))
                {
                    read.Alerts.Add(WithNote(alert, "Dados de consulta anterior. Confira a versão atual.", false));
                    continue;
                }
                read.Alerts.Add(alert);
                // Conservar apenas a evidência usada na revalidação, liberando o índice de cada lote.
                string fingerprint;
                if (alert.MalwareId.Length > 0 && batch.Fingerprints.TryGetValue(alert.RelativePath, out fingerprint))
                    read.Fingerprints[alert.RelativePath] = fingerprint;
            }
        }

        private static Alert WithNote(Alert alert, string note, bool keepId = true)
        {
            var issue = alert.Issue;
            return new Alert(alert.RelativePath, new Finding(issue.Level, issue.Title, issue.Detail + " " + note,
                issue.Package, issue.Area), malwareId: keepId ? alert.MalwareId : "");
        }

        private void Isolate(ScanResult read, ManualScanResult summary)
        {
            var vault = new PackageQuarantine(store.DataDirectory);
            var candidates = Enumerable.Range(0, read.Alerts.Count).Where(i => read.Alerts[i].MalwareId.Length > 0)
                .GroupBy(i => read.Alerts[i].RelativePath, StringComparer.OrdinalIgnoreCase)
                .OrderByDescending(group => group.Key.Length);
            foreach (var group in candidates)
            {
                stage = "Conferindo os pacotes para a quarentena…";
                string note;
                var alert = read.Alerts[group.First()];
                if (settings.ExcludedFolders.Length != 0 && PackageQuarantine.Candidate(read, alert) != null &&
                    PackageQuarantine.Candidate(read, alert, settings.ExcludedFolders) == null)
                {
                    summary.QuarantineFailures++;
                    foreach (int i in group) read.Alerts[i] = WithNote(read.Alerts[i],
                        "O pacote contém uma pasta ignorada. A quarentena automática não foi executada.");
                    continue;
                }
                try
                {
                    if (!vault.Isolate(read, alert)) continue;
                    summary.Quarantined++;
                    note = "Pacote enviado para a quarentena.";
                }
                catch (InvalidDataException)
                {
                    summary.QuarantineFailures++;
                    note = "Falha ao isolar o pacote. Verifique o conteúdo e as permissões.";
                }
                foreach (int i in group) read.Alerts[i] = WithNote(read.Alerts[i], note);
            }
        }

        private void WritePdf(ManualScanResult summary)
        {
            stage = "Gerando o relatório em PDF…";
            try
            {
                var folder = Path.Combine(store.DataDirectory, "Relatorios");
                Directory.CreateDirectory(folder);
                var name = "DevShield-" + summary.Started.ToString("yyyyMMdd-HHmmss") + "-" +
                    Guid.NewGuid().ToString("N").Substring(0, 8) + ".pdf";
                string path = Path.Combine(folder, name);
                ScanPdf.Save(path, summary, CancellationToken.None);
                summary.PdfPath = path;
            }
            catch (Exception error)
            {
                if (!LocalSource.Unavailable(error)) throw;
                summary.PdfFailed = true;
            }
        }
    }
}

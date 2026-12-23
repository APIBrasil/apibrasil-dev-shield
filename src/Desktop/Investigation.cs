using System;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace DevShield
{
    internal sealed partial class ShieldContext
    {
        private async void InvestigateSelected()
        {
            var scan = View.Current;
            var alert = View.Selection;
            if (closed || scan == null || (alert != null && !scan.Alerts.Contains(alert))) return;
            var worker = inspection;
            Func<bool> current = () => !closed && !Busy && !Paused && !scan.IsSaved && worker == inspection &&
                View.Current == scan && View.Selection == alert;
            bool canEdit = !Busy && CurrentSelection(scan, alert);
            bool repair = canEdit && (alert.CanRepairIgnore || (!View.UsingPrevious && settings.Osv &&
                alert.Fix != null && DependencyRepair.CanApply(scan.Root, alert.RelativePath, alert.Fix.Package, alert.Fix.Target)));
            bool isolate = canEdit && IsolationCandidate(scan, alert) != null;
            var maintenance = new PackageMaintenance(store.DataDirectory, http);
            InvestigationAction action;
            using (var dialog = new InvestigationDialog(scan, alert, View.UsingPrevious, maintenance,
                current, () => settings.PackageMaintenance, repair, isolate))
            {
                if (dialog.ShowDialog(View) != DialogResult.OK || closed) return;
                action = dialog.Choice;
            }
            if (action == InvestigationAction.Vault)
            {
                using (var vault = new QuarantineDialog(new PackageQuarantine(store.DataDirectory)))
                {
                    vault.ShowDialog(View);
                    if (vault.Restored && !closed && !Busy && !Paused) Scan(null);
                }
                return;
            }
            if (!current()) return;
            if (action == InvestigationAction.Repair) RepairSelected();
            else if (action == InvestigationAction.Isolate)
                await IsolateSelected(scan, alert, prompt => MessageBox.Show(View, prompt, "Confirmar quarentena",
                    MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) == DialogResult.Yes);
        }

        internal Package IsolationCandidate(ScanResult scan, Alert alert)
        {
            if (!settings.Osv || View.UsingPrevious || PackageQuarantine.Candidate(scan, alert, settings.ExcludedFolders) == null ||
                scan.Packages == null) return null;
            var package = scan.Packages.FirstOrDefault(p => p.Key == alert.Issue.Package);
            return PackageMaintenance.Supports(package) ? package : null;
        }

        internal async Task IsolateSelected(ScanResult scan, Alert alert, Func<string,bool> confirm)
        {
            if (Busy || !CurrentSelection(scan, alert)) return;
            var package = IsolationCandidate(scan, alert);
            if (package == null) return;
            var worker = inspection;
            var vault = new PackageQuarantine(store.DataDirectory);
            var source = new CancellationTokenSource();
            pending = source;
            Func<bool> current = () => pending == source && !source.IsCancellationRequested && worker == inspection &&
                CurrentSelection(scan, alert) && IsolationCandidate(scan, alert) == package;
            bool moved = false;
            State("Conferindo instalação…");
            try
            {
                string digest = await Task.Run(() => vault.Preview(scan, alert, source.Token));
                string prompt = "Isolar " + package.Key + "?\r\n\r\n" + ActivityEntry.SafePath(alert.RelativePath) +
                    "\r\nOSV · " + alert.MalwareId + "\r\n\r\nO Dev Shield consultará o OSV de novo e moverá a pasta " +
                    "instalada para a quarentena. Para restaurar, abra Escanear e escolha Quarentena.";
                if (!current() || !confirm(prompt) || !current()) return;
                State("Confirmando malware no OSV…");
                var check = query ?? new OsvClient(http ?? SourceHttp.Client).Query;
                var matches = await Task.Run(() => check(new[] { package }, source.Token));
                if (!current()) return;
                string[] ids;
                if (matches == null || !matches.TryGetValue(package.Key, out ids) || ids == null || !ids.Contains(alert.MalwareId))
                {
                    View.Notice("O OSV não confirmou o mesmo alerta de malware. O pacote foi preservado.");
                    return;
                }
                State("Revalidando instalação…");
                moved = await vault.IsolateAsync(scan, alert, digest, current, source.Token);
                if (moved) View.Journal.Write("Dependências", alert.RelativePath, "Pacote isolado após confirmação do OSV.");
            }
            catch (OperationCanceledException) { /* A leitura ou o estado do monitor mudou. */ }
            catch (Exception error)
            {
                if (!LocalSource.Unavailable(error)) throw;
                if (!closed && pending == source)
                    View.Notice("Quarentena recusada. Confira o OSV, o conteúdo da instalação e as permissões.");
            }
            finally
            {
                if (!closed && pending == source)
                {
                    pending = null;
                    State("Monitorando");
                    if (moved) Scan(null);
                }
                source.Dispose();
            }
        }
    }
}

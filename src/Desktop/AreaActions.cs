using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace DevShield
{
    internal sealed partial class ShieldContext
    {
        private bool CurrentSelection(ScanResult scan, Alert alert)
        {
            return !closed && !Paused && inspection != null && scan != null && !scan.IsSaved && alert != null &&
                View.Current == scan && View.Selection == alert && scan.Alerts.Contains(alert) &&
                !String.IsNullOrEmpty(settings.Folder) && !String.IsNullOrEmpty(scan.Root) &&
                String.Equals(scan.Root.TrimEnd('\\'), settings.Folder.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase);
        }

        private async void RepairSelected()
        {
            var alert = View.Selection;
            var scan = View.Current;
            if (Busy || !CurrentSelection(scan, alert)) return;
            if (alert.CanRepairIgnore) { RepairIgnore(scan, alert); return; }
            var fix = alert.Fix;
            string fingerprint;
            if (fix == null || !settings.Osv || View.UsingPrevious || !alert.FromOsv || alert.Issue.Package != fix.Package.Key ||
                !DependencyRepair.CanApply(scan.Root, alert.RelativePath, fix.Package, fix.Target) ||
                !scan.Fingerprints.TryGetValue(alert.RelativePath, out fingerprint)) return;
            var worker = inspection;
            string prompt = "Atualizar " + fix.Package.Name + " de " + fix.Package.Version + " para " + fix.Target +
                " em " + alert.RelativePath + "?\n\nO Dev Shield confere a nova versão no OSV e nas listas locais de pacotes. Altera somente a " +
                "declaração se não houver avisos. Depois, instale e teste as dependências no projeto.";
            if (!ConfirmRepair(prompt) || Busy || worker != inspection || !settings.Osv || View.UsingPrevious ||
                !CurrentSelection(scan, alert) || alert.Fix != fix) return;

            var source = new CancellationTokenSource();
            pending = source;
            State("Conferindo versão…");
            bool changed = false;
            try
            {
                bool clear = await Task.Run(() => worker.CheckTarget(fix, source.Token));
                if (pending != source || source.IsCancellationRequested || worker != inspection || !settings.Osv ||
                    View.UsingPrevious || !CurrentSelection(scan, alert) || alert.Fix != fix) return;
                if (!clear)
                {
                    View.Notice("Não foi possível liberar a versão sugerida. Confira o OSV e as listas locais de pacotes.");
                    return;
                }
                DependencyRepair.Apply(settings.Folder, alert.RelativePath, fix.Package, fix.Target, fingerprint);
                changed = true;
                View.Journal.Write("Dependências", alert.RelativePath,
                    "Declaração atualizada de " + fix.Package.Version + " para " + fix.Target + ". Instalação pendente.");
            }
            catch (OperationCanceledException) { /* O monitor foi pausado ou a pasta foi trocada. */ }
            catch (Exception error)
            {
                if (!LocalSource.Unavailable(error)) throw;
                if (!closed && pending == source)
                    View.Notice("Reparo interrompido. Confira o OSV, a versão declarada, os arquivos de lock e as permissões.");
            }
            finally
            {
                if (!closed && pending == source)
                {
                    pending = null;
                    State("Monitorando");
                    if (changed) Scan(new[] { Path.Combine(settings.Folder, alert.RelativePath) });
                }
                source.Dispose();
            }
        }

        private void RepairIgnore(ScanResult scan, Alert alert)
        {
            try
            {
                var worker = inspection;
                string expected = GitIgnore.Preview(scan.Root, alert.RelativePath);
                string destination = Path.Combine(Path.GetDirectoryName(alert.RelativePath), ".gitignore");
                string prompt = "Adicionar a regra /.env em " + ActivityEntry.SafePath(destination) +
                    "?\n\nO arquivo .env será preservado. A regra não interrompe o rastreamento de arquivos já incluídos no Git.";
                if (!ConfirmRepair(prompt) || Busy || worker != inspection || !CurrentSelection(scan, alert) ||
                    !alert.CanRepairIgnore) return;
                var rules = GitIgnore.Repair(scan.Root, alert.RelativePath, expected);
                View.Journal.Write("Git", alert.RelativePath, "Regra /.env conferida no .gitignore local.");
                Scan(new[] { rules });
            }
            catch (Exception error)
            {
                if (!LocalSource.Unavailable(error)) throw;
                View.Notice("Reparo recusado. Confira se o .gitignore mudou, as permissões e a codificação UTF-8.");
            }
        }

        private void RunAreaAction()
        {
            try
            {
                switch (View.Areas.Active)
                {
                    case Protection.Git:
                        using (var instructions = new IntegrationDialog(settings, store, null))
                            instructions.ShowDialog(View);
                        break;
                    case Protection.Extensions:
                        ChangeOptions();
                        break;
                }
            }
            catch (Exception)
            {
                if (!closed) MessageBox.Show(View, "Não foi possível concluir a ação. Confira as permissões e a pasta escolhida.", "Dev Shield");
            }
        }
    }
}

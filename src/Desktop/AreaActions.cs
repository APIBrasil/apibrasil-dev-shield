using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace DevShield
{
    internal sealed partial class ShieldContext
    {
        private async void RepairSelected()
        {
            var alert = View.Selection;
            if (alert == null || Busy || Paused || closed || inspection == null) return;
            if (alert.CanRepairIgnore) { RepairIgnore(); return; }
            var fix = alert.Fix;
            var scan = View.Current;
            string fingerprint;
            if (fix == null || scan == null || scan.IsSaved || !settings.Osv || !scan.Alerts.Contains(alert) ||
                !scan.Fingerprints.TryGetValue(alert.RelativePath, out fingerprint)) return;
            var worker = inspection;
            string prompt = "Atualizar " + fix.Package.Name + " de " + fix.Package.Version + " para " + fix.Target +
                " em " + alert.RelativePath + "?\n\nO Dev Shield confere a nova versão no OSV e nas listas locais de pacotes. Altera somente a " +
                "declaração se não houver avisos. Depois, instale e teste as dependências no projeto.";
            if (!ConfirmRepair(prompt) || closed || Paused || Busy || worker != inspection ||
                View.Current != scan || View.Selection != alert) return;

            var source = new CancellationTokenSource();
            pending = source;
            State("Conferindo versão…");
            bool changed = false;
            try
            {
                bool clear = await Task.Run(() => worker.CheckTarget(fix, source.Token));
                if (closed || pending != source || View.Current != scan || View.Selection != alert) return;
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

        private void RepairIgnore()
        {
            var alert = View.Selection;
            if (Busy || Paused || View.Current == null || View.Current.IsSaved ||
                alert == null || !alert.CanRepairIgnore || !View.Current.Alerts.Contains(alert)) return;
            try
            {
                var rules = GitIgnore.Repair(settings.Folder, alert.RelativePath);
                View.Journal.Write("Git", alert.RelativePath, "Regra /.env conferida no .gitignore local.");
                Scan(new[] { rules });
            }
            catch (Exception error)
            {
                if (!LocalSource.Unavailable(error)) throw;
                View.Notice("Não foi possível reparar o .gitignore. Confira as permissões, os links e a codificação UTF-8.");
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

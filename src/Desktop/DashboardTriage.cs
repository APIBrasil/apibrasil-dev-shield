using System;
using System.Linq;
using System.Windows.Forms;

namespace DevShield
{
    internal sealed partial class Dashboard
    {
        private AlertDecisions decisions;

        internal void LoadDecisions(string directory, string root)
        {
            decisions = new AlertDecisions(directory, root);
            Ignored = decisions.Ignored;
        }

        private bool CanDecide
        {
            get { return decisions != null && !decisions.Failed && current != null && !current.IsSaved && Selection != null; }
        }

        private void SetupTriageMenu()
        {
            rowMenu.Items.Add(new ToolStripSeparator());
            rowMenu.Items.Add("Investigar…", null, (s,e) => RunInvestigation());
            var ignore = rowMenu.Items.Add("Ignorar…", null, (s,e) => Decide(false));
            var incorrect = rowMenu.Items.Add("Falso positivo…", null, (s,e) => Decide(true));
            rowMenu.Opening += (s,e) => ignore.Enabled = incorrect.Enabled = CanDecide;
        }

        private void AddTriageOptions()
        {
            Option("Comparar verificações…", CompareReadings);
            Option("Ignorar…", () => Decide(false), CanDecide);
            Option("Falso positivo…", () => Decide(true), CanDecide);
            int saved = decisions == null ? 0 : decisions.Entries.Count();
            Option("Alertas ignorados (" + saved + ")…", RestoreDecision, saved > 0);
        }

        private void CompareReadings()
        {
            var scan = current;
            var comparison = scan == null ? null : scan.Comparison;
            if (comparison == null)
            {
                MessageBox.Show(this, "A comparação exige duas leituras completas da mesma pasta com as mesmas " +
                    "regras, fontes e exclusões. Prévias, falhas e versões não resolvidas impedem a comparação.",
                    "Comparação indisponível", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            var items = scan.Alerts.Concat(comparison.Absent).ToArray();
            int index = PanelChoices.Pick(this, "Comparar verificações", comparison.Summary + "\r\nLeitura de " +
                comparison.Previous.ToString("dd/MM/yyyy HH:mm") + ". Inclui alertas ocultos. Ausência não comprova correção.",
                items.Select((a,i) => (i >= scan.Alerts.Count ? "Ausente" : comparison.IsNew(a) ? "Novo" : "Persistente") +
                    "  ·  " + a.Issue.Title + "  ·  " + a.Issue.Package + "  ·  " + a.RelativePath), "Ver detalhes");
            if (index >= 0) DetailDialog.ShowAlert(this, items[index]);
        }

        private void Decide(bool falsePositive)
        {
            if (!CanDecide) return;
            var alert = Selection;
            var owner = decisions;
            string caption = falsePositive ? "Marcar falso positivo" : "Ignorar alerta";
            using (var dialog = new Form())
            {
                var body = new DialogBody(dialog, caption, "\uE7BA", 422);
                body.Section(alert.Issue.Title);
                body.Paragraph(alert.RelativePath);
                body.Paragraph("Silencia esta ocorrência no painel e na bandeja até a evidência mudar. " +
                    "O histórico e as verificações do terminal continuam completos.", 10);
                body.Paragraph("Justificativa local (até 300 caracteres). Não inclua senhas ou chaves.", 12);
                var reason = DialogFields.Input(body, "Justificativa local", "", 0, 0, 600);
                reason.MaxLength = 300;
                body.Row(reason.Parent, 6);
                var footer = DialogFields.Footer(dialog);
                var confirm = DialogFields.FooterButton(footer, "Confirmar", 140, 0, true);
                var cancel = DialogFields.FooterButton(footer, "Cancelar", 120, 152);
                confirm.Enabled = false;
                reason.TextChanged += (s,e) => confirm.Enabled = !String.IsNullOrWhiteSpace(reason.Text);
                dialog.AcceptButton = confirm;
                dialog.CancelButton = cancel;
                confirm.DialogResult = DialogResult.OK;
                cancel.DialogResult = DialogResult.Cancel;
                if (dialog.ShowDialog(this) != DialogResult.OK) return;
                if (decisions != owner || alert != Selection || !CanDecide)
                {
                    Notice("O resultado mudou. Selecione a ocorrência novamente.");
                    return;
                }
                if (!owner.Save(alert, reason.Text, falsePositive))
                {
                    Notice("Não foi possível salvar a decisão local. Confira a justificativa e o acesso à pasta de dados.");
                    return;
                }
            }
            RefreshDecisions();
        }

        private void RestoreDecision()
        {
            var owner = decisions;
            var entries = owner.Entries.OrderBy(d => d.Label).ToArray();
            int index = PanelChoices.Pick(this, "Alertas ignorados",
                "Reative uma ocorrência para voltar a vê-la no painel se ainda estiver presente.",
                entries.Select(e => (e.FalsePositive ? "Falso positivo" : "Ignorado") + " · " + e.Note + " · " + e.Label),
                "Reativar");
            if (index < 0 || decisions != owner) return;
            if (!owner.Restore(entries[index])) Notice("Não foi possível atualizar as decisões locais.");
            else RefreshDecisions();
        }
    }
}

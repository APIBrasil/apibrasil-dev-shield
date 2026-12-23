using System;
using System.Linq;
using System.Threading;
using System.Windows.Forms;

namespace DevShield
{
    internal enum InvestigationAction { Repair, Isolate, Vault }

    internal sealed class InvestigationDialog : Form
    {
        private readonly PackageMaintenance maintenance;
        private readonly Func<bool> current, allowed;
        private readonly Label name, summary, privacy;
        private readonly Button change;
        private readonly Package[] packages;
        private readonly Package linked;
        private Package selection;
        private CancellationTokenSource pending;
        internal readonly Button Query;
        internal InvestigationAction Choice { get; private set; }

        internal InvestigationDialog(ScanResult scan, Alert alert, bool previous, PackageMaintenance maintenance,
                                     Func<bool> current, Func<bool> allowed, bool repair = false, bool isolate = false)
        {
            this.maintenance = maintenance;
            this.current = current;
            this.allowed = allowed;
            packages = scan.Packages ?? new Package[0];
            SuspendLayout();
            var body = new DialogBody(this, alert == null ? "Investigar pacotes" : "Investigar alerta",
                "\uE721", alert == null ? 424 : 688);
            if (alert != null)
            {
                Explain(body, scan, alert, previous);
                linked = packages.FirstOrDefault(p => p.Key == alert.Issue.Package ||
                    (p.Ecosystem == "npm" && p.Name + "@" + p.Version == alert.Issue.Package));
                if (!PackageMaintenance.Supports(linked)) linked = null;
            }
            body.Section("Manutenção de pacotes", alert != null);
            name = body.Paragraph("", 8);
            name.ForeColor = Theme.Ink;
            summary = body.Paragraph("");
            summary.AccessibleRole = AccessibleRole.StatusBar;
            privacy = body.Paragraph("", 8);
            var actions = body.Actions();
            var choose = Theme.ButtonAt(actions, "Escolher pacote", 0, 0, 172);
            choose.Enabled = packages.Any(p => p.Ecosystem == "npm" || p.Ecosystem == "PyPI");
            choose.Click += (s,e) => Choose();
            Query = Theme.ButtonAt(actions, "Consultar manutenção", 0, 0, 216, true);
            Query.Click += (s,e) => Consult();

            var footer = DialogFields.Footer(this);
            var vault = Theme.ButtonAt(footer, "Abrir quarentena", 24, 20, 184, glyph: "\uE72E");
            vault.Click += (s,e) => Finish(InvestigationAction.Vault);
            if (repair || isolate)
            {
                string title = isolate ? "Isolar pacote" : alert.CanRepairIgnore ? "Reparar .gitignore" : "Reparar dependência";
                change = DialogFields.FooterButton(footer, title, 212, 136);
                change.Click += (s,e) => Finish(isolate ? InvestigationAction.Isolate : InvestigationAction.Repair);
            }
            var close = DialogFields.FooterButton(footer, "Fechar", 124);
            close.DialogResult = DialogResult.Cancel;
            CancelButton = close;
            SelectPackage(linked);
            ActiveControl = alert == null && choose.Enabled ? choose : close;
            ResumeLayout(true);
        }

        private static void Explain(DialogBody body, ScanResult scan, Alert alert, bool previous)
        {
            var issue = alert.Issue;
            string confidence = issue.Detail.Contains("Confiança ") ? "" : alert.FromOsv && !previous && !scan.IsSaved
                ? "   ·   Versão identificada pelo OSV" : "   ·   Confiança não informada";
            body.Section(ActivityEntry.SafeText(issue.Title, 320));
            body.Paragraph("Nível " + ActivityEntry.SafeText(issue.Level, 20) + confidence, 8)
                .ForeColor = Theme.LevelColor(issue.Level);
            body.Paragraph(AlertBrowser.Origin(alert.RelativePath) + "   ·   " + ActivityEntry.SafePath(alert.RelativePath))
                .ForeColor = Theme.Body;
            if (issue.Package.Length != 0) body.Paragraph(ActivityEntry.SafeText(issue.Package, 530));
            body.Paragraph(ActivityEntry.SafeText(issue.Detail, 900), 8).ForeColor = Theme.Ink;
            body.Paragraph("Risco e correção", 12).ForeColor = Theme.Accent;
            body.Paragraph(Guidance(alert)).ForeColor = Theme.Body;
            string coverage = scan.IsSaved ? "Leitura salva" : previous ? "Dados de consulta anterior" :
                scan.SourceFailed || scan.Incomplete > 0 || scan.Unresolved > 0 ? "Cobertura parcial" : "Cobertura da leitura";
            coverage += "   ·   " + scan.FileCount.ToString("N0") + (scan.FileCount == 1 ? " arquivo" : " arquivos");
            if (scan.Incomplete > 0) coverage += "   ·   " + scan.Incomplete.ToString("N0") +
                (scan.Incomplete == 1 ? " leitura incompleta" : " leituras incompletas");
            if (scan.Unresolved > 0) coverage += "   ·   " + scan.Unresolved.ToString("N0") +
                (scan.Unresolved == 1 ? " versão pendente" : " versões pendentes");
            if (scan.SourceFailed) coverage += "   ·   Fonte indisponível";
            body.Paragraph(coverage, 12);
        }

        private static string Guidance(Alert alert)
        {
            if (alert.MalwareId.Length > 0)
                return "O pacote pode executar código malicioso. Interrompa o uso, isole a instalação e revise os acessos do projeto.";
            if (alert.Fix != null)
                return "A versão usada tem uma vulnerabilidade conhecida. Avalie atualizar para " +
                    ActivityEntry.SafeText(alert.Fix.Target, 64) + " e teste o projeto.";
            if (alert.CanRepairIgnore)
                return "O .env pode ser incluído no Git. Adicione /.env ao .gitignore local e confira o índice do repositório.";
            if (alert.Issue.Title.StartsWith("Certificado público", StringComparison.Ordinal))
                return "A validade do certificado pode impedir conexões. Confira as datas e substitua o certificado quando necessário.";
            switch (alert.Issue.Area)
            {
                case Protection.Credentials:
                    return "Uma credencial exposta permite acesso indevido. Se for real, substitua-a e retire o valor do código.";
                case Protection.Typos:
                    return "Um nome parecido pode instalar outra biblioteca. Confira a grafia e o responsável antes de instalar.";
                case Protection.Git:
                    return "Uma automação pode expor o repositório. Confira a origem das mudanças e limite as permissões.";
                case Protection.Docker:
                    return "A configuração pode expor o ambiente. Revise privilégios, volumes e portas antes de iniciar o serviço.";
                case Protection.Extensions:
                case Protection.Agents:
                case Protection.Scripts:
                    return "A automação pode executar código local. Confira a origem e desative tarefas desnecessárias antes de prosseguir.";
                default:
                    return "A dependência pode afetar o projeto. Confira a origem e procure uma versão corrigida antes de instalar.";
            }
        }

        private void Choose()
        {
            var choices = packages.Where(PackageMaintenance.Supports).OrderBy(p => p.Key, StringComparer.OrdinalIgnoreCase).ToArray();
            if (choices.Length == 0) { summary.Text = "Nenhum pacote npm ou PyPI com versão exata nesta leitura."; return; }
            int index = PanelChoices.Pick(this, "Escolher pacote",
                "Inclui versões sem alerta. Selecionar um pacote mostra apenas os dados locais.",
                choices.Select(p => p.Key), "Ver dados locais");
            if (index >= 0) SelectPackage(choices[index]);
        }

        internal void SelectPackage(Package package)
        {
            CancelQuery();
            selection = packages.Contains(package) && PackageMaintenance.Supports(package) ? package : null;
            name.Text = selection != null ? selection.Key : packages.Any(p => p.Ecosystem == "npm" || p.Ecosystem == "PyPI")
                ? "Escolha um pacote npm ou PyPI da leitura." : "Esta leitura não contém versões de npm ou PyPI.";
            summary.Text = selection == null ? "Sem dados de manutenção" : maintenance.Local(selection);
            if (change != null) change.Enabled = selection == linked;
            RefreshPermission();
        }

        private void RefreshPermission()
        {
            bool active = current();
            bool permitted = allowed();
            Query.Enabled = active && permitted && pending == null && selection != null;
            privacy.Text = !active ? "Aguarde uma leitura atual e abra a investigação de novo." :
                !permitted ? "Para consultar um registro público, ative a manutenção em Fontes e ajustes." :
                "A consulta pode revelar o nome de um pacote privado ao registro público. Os dados valem por 24 horas.";
        }

        private async void Consult()
        {
            var package = selection;
            if (pending != null || package == null) return;
            if (!current() || !allowed()) { RefreshPermission(); return; }
            using (var source = new CancellationTokenSource())
            {
                pending = source;
                Query.Enabled = false;
                if (change != null) change.Enabled = false;
                summary.Text = "Consultando " + package.Ecosystem + "…";
                Func<bool> authorized = () => !IsDisposed && pending == source && selection == package && current() && allowed();
                try
                {
                    string text = await maintenance.QueryAsync(package, authorized, source.Token);
                    if (pending == source && !IsDisposed) summary.Text = authorized() ? text : maintenance.Local(package);
                }
                catch (OperationCanceledException) { /* Outra seleção ou o fechamento encerrou a consulta. */ }
                finally
                {
                    if (pending == source && !IsDisposed)
                    {
                        pending = null;
                        RefreshPermission();
                        if (change != null) change.Enabled = current() && selection == linked;
                    }
                }
            }
        }

        private void Finish(InvestigationAction action)
        {
            if (action != InvestigationAction.Vault && (!current() || selection != linked || pending != null))
            {
                RefreshPermission();
                return;
            }
            Choice = action;
            DialogResult = DialogResult.OK;
        }

        private void CancelQuery()
        {
            var source = pending;
            pending = null;
            if (source != null) source.Cancel();
        }

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            CancelQuery();
            base.OnFormClosing(e);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing) CancelQuery();
            base.Dispose(disposing);
        }
    }
}

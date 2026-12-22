using System;
using System.Collections.Generic;
using System.Linq;
using System.Windows.Forms;

namespace DevShield
{
    internal static class TeamLayoutTests
    {
        public static void Run()
        {
            using (var view = new TeamDialog(new Settings(), null))
            {
                var fields = Descendants(view).OfType<TextBox>().ToArray();
                var policy = fields.Single(field => field.AccessibleName == "Arquivo de política");
                var summary = fields.Single(field => field.AccessibleName == "Resumo dos relatórios");
                Check.True(fields.All(field => field.BackColor.GetBrightness() < .25f &&
                    field.ForeColor.GetBrightness() > .6f && field.BorderStyle == BorderStyle.None),
                    "Campos da equipe com fundo escuro e texto legível, sem moldura branca do Windows");
                Check.True(policy.ReadOnly && summary.ReadOnly, "A seleção do arquivo não permite editar o caminho");
                Check.Equal("", view.Policy, "A dica do campo vazio não vira uma política");
                Check.True(summary.Text.Contains("100") && summary.Text.Contains("JSON"),
                    "Sem leitura, ainda é possível reunir relatórios existentes");
                Check.Equal(ScrollBars.None, summary.ScrollBars, "Não exibir rolagem quando a prévia cabe inteira");
                summary.Text = String.Join("\r\n", Enumerable.Repeat("Área de proteção", 20));
                Check.Equal(ScrollBars.Vertical, summary.ScrollBars, "Permitir rolagem em resumos extensos");
                summary.Text = "Relatório salvo.";
                Check.Equal(ScrollBars.None, summary.ScrollBars, "Ocultar novamente a barra após um resultado curto");
                Check.True(!Action(view, "Exportar leitura").Enabled && Action(view, "Reunir relatórios").Enabled,
                    "Sem leitura, desabilitar somente a exportação de novos resultados");
                Check.True(!Action(view, "Limpar").Enabled, "Não há política para limpar");
                Check.True(view.AcceptButton != null && view.CancelButton != null,
                    "Permitir salvar ou cancelar por teclado");
            }
            var options = new Settings { PolicyPath = @"D:\equipe\política.txt" };
            var scan = new ScanResult { FileCount = 7 };
            scan.Alerts.Add(new Alert("privado", new Finding("Alto", "privado", "privado", "privado")));
            using (var view = new TeamDialog(options, scan))
            {
                var summary = Descendants(view).OfType<TextBoxBase>().Single(box => box.Multiline);
                Check.True(summary.Text.Contains("7 arquivos") && summary.Text.Contains("1 alerta") &&
                    !summary.Text.Contains("privado"), "Prévia mostra somente totais da leitura atual");
                Check.True(Action(view, "Exportar leitura").Enabled, "Habilitar exportação após a leitura");
                Check.Equal(options.PolicyPath, view.Policy, "Preservar caminho da política já escolhida");
                Check.True(Action(view, "Limpar").Enabled, "Permitir remover o vínculo de uma política existente");
                Descendants(view).OfType<TextBox>().Single(box => !box.Multiline).Clear();
                Check.True(view.Policy == "" && !Action(view, "Limpar").Enabled && options.PolicyPath != "",
                    "Limpar no painel preserva a configuração original até salvar");
            }
        }

        private static Button Action(Control form, string text)
        {
            return Descendants(form).OfType<Button>().Single(button => button.Text == text);
        }

        private static IEnumerable<Control> Descendants(Control parent)
        {
            foreach (Control child in parent.Controls)
            {
                yield return child;
                foreach (var item in Descendants(child)) yield return item;
            }
        }
    }
}

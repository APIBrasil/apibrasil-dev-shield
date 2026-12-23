using System;
using System.IO;
using System.Linq;
using System.Text;

namespace DevShield
{
    internal static class TriageTests
    {
        private static Alert Sample(string file, string severity = "Alto", string evidence = "a")
        {
            return new Alert(file, new Finding(severity, "Revisar", "Indício local", "npm/demo@1"), evidence);
        }

        public static void Run()
        {
            var data = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "triage-" + Guid.NewGuid().ToString("N")));
            try
            {
                var root = data.CreateSubdirectory("pasta").FullName;
                var alert = Sample("src.js");
                var choices = new AlertDecisions(data.FullName, root);
                Check.True(!choices.Save(alert, "   ", false), "Exigir uma justificativa");
                Check.True(choices.Save(alert, "justificativa privada", true), "Salvar falso positivo");
                var file = data.GetFiles("*.decisions").Single();
                Check.True(!Encoding.UTF8.GetString(File.ReadAllBytes(file.FullName)).Contains("justificativa"), "Proteger o motivo");
                choices = new AlertDecisions(data.FullName, root + "\\");
                Check.True(choices.Ignored(alert) && choices.Entries.Single().FalsePositive, "Recuperar após reinício");
                Check.True(!choices.Ignored(Sample("src.js", "Crítico")) && !choices.Ignored(Sample("src.js","Alto","b"))
                    && !choices.Ignored(Sample("other.js")), "Não ocultar evidência, gravidade ou arquivo diferente");
                Check.True(!new AlertDecisions(data.FullName, data.FullName).Ignored(alert), "Separar raiz");
                var result = new ScanResult { Packages = new Package[0] };
                result.Alerts.Add(alert);
                int reports = 0;
                var notifications = new AlertChanges();
                Check.Equal(0, notifications.Update(result, a => reports++, false, choices.Ignored), "Silenciar na bandeja");
                Check.True(reports == 1 && result.ExitCode == 1, "Preservar logs e bloqueio");
                result.Alerts[0] = Sample("src.js", "Crítico");
                Check.Equal(1, notifications.Update(result, null, false, choices.Ignored),
                    "Avisar novamente após aumento de gravidade de um alerta ignorado");
                var index = new FolderIndex(root);
                var path = Path.Combine(root, @".git\hooks\pre-commit");
                index.Files[path] = FileAnalyzer.Analyze(path, "#!/bin/sh\necho um");
                var first = ScanResult.Create(index, null, null).Alerts.First();
                index.Files[path] = FileAnalyzer.Analyze(path, "#!/bin/sh\necho dois");
                var edited = ScanResult.Create(index, null, null).Alerts.First();
                Check.True(first.DecisionKey != edited.DecisionKey, "Alterar o comando do hook invalida a decisão");
                var vault = Path.Combine(root, "certificado.pfx");
                File.WriteAllBytes(vault, new byte[] { 1, 2 });
                index.Update(null, System.Threading.CancellationToken.None);
                var oldKey = ScanResult.Create(index, null, null).Alerts.Single().DecisionKey;
                File.WriteAllBytes(vault, new byte[] { 2, 3, 4 });
                index.Update(null, System.Threading.CancellationToken.None);
                Check.True(ScanResult.Create(index, null, null).Alerts.Single().DecisionKey != oldKey,
                    "Reativar alerta quando mudam metadados do contêiner");
                Check.True(choices.Restore(choices.Entries.Single()) && !choices.Ignored(alert), "Reativar");
                File.WriteAllBytes(file.FullName, new byte[] { 7, 1 });
                choices = new AlertDecisions(data.FullName, root);
                Check.True(choices.Failed && !choices.Ignored(alert) && !choices.Save(alert, "Motivo", false), "Recusar arquivo inconsistente");
            }
            finally { data.Delete(true); }
        }
    }
}

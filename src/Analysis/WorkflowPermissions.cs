using System;
using System.Collections.Generic;
using System.Linq;

namespace DevShield
{
    internal static class WorkflowPermissions
    {
        private const int MaxPermissionFindings = 1024;
        private static readonly HashSet<string> Resources = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
            "actions", "artifact-metadata", "attestations", "checks", "contents", "deployments", "discussions",
            "id-token", "issues", "packages", "pages", "pull-requests", "security-events", "statuses"
        };

        internal static void Read(YamlBlock workflow, FileScan scan)
        {
            YamlBlock defaults = null, jobs = null;
            foreach (var field in workflow.Children())
            {
                if (field.Key == "permissions") defaults = field;
                if (field.Key == "jobs") jobs = field;
            }
            var inherited = Writes(defaults);
            int limit = scan.Report.Findings.Count + MaxPermissionFindings;
            if (jobs == null) { Check(inherited, null, false, scan, limit); return; }
            foreach (var job in jobs.Children())
            {
                // Até um mapa vazio substitui todas as permissões herdadas.
                var permissions = job.Children().FirstOrDefault(f => f.Key == "permissions");
                var writes = permissions == null ? inherited : Writes(permissions);
                if (!Check(writes, job, permissions == null, scan, limit)) return;
            }
        }

        private static Dictionary<string,int> Writes(YamlBlock permissions)
        {
            var writes = new Dictionary<string,int>(StringComparer.OrdinalIgnoreCase);
            if (permissions == null) return writes;
            if (YamlBlock.Unquote(permissions.Value) == "write-all")
                writes.Add("write-all", permissions.Line);
            else
                foreach (var field in permissions.Children())
                    if (Resources.Contains(field.Key) && !writes.ContainsKey(field.Key) && YamlBlock.Unquote(field.Value) == "write")
                        writes.Add(field.Key.ToLowerInvariant(), field.Line);
            return writes;
        }

        private static bool Check(Dictionary<string,int> writes, YamlBlock job, bool inherited, FileScan scan, int limit)
        {
            foreach (var entry in writes)
            {
                if (scan.Report.Findings.Count >= limit)
                {
                    scan.Report.Warning = "Limite de alertas de permissões do workflow atingido. Verificação parcial.";
                    return false;
                }
                Review(entry.Key, entry.Value, job, inherited, scan);
            }
            return true;
        }

        private static void Review(string resource, int line, YamlBlock job, bool inherited, FileScan scan)
        {
            string scope = job == null ? "O workflow solicita " : inherited ?
                "O job herda do workflow " : "O job da linha " + job.Line + " solicita ";
            string privilege = resource == "write-all" ? "escrita ampla (write-all)" :
                resource == "id-token" ? "permissão para emitir tokens OIDC (id-token)" : "escrita em " + resource;
            string detail = "Linha " + (inherited ? job.Line : line) + ". " + scope + privilege +
                ". Conceda apenas os privilégios necessários para essa tarefa.";
            string evidence = FileAnalyzer.Fingerprint((job == null ? "" : job.Key) + "\0" + resource);
            scan.Report.Findings.Add(new Finding("Revisar", "Permissão de escrita no workflow", detail, "",
                Protection.Git, evidence));
        }
    }
}

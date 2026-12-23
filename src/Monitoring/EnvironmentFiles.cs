using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;

namespace DevShield
{
    // O .env nunca passa pelos leitores de conteúdo, pelo cache ou pelo inventário de arquivos lidos.
    internal sealed class EnvironmentFiles
    {
        private readonly Dictionary<string, Alert> checks =
            new Dictionary<string, Alert>(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> unavailable = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        public int Incomplete { get { return unavailable.Count; } }
        private readonly string root;
        private readonly ScanBudget budget;

        public EnvironmentFiles(string root, ScanBudget budget)
        {
            this.root = root;
            this.budget = budget;
        }

        public static bool Related(string path)
        {
            string name = Path.GetFileName(path);
            return name.Equals(".env", StringComparison.OrdinalIgnoreCase) ||
                name.Equals(".gitignore", StringComparison.OrdinalIgnoreCase) ||
                path.EndsWith(@"\.git\index", StringComparison.OrdinalIgnoreCase);
        }

        public void Clear() { checks.Clear(); unavailable.Clear(); }

        public void Changed(string path, CancellationToken token)
        {
            if (!path.StartsWith(root, StringComparison.OrdinalIgnoreCase) || budget.Excludes(path)) return;
            string parent = Path.GetDirectoryName(path);
            if (Path.GetFileName(path).Equals(".env", StringComparison.OrdinalIgnoreCase))
            {
                Check(path, token);
                return;
            }
            if (path.EndsWith(@"\.git\index", StringComparison.OrdinalIgnoreCase))
                parent = Path.GetDirectoryName(parent);
            string prefix = parent.TrimEnd('\\') + "\\";
            foreach (string file in new List<string>(checks.Keys))
                if (file.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) Check(file, token);
        }

        public void Check(string path, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            string folder = Path.GetDirectoryName(path);
            if (!path.StartsWith(root, StringComparison.OrdinalIgnoreCase) || budget.Excludes(path) ||
                path.IndexOf(@"\.git\", StringComparison.OrdinalIgnoreCase) >= 0) return;
            checks.Remove(path);
            unavailable.Remove(path);
            try
            {
                if (!FolderIndex.IsLocal(folder) || (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
                {
                    MarkUnavailable(path);
                    return;
                }
            }
            catch (FileNotFoundException) { return; }
            catch (Exception error)
            {
                if (!LocalSource.Unavailable(error)) throw;
                MarkUnavailable(path);
                return;
            }
            string relative = path.Substring(root.Length);
            var status = GitEnvironment.Check(folder, token, root, budget);
            Alert alert = null;
            if (status == GitEnvironmentStatus.Excluded)
            {
                alert = new Alert(relative, new Finding("Revisar", "Rastreamento do .env não confirmado",
                    "Os dados do Git estão em uma pasta ignorada. Para conferir o índice, reveja as exclusões nos ajustes.",
                    "", Protection.Git));
            }
            else if (status == GitEnvironmentStatus.Tracked || status == GitEnvironmentStatus.TrackedUnprotected)
            {
                alert = new Alert(relative, new Finding("Alto", ".env já rastreado pelo Git",
                    "A regra de exclusão não interrompe o rastreamento. Revise o índice e substitua segredos expostos.",
                    "", Protection.Git)) { CanRepairIgnore = status == GitEnvironmentStatus.TrackedUnprotected };
            }
            else if (status != GitEnvironmentStatus.Ignored)
            {
                try
                {
                    if (status == GitEnvironmentStatus.Unprotected || !GitIgnore.HasRule(root, folder, budget))
                    {
                        bool confirmed = status == GitEnvironmentStatus.Unprotected;
                        alert = new Alert(relative, new Finding(confirmed ? "Alto" : "Revisar",
                            confirmed ? ".env fora do .gitignore" : ".env sem regra de exclusão confirmada",
                            "Reparar adiciona /.env ao .gitignore da mesma pasta. Confira também se o Git já rastreia o arquivo.",
                            "", Protection.Git)) { CanRepairIgnore = true };
                    }
                    else if (HasRepository(folder))
                    {
                        alert = new Alert(relative, new Finding("Revisar", "Rastreamento do .env não confirmado",
                            "Há uma regra de exclusão, mas não foi possível verificar se o .env já está no índice do Git.",
                            "", Protection.Git));
                    }
                }
                catch (Exception error)
                {
                    if (!LocalSource.Unavailable(error)) throw;
                    alert = new Alert(relative, new Finding("Revisar", "Não foi possível conferir o .gitignore",
                        "Verifique o acesso ao arquivo e as regras para o .env.", "", Protection.Git));
                }
            }
            checks[path] = alert;
        }

        private void MarkUnavailable(string path)
        {
            // Manter o caminho entre os candidatos à próxima mudança do índice ou das regras.
            checks[path] = null;
            unavailable.Add(path);
        }

        private bool HasRepository(string folder)
        {
            for (var dir = new DirectoryInfo(folder); dir != null; dir = dir.Parent)
            {
                if (!(dir.FullName.TrimEnd('\\') + "\\").StartsWith(root, StringComparison.OrdinalIgnoreCase)) break;
                var git = Path.Combine(dir.FullName, ".git");
                if (budget.Excludes(git)) return true;
                if (Directory.Exists(git) || File.Exists(git)) return true;
            }
            return false;
        }

        public void Include(ScanResult result)
        {
            foreach (var alert in checks.Values)
                if (alert != null) result.Alerts.Add(alert);
        }
    }
}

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
        private readonly string root;

        public EnvironmentFiles(string root) { this.root = root; }

        public static bool Related(string path)
        {
            string name = Path.GetFileName(path);
            return name.Equals(".env", StringComparison.OrdinalIgnoreCase) ||
                name.Equals(".gitignore", StringComparison.OrdinalIgnoreCase) ||
                path.EndsWith(@"\.git\index", StringComparison.OrdinalIgnoreCase);
        }

        public void Clear() { checks.Clear(); }

        public void Changed(string path, CancellationToken token)
        {
            if (!path.StartsWith(root, StringComparison.OrdinalIgnoreCase)) return;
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
            if (!path.StartsWith(root, StringComparison.OrdinalIgnoreCase) ||
                path.IndexOf(@"\.git\", StringComparison.OrdinalIgnoreCase) >= 0) return;
            checks.Remove(path);
            if (!FolderIndex.IsLocal(folder)) return;
            var file = new FileInfo(path);
            if (!file.Exists || (file.Attributes & FileAttributes.ReparsePoint) != 0) return;
            string relative = path.Substring(root.Length);
            var status = GitEnvironment.Check(folder, token, root);
            Alert alert = null;
            if (status == GitEnvironmentStatus.Tracked || status == GitEnvironmentStatus.TrackedUnprotected)
            {
                alert = new Alert(relative, new Finding("Alto", ".env já rastreado pelo Git",
                    "A regra de exclusão não interrompe o rastreamento. Revise o índice e substitua segredos expostos.",
                    "", Protection.Git)) { CanRepairIgnore = status == GitEnvironmentStatus.TrackedUnprotected };
            }
            else if (status != GitEnvironmentStatus.Ignored)
            {
                try
                {
                    if (status == GitEnvironmentStatus.Unprotected || !GitIgnore.HasRule(root, folder))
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

        private bool HasRepository(string folder)
        {
            for (var dir = new DirectoryInfo(folder); dir != null; dir = dir.Parent)
            {
                if (!(dir.FullName.TrimEnd('\\') + "\\").StartsWith(root, StringComparison.OrdinalIgnoreCase)) break;
                var git = Path.Combine(dir.FullName, ".git");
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

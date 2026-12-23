using System;
using System.Collections.Generic;
using System.IO;
using System.Text.RegularExpressions;

namespace DevShield
{
    // Só entram arquivos de projeto. Dependências instaladas têm análise própria nos manifestos.
    internal static class WorkspaceRules
    {
        private const int MaxCharacters = 1024 * 1024;
        private static readonly HashSet<string> SourceExtensions = new HashSet<string> {
            ".js", ".cjs", ".mjs", ".ts", ".tsx", ".jsx", ".vue", ".svelte", ".py", ".php",
            ".rb", ".cs", ".java", ".kt", ".go", ".rs", ".sh", ".bash", ".ps1", ".cmd", ".bat",
            ".yml", ".yaml", ".toml", ".config", ".ini", ".properties", ".key", ".ppk"
        };
        private static readonly HashSet<string> GitHooks = new HashSet<string> {
            "applypatch-msg", "pre-applypatch", "post-applypatch", "pre-commit", "pre-merge-commit",
            "prepare-commit-msg", "commit-msg", "post-commit", "pre-rebase", "post-checkout", "post-merge",
            "pre-push", "pre-receive", "update", "proc-receive", "post-receive", "post-update",
            "reference-transaction", "push-to-checkout", "pre-auto-gc", "post-rewrite", "sendemail-validate",
            "fsmonitor-watchman", "p4-changelist", "p4-prepare-changelist", "p4-post-changelist", "p4-pre-submit"
        };
        private static readonly string[] IgnoredFolders = {
            "node_modules", "vendor", "site-packages", ".venv", "venv", "__pycache__", ".yarn", ".next",
            "obj", "dist", "coverage"
        };
        private static readonly Regex HookPath = FileScan.Pattern(
            @"(?:\A|[\\/])(?:\.git[\\/]hooks|\.husky|\.githooks)[\\/][^\\/:]*\z", RegexOptions.RightToLeft);
        private static readonly Regex GitConfig = FileScan.Pattern(@"(?:\A|[\\/])\.git[\\/]config\z", RegexOptions.RightToLeft);
        private static readonly Regex RecommendedExtensions = FileScan.Pattern(
            @"(?:\A|[\\/])\.vscode[\\/]extensions\.json\z", RegexOptions.RightToLeft);
        private const string ExtensionsFolder = @"(?:\A|[\\/])\.vscode(?:-insiders)?[\\/]extensions[\\/]";
        private static readonly Regex InstalledExtension = FileScan.Pattern(
            ExtensionsFolder + @"[^\\/]+[\\/]package\.json\z", RegexOptions.RightToLeft);
        private static readonly Regex ExtensionFiles = FileScan.Pattern(ExtensionsFolder, RegexOptions.RightToLeft);
        private static readonly HashSet<string> AgentNames = new HashSet<string> {
            "agents.md", "agents.override.md", "claude.md", "claude.local.md", "skill.md", "gemini.md",
            "copilot-instructions.md", ".cursorrules", ".mcp.json", "mcp.json", "claude_desktop_config.json"
        };
        private static readonly Regex AgentPath = FileScan.Pattern(
            @"(?:\A|[\\/])(?:\.cursor[\\/]rules[\\/].+\.mdc?|" +
            @"\.codex[\\/]config\.toml|\.vscode[\\/](?:tasks|settings)\.json|" +
            @"\.(?:claude|cursor|codex|github|gemini)[\\/](?:settings(?:\.local)?\.json|hooks\.json|" +
            @"hooks[\\/][^\\/]+\.(?:json|sh|bash|py|[cm]?js|ps1)))\z", RegexOptions.RightToLeft);
        private static readonly Regex DockerName = FileScan.Pattern(
            @"\A(?:(?:dockerfile|containerfile)(?:[.-].+)?|(?:docker-)?compose(?:[.-].+)?\.ya?ml)\z");
        private static readonly HashSet<string> ConfigNames = new HashSet<string> {
            "package.json", "composer.json", "auth.json", ".npmrc", ".pypirc", ".netrc", "id_rsa", "id_ed25519",
            "id_ecdsa", "id_dsa", "id_ecdsa_sk", "id_ed25519_sk"
        };
        private static readonly Regex JsonConfig = FileScan.Pattern(
            @"\A(?:appsettings|settings|config|secrets|credentials)(?:\.[^.]+)*\.jsonc?\z");

        public static bool Supports(string path)
        {
            bool inGit;
            return Identify(path, out inGit).HasValue;
        }

        internal static Protection? Identify(string path, out bool inGit)
        {
            inGit = false;
            if (String.IsNullOrEmpty(path)) return null;
            return Identify(path, Path.GetFileName(path).ToLowerInvariant(), out inGit);
        }

        internal static Protection? Identify(string path, string name, out bool inGit)
        {
            int directoryLength = path.Length - name.Length;
            var folders = new Folders(path, directoryLength);
            inGit = folders.Git;
            if (folders.Ignored || name.StartsWith(".env", StringComparison.Ordinal)) return null;
            if (name == "pnpm-lock.yaml" || name == "packages.config") return null;
            if (folders.Git || folders.Husky || folders.GitHooks)
            {
                if (HookPath.IsMatch(path))
                    return GitHooks.Contains(name) ? (Protection?)Protection.Git : null;
                if (name == "config" && GitConfig.IsMatch(path)) return Protection.Git;
                if (inGit || folders.Husky) return null;
            }
            if (folders.VSCode)
            {
                if ((name == "extensions.json" && RecommendedExtensions.IsMatch(path)) ||
                    (name == "package.json" && InstalledExtension.IsMatch(path))) return Protection.Extensions;
                if (ExtensionFiles.IsMatch(path)) return null;
            }
            if (folders.HasDotFolder)
            {
                if (WorkflowRules.IsWorkflow(path)) return Protection.Git;
                if (AgentPath.IsMatch(path)) return Protection.Agents;
            }
            if (AgentNames.Contains(name) && (directoryLength == 0 || path[directoryLength - 1] != ':'))
                return Protection.Agents;
            string extension = Path.GetExtension(name);
            if ((extension == ".dockerfile" && name.Length > extension.Length) || DockerName.IsMatch(name))
                return Protection.Docker;
            if (name.EndsWith(".min.js", StringComparison.Ordinal)) return null;
            if (SourceExtensions.Contains(extension) || ConfigNames.Contains(name) ||
                CertificateSignals.IsCertificate(name) || CertificateSignals.IsContainer(name) ||
                ((extension == ".json" || extension == ".jsonc") && JsonConfig.IsMatch(name)))
                return Protection.Credentials;
            return null;
        }

        // Verificar os segmentos no caminho original evita normalizar a pasta a cada arquivo.
        private struct Folders
        {
            public readonly bool Ignored, Git, Husky, GitHooks, VSCode, HasDotFolder;

            public Folders(string path, int directoryLength)
            {
                this = default(Folders);
                int start = 0;
                for (int i = 0; i < directoryLength; i++)
                {
                    if (path[i] != '\\' && path[i] != '/') continue;
                    int length = i - start;
                    if (path[start] == '.')
                    {
                        HasDotFolder = true;
                        if (Matches(path, start, length, ".git")) Git = true;
                        else if (Matches(path, start, length, ".husky")) Husky = true;
                        else if (Matches(path, start, length, ".githooks")) GitHooks = true;
                        else if (Matches(path, start, length, ".vscode") ||
                            Matches(path, start, length, ".vscode-insiders")) VSCode = true;
                    }
                    // Mesmo em uma pasta ignorada, .git impede a leitura de manifestos.
                    if (!Ignored) Ignored = IsIgnored(path, start, length);
                    start = i + 1;
                }
            }

            private static bool IsIgnored(string path, int start, int length)
            {
                foreach (string folder in IgnoredFolders)
                    if (Matches(path, start, length, folder)) return true;
                return false;
            }

            private static bool Matches(string path, int start, int length, string folder)
            {
                return length == folder.Length &&
                    String.Compare(path, start, folder, 0, length, StringComparison.OrdinalIgnoreCase) == 0;
            }
        }

        public static void Read(string path, string text, FileScan scan, Protection area)
        {
            string name = Path.GetFileName(path).ToLowerInvariant();
            if (area == Protection.Credentials && CertificateSignals.IsContainer(name))
            {
                CertificateSignals.ReportContainer(scan);
                return;
            }
            if (String.IsNullOrEmpty(text) && !CertificateSignals.IsCertificate(name)) return;
            // Manifestos de dependências continuam sujeitos ao limite próprio do leitor JSON.
            bool manifest = name == "package.json" || name == "composer.json";
            if (!manifest && text.Length > MaxCharacters)
            {
                text = text.Substring(0, MaxCharacters);
                if (scan.Report.Warning.Length == 0)
                    scan.Report.Warning = "Verificação parcial do projeto. O texto excede o limite de análise local.";
            }
            if (area == Protection.Git && WorkflowRules.IsWorkflow(path))
            {
                WorkflowRules.Read(text, scan);
                return;
            }
            if (text.Length <= MaxCharacters)
            {
                scan.Report.CredentialsChecked = true;
                CredentialSignals.Read(text, scan, CredentialSignals.AllowsBareValues(name));
            }
            if (area == Protection.Credentials && CertificateSignals.IsCertificate(name))
                CertificateSignals.Read(name, text, scan);
            switch (area)
            {
                case Protection.Git:
                    ProjectAutomation.ReadGit(name, text, scan);
                    break;
                case Protection.Agents:
                    AgentRules.Read(name, text, scan);
                    break;
                case Protection.Docker:
                    ProjectAutomation.ReadDocker(name, text, scan);
                    break;
                case Protection.Extensions:
                    ProjectAutomation.ReadExtension(name, text, scan);
                    break;
            }
        }
    }
}

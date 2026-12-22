using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;

namespace DevShield
{
    // Leitura estática de campos e blocos YAML. Nunca expandir expressões ou executar as etapas.
    internal sealed class WorkflowRules
    {
        private const int MaxLines = 50000;
        private const int MaxLineLength = 65536;
        private static readonly Regex WorkflowPath = FileScan.Pattern(
            @"(?:^|[\\/])(?:\.github[\\/]workflows|\.workflows)[\\/][^\\/]+\.ya?ml\z");
        private static readonly Regex Privileged = FileScan.Pattern(@"\b(?:pull_request_target|workflow_run)\b");
        private static readonly Regex Head = FileScan.Pattern(
            @"\b(?:ref|repository)['""]?\s*:.*(?:github\.(?:head_ref|event\.(?:pull_request\.head\.|workflow_run\.head_))|refs/pull/)");
        private static readonly Regex RemoteAction = FileScan.Pattern(
            @"^(?!(?:actions|github)/)[\w.-]+/[\w./-]+@(?![0-9a-f]{40}$)\S+$");
        private static readonly Regex Injection = FileScan.Pattern(
            @"\$\{\{[^}]*\bgithub\.(?:head_ref\b|event\.(?:inputs\.|(?:issue|comment|discussion|review|pull_request)\." +
            @"(?:title|body|head\.ref)\b|(?:head_commit|commits[^\s}]{0,12})\.message\b))");
        private static readonly Regex Download = FileScan.Pattern(
            @"\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring)\b");
        private static readonly Regex Destination = FileScan.Pattern(
            @"\s(?:-o|--output(?:-document)?|-outfile)[=\s]+['""]?(?:\./)?([^\s'"";&|]+)");
        private static readonly Regex RunFile = FileScan.Pattern(
            @"^(?:sudo\s+)?(?:(?:/bin/)?(?:sh|bash|node|python[0-9.]*|pwsh)\s+['""]?(?:\./)?|\./)([^\s'"";&|]+)");
        private static readonly Regex Execute = FileScan.Pattern(
            @"(?:[|;&]\s*(?:sudo\s+)?(?:/bin/)?(?:bash|sh|zsh|node|python[0-9.]*|powershell|pwsh|iex|invoke-expression)\b|" +
            @"\b(?:iex|invoke-expression|eval)\s*[($]|\b(?:bash|sh)\s+<\()");
        private static readonly Regex Decode = FileScan.Pattern(@"\b(?:base64\s+-(?:d|-decode)|frombase64string)\b");
        private static readonly Regex Secret = FileScan.Pattern(
            @"\$\{\{[^}]*(?:\bsecrets\b|\bgithub\.token\b)|\$\{?(?:env:)?(?:github_token|gh_token|npm_token|aws_secret_access_key)\b");
        private static readonly Regex Variable = FileScan.Pattern(@"\$(?:\{\{\s*env\.|\{?(?:env:)?)([a-z_]\w*)");
        private static readonly Regex Network = FileScan.Pattern(
            @"\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod|requests\.post|axios\.post|fetch)\b");
        private static readonly Regex Payload = FileScan.Pattern(
            @"(?:\s(?:--(?:data|form|post-data|post-file|upload-file)\b|(?-i:-[dFT]\b)|-body\b)|\b(?:requests|axios)\.post\b|\bbody\s*:)");
        private static readonly Regex Header = FileScan.Pattern(
            @"\s(?:-H|--header|-u|--user)\s+(?:'[^']*'|""[^""]*""|\S+)");
        private static readonly Regex UploadFile = FileScan.Pattern(
            @"(?:\s(?:--upload-file|--post-file|-infile|(?-i:-T))[\s=]|(?:[\s='""]|--data(?:-binary)?=)@[^\s'""-])");
        private static readonly Regex FileTransfer = FileScan.Pattern(
            @"(?:\b(?:scp|rsync)\b.*\S+:\S+|\baws\s+s3\s+(?:cp|sync)\s+\S+\s+s3://)");
        private static readonly Regex Sensitive = FileScan.Pattern(
            @"(?:^|[\s/\\@'""])(?:\.env(?!\.(?:example|sample|template)\b)|\.ssh|\.aws|\.npmrc|\.pypirc|\.netrc|" +
            @"\.git[/\\]config|id_rsa|id_ed25519)\b|\.(?:pem|key)\b");
        private static readonly Regex Copy = FileScan.Pattern(
            @"(?:^|[;&|])\s*(?:cp|copy|copy-item)\s+(?:-\S+\s+)*['""]?([^\s'""]+)");
        private static readonly Regex Archive = FileScan.Pattern(@"(?:^|[;&|])\s*(?:zip|tar)\s+");
        private static readonly Regex Workspace = FileScan.Pattern(
            @"^(?:\./?|\$github_workspace|\$\{\{\s*github\.workspace\s*\}\}|\*\*(?:/\*)?)$");
        private static readonly Regex Dump = FileScan.Pattern(@"\b(?:printenv|env)\s*\||\btojson\(\s*(?:secrets|github)\s*\)");
        private static readonly Regex Output = FileScan.Pattern(@"^(?:echo|printf|write-output|write-host)\s+");
        private static readonly Regex Approval = FileScan.Pattern(@"\bgh\s+pr\s+(?:review\b.*--approve|merge\b.*--admin)\b");
        private static readonly Regex Miner = FileScan.Pattern(@"(?:\b(?:xmrig|minerd)\b|stratum\+(?:tcp|ssl)://)");

        private sealed class Row
        {
            public int Number, Depth;
            public string Text;
        }

        private readonly FileScan scan;
        private readonly HashSet<string> reported = new HashSet<string>();
        private readonly HashSet<string> workflowSecrets = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> jobSecrets = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> stepSecrets = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private readonly List<Row> commands = new List<Row>();

        private WorkflowRules(FileScan scan) { this.scan = scan; }

        public static bool IsWorkflow(string path)
        {
            return !String.IsNullOrEmpty(path) && (path.EndsWith(".yml", StringComparison.OrdinalIgnoreCase) ||
                path.EndsWith(".yaml", StringComparison.OrdinalIgnoreCase)) && WorkflowPath.IsMatch(path);
        }

        public static void Read(string text, FileScan scan)
        {
            var workflow = new WorkflowRules(scan);
            workflow.Review(workflow.Rows(text));
        }

        private List<Row> Rows(string text)
        {
            var rows = new List<Row>();
            var credentials = new FileScan();
            scan.Report.CredentialsChecked = true;
            using (var reader = new StringReader(text))
            {
                int number = 0;
                string raw;
                while ((raw = reader.ReadLine()) != null)
                {
                    if (++number > MaxLines || raw.Length > MaxLineLength)
                    {
                        scan.Report.Warning = "Workflow acima do limite de leitura. Verificação parcial.";
                        break;
                    }
                    // Uma chave literal continua exposta mesmo em um comentário.
                    CredentialSignals.Read(raw, credentials, true);
                    foreach (var found in credentials.Report.Findings)
                        Add(number, found.Title, found.Detail, found.Level, Protection.Credentials);
                    if (credentials.Report.Findings.Count != 0) credentials = new FileScan();
                    string line = raw.TrimStart();
                    int depth = raw.Length - line.Length;
                    line = WithoutComment(line).TrimEnd();
                    if (line.Length == 0) continue;
                    scan.ExtractUrls(line);
                    rows.Add(new Row { Number = number, Text = line, Depth = depth });
                }
            }
            return rows;
        }

        private static string WithoutComment(string value)
        {
            char quote = '\0';
            for (int i = 0; i < value.Length; i++)
            {
                char c = value[i];
                if (quote == '"' && c == '\\') { i++; continue; }
                if (quote != '\0') { if (quote == c) quote = '\0'; continue; }
                if (c == '#' && (i == 0 || Char.IsWhiteSpace(value[i-1]))) return value.Substring(0, i);
                if (c == '"' || c == '\'') quote = c;
            }
            return value;
        }

        private void Review(List<Row> rows)
        {
            bool privileged = false;
            int trigger = -1, step = -1, jobEnv = -1, env = -1, head = 0;
            string action = "";
            for (int i = 0; i < rows.Count; i++)
            {
                var row = rows[i];
                int depth = row.Depth;
                string content = row.Text;
                bool item = content.StartsWith("- ", StringComparison.Ordinal);
                if (item || depth <= step)
                {
                    ReviewStep();
                    action = "";
                    step = item ? depth : -1;
                }
                if (depth < jobEnv) { jobEnv = -1; jobSecrets.Clear(); }
                if (item) { content = content.Substring(2).TrimStart(); depth += 2; }
                if (depth <= trigger) trigger = -1;
                if (trigger >= 0 && item && Privileged.IsMatch(content)) privileged = true;
                if (depth <= env) env = -1;
                int colon = content.IndexOf(':');
                if (colon < 0) continue;
                string key = Unquote(content.Substring(0, colon)).ToLowerInvariant();
                string value = Unquote(content.Substring(colon + 1));
                if (key == "on") { trigger = depth; privileged |= Privileged.IsMatch(value); }
                else if (trigger >= 0 && (key == "pull_request_target" || key == "workflow_run")) privileged = true;
                if (key == "permissions" && value == "write-all")
                    Add(row.Number, "Permissões amplas no workflow", "Conceda escrita apenas nos recursos necessários.", "Revisar");
                if (key == "env") env = depth;
                else if (env >= 0 && Secret.IsMatch(value))
                {
                    if (step >= 0) stepSecrets.Add(key);
                    else if (env == 0) workflowSecrets.Add(key);
                    else { jobEnv = env; jobSecrets.Add(key); }
                }
                if (key == "uses")
                {
                    action = value.ToLowerInvariant();
                    if (RemoteAction.IsMatch(action))
                        Add(row.Number, "Action externa sem SHA completo", "Confira o autor e fixe uma revisão confiável.", "Revisar");
                }
                if ((key == "ref" || key == "repository" || key == "with") &&
                    action.StartsWith("actions/checkout@", StringComparison.Ordinal) && Head.IsMatch(content) && head == 0)
                    head = row.Number;
                bool artifact = action.StartsWith("actions/upload-artifact@", StringComparison.Ordinal) && key == "path";
                bool block = value.StartsWith("|", StringComparison.Ordinal) || value.StartsWith(">", StringComparison.Ordinal);
                if (!block)
                {
                    if (artifact) CheckArtifact(row.Number, value);
                    if (key == "run") commands.Add(new Row { Number = row.Number, Text = value });
                    continue;
                }
                // Não associar o download de uma etapa ao comando de execução de outra.
                var command = new StringBuilder();
                int first = 0;
                while (i + 1 < rows.Count && rows[i+1].Depth > depth)
                {
                    var part = rows[++i];
                    if (artifact) CheckArtifact(part.Number, Unquote(part.Text));
                    if (key != "run") continue;
                    if (command.Length == 0) first = part.Number;
                    bool join = value[0] == '>' || part.Text.EndsWith("|") || part.Text.EndsWith("\\") || part.Text.EndsWith("&&");
                    command.Append(part.Text.TrimEnd('\\')).Append(' ');
                    if (join && i + 1 < rows.Count && rows[i+1].Depth > depth) continue;
                    commands.Add(new Row { Number = first, Text = command.ToString().TrimEnd() });
                    command.Clear();
                }
            }
            ReviewStep();
            if (privileged && head != 0)
                Add(head, "Checkout de PR com privilégios", "Separe a execução do código da contribuição do acesso a segredos.");
        }

        private static string Unquote(string value)
        {
            value = value.Trim();
            if (value.Length >= 2 && (value[0] == '"' || value[0] == '\'') && value[0] == value[value.Length-1])
                return value.Substring(1, value.Length - 2);
            return value;
        }

        private void CheckArtifact(int line, string path)
        {
            if (!path.StartsWith("!") && (Sensitive.IsMatch(path) || Workspace.IsMatch(path)))
                Add(line, "Artefato pode incluir dados privados", "Limite os arquivos publicados aos resultados do build.");
        }

        private bool IncludesSecret(string value)
        {
            if (Secret.IsMatch(value) || Dump.IsMatch(value)) return true;
            foreach (Match variable in Variable.Matches(value))
            {
                string name = variable.Groups[1].Value;
                if (workflowSecrets.Contains(name) || jobSecrets.Contains(name) || stepSecrets.Contains(name)) return true;
            }
            return false;
        }

        // O campo env pode vir depois de run. Nomes de arquivos e variáveis pertencem à etapa.
        private void ReviewStep()
        {
            var downloads = new HashSet<string>();
            foreach (var command in commands) CheckCommand(command.Number, command.Text, downloads);
            commands.Clear();
            stepSecrets.Clear();
        }

        private void CheckCommand(int line, string command, HashSet<string> downloads)
        {
            if (Injection.IsMatch(command))
                Add(line, "Possível injeção em run", "Passe o texto do evento por env e use a variável entre aspas.");
            bool download = Download.IsMatch(command);
            if (((download || Decode.IsMatch(command)) && Execute.IsMatch(command)) ||
                (downloads.Count != 0 && downloads.Contains(RunFile.Match(command).Groups[1].Value)))
                Add(line, "Execução de conteúdo externo", "Revise a origem e valide o conteúdo antes de executá-lo.");
            if (download)
            {
                var file = Destination.Match(command);
                if (file.Success) downloads.Add(file.Groups[1].Value);
            }
            if (Miner.IsMatch(command))
                Add(line, "Possível mineração no workflow", "Confirme a finalidade do processo e o uso de recursos do executor.");
            if (Approval.IsMatch(command))
                Add(line, "Aprovação automática de PR", "Confira se a automação pode dispensar revisão humana.", "Revisar");
            var copy = Copy.Match(command);
            if ((copy.Success && Sensitive.IsMatch(copy.Groups[1].Value)) || (Archive.IsMatch(command) && Sensitive.IsMatch(command)))
                Add(line, "Cópia de arquivo sensível", "Verifique o destino e exclua credenciais das cópias.");
            bool network = Network.IsMatch(command);
            if (network) command = Header.Replace(command, "");
            if (FileTransfer.IsMatch(command) || (network && (UploadFile.IsMatch(command) ||
                (command.Contains("|") && Sensitive.IsMatch(command) && Payload.IsMatch(command)))))
                Add(line, "Possível envio de arquivo", "Confirme o destino e os arquivos transmitidos pelo workflow.");
            if (network && (Payload.IsMatch(command) || command.Contains("?") || command.Contains("|")) && IncludesSecret(command))
                Add(line, "Possível envio de segredo", "Revise o conteúdo da requisição e o destinatário antes de autorizar.");
            else if (Output.IsMatch(command) && IncludesSecret(command) && !command.Contains(">") && !command.Contains("::add-mask::"))
                Add(line, "Segredo na saída do workflow", "Evite imprimir segredos e revise o acesso aos logs.");
        }

        private void Add(int line, string title, string advice, string level = "Alto", Protection area = Protection.Git)
        {
            if (reported.Add(title))
                scan.Report.Findings.Add(new Finding(level, title, "Linha " + line + ". " + advice, "", area));
        }
    }
}

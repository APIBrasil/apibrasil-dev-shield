using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;
using System.Linq;
using System.Threading;

namespace DevShield
{
    internal sealed class Alert
    {
        public readonly string RelativePath;
        public readonly Finding Issue;
        public readonly string MalwareId;
        public readonly string Identity;
        private string notificationKey;
        private string decisionKey;
        internal string DecisionKey
        {
            get { return decisionKey ?? (decisionKey = FileAnalyzer.Fingerprint(Identity + "\0" + Issue.Level + "\0" + MalwareId)); }
            set { decisionKey = value; }
        }
        public string NotificationKey
        {
            get { return notificationKey ?? (notificationKey = FileAnalyzer.Fingerprint(Identity)); }
        }

        internal static Alert FromHistory(string path, Finding issue, bool changed, string key)
        {
            return new Alert(path, issue, key) { Changed = changed, notificationKey = key };
        }

        public bool FromOsv { get { return Issue.Detail.StartsWith("OSV ·", StringComparison.Ordinal); } }
        public bool IsCve { get { return FromOsv && Issue.Title.StartsWith("CVE-", StringComparison.Ordinal); } }
        public bool Changed;
        public bool CanRepairIgnore;
        public PackageFix Fix;
        public Alert(string path, Finding issue, string evidence = "", string identityTitle = null,
                     string malwareId = "", bool localMalware = false)
        {
            RelativePath = path;
            Issue = issue;
            MalwareId = AdvisoryGroup.IsMalwareId(malwareId) ? malwareId : "";
            // A prévia local e a confirmação pelo OSV têm detalhes distintos, mas notificam o mesmo risco.
            if (localMalware)
                notificationKey = FileAnalyzer.Fingerprint(path + "|" + issue.Area + "|Datadog|" + issue.Package);
            Identity = path + "|" + issue.Area + "|" + (identityTitle ?? issue.Title) + "|" + issue.Package + "|" + issue.Detail + "|" +
                (String.IsNullOrEmpty(evidence) ? issue.Evidence : evidence);
        }
    }

    internal sealed class ScanResult
    {
        public readonly List<Alert> Alerts = new List<Alert>();
        internal string ComparisonScope = "";
        internal string PolicyDigest = "";
        internal ScanComparison Comparison;
        internal readonly HashSet<string> ProjectMarkers = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        internal readonly Dictionary<string,string> AgentConfigurations = new Dictionary<string,string>();
        internal readonly Dictionary<string,AgentConfiguration> AgentDetails = new Dictionary<string,AgentConfiguration>();
        public Package[] Packages;
        // A prévia guarda totais, sem recriar pacotes ou referências de confiança.
        internal int? SavedPackageCount;
        public int PackageCount { get { return SavedPackageCount ?? Packages.Length; } }
        public bool IsSaved { get { return SavedPackageCount.HasValue; } }
        public string Root;
        public int Unresolved;
        public int Incomplete;
        public int FileCount;
        public int UrlCount;
        public bool SourceFailed;
        public int Manifests;
        public int ExitCode
        {
            get
            {
                if (IsSaved) return 2;
                if (Alerts.Any(a => a.Issue.Level != "Revisar")) return 1;
                if (Incomplete > 0 || SourceFailed || Manifests == 0 || Unresolved > 0) return 2;
                return Alerts.Count == 0 ? 0 : 1;
            }
        }

        public string Verdict
        {
            get
            {
                if (IsSaved) return "Aguarde a conferência da pasta antes de instalar.";
                if (ExitCode == 1) return "Instalação bloqueada pela verificação. Revise os alertas.";
                if (Incomplete > 0 || SourceFailed) return "Leitura parcial. Verifique os arquivos e as fontes antes de instalar.";
                if (Manifests == 0) return "Nenhum manifesto de instalação reconhecido nesta pasta.";
                if (Unresolved > 0) return "Há dependências sem versão exata. Confira os arquivos de versões.";
                return "Sem bloqueios nas verificações disponíveis. Pacotes ainda não baixados podem conter outros riscos.";
            }
        }
        public string ExtensionsStatus = "Extensões instaladas fora da pasta desativadas";
        public string TrustStatus = "Sem referência aprovada";
        public readonly Dictionary<Protection,int> Coverage;
        public readonly Dictionary<string,string> Fingerprints;

        public ScanResult()
        {
            Coverage = new Dictionary<Protection,int>();
            Fingerprints = new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
        }

        // A janela pode continuar mostrando a prévia enquanto o leitor completa o resultado com outras fontes.
        internal ScanResult(ScanResult local)
        {
            Root = local.Root;
            FileCount = local.FileCount;
            Incomplete = local.Incomplete;
            Unresolved = local.Unresolved;
            Manifests = local.Manifests;
            UrlCount = local.UrlCount;
            Alerts.AddRange(local.Alerts);
            ProjectMarkers.UnionWith(local.ProjectMarkers);
            AgentConfigurations = new Dictionary<string,string>(local.AgentConfigurations);
            AgentDetails = new Dictionary<string,AgentConfiguration>(local.AgentDetails);
            Packages = (Package[])local.Packages.Clone();
            Coverage = new Dictionary<Protection,int>(local.Coverage);
            Fingerprints = new Dictionary<string,string>(local.Fingerprints, StringComparer.OrdinalIgnoreCase);
        }

        public int Covered(Protection area)
        {
            int n;
            return Coverage.TryGetValue(area, out n) ? n : 0;
        }

        public static ScanResult Create(FolderIndex index, Func<string, FeedSource> matches,
                                        Dictionary<string, string[]> advisories)
        {
            var scan = Collect(index, matches, CancellationToken.None);
            var report = VulnerabilityReport.Basic(advisories);
            if (report != null) report.AddTo(scan, index, CancellationToken.None);
            scan.Sort();
            return scan;
        }

        internal static ScanResult Collect(FolderIndex index, Func<string, FeedSource> matches, CancellationToken token)
        {
            var scan = new ScanResult { Root = index.Root, FileCount = index.Files.Count,
                Incomplete = index.Incomplete };
            var packages = new Dictionary<string, Package>();
            var seen = new HashSet<string>();
            foreach (var pair in index.Files)
            {
                token.ThrowIfCancellationRequested();
                var data = pair.Value;
                scan.Coverage[data.Area] = scan.Covered(data.Area) + 1;
                if (data.CredentialsChecked && data.Area != Protection.Credentials)
                    scan.Coverage[Protection.Credentials] = scan.Covered(Protection.Credentials) + 1;
                scan.Unresolved += LockedDeclarations.Unresolved(pair.Key, data, index.Files);
                scan.UrlCount += data.Urls.Count;
                foreach (var package in data.Packages)
                {
                    token.ThrowIfCancellationRequested();
                    Package known;
                    packages[package.Key] = packages.TryGetValue(package.Key, out known) ? known.Combine(package) : package;
                }
                if (data.InstallInput == true) scan.Manifests++;
                if (data.InstallInput.HasValue && data.Digest.Length == 0 && data.AgentConfigurations.Count == 0 &&
                    !data.InstallInput.Value && !pair.Key.EndsWith(@"\.git\config", StringComparison.OrdinalIgnoreCase) &&
                    data.Findings.Count == 0 && data.Urls.Count == 0) continue;
                string path = pair.Key.Substring(index.Root.Length);
                if (data.InstallInput == true || path.EndsWith(@".git\config", StringComparison.OrdinalIgnoreCase))
                    scan.ProjectMarkers.Add(path);
                AgentBaseline.Collect(scan, path, data);
                if (!data.InstallInput.HasValue && FileAnalyzer.IsInstallInput(path)) scan.Manifests++;
                if (data.Digest.Length > 0) scan.Fingerprints[path] = data.Digest + ":" + data.InstallDigest;
                foreach (var finding in data.Findings)
                    scan.Add(seen, path, finding, String.IsNullOrEmpty(finding.Evidence)
                        ? data.Digest + data.InstallDigest : finding.Evidence);
                if (matches != null)
                    foreach (var address in data.Urls)
                    {
                        token.ThrowIfCancellationRequested();
                        var sources = matches(address);
                        if (sources != FeedSource.None) scan.AddUrl(seen, path, data, address, sources);
                    }
            }
            index.Environments.Include(scan);
            scan.Packages = packages.Values.ToArray();
            return scan;
        }

        public void Sort()
        {
            Alerts.Sort((a,b) => {
                int n = Priority(a.Issue.Level).CompareTo(Priority(b.Issue.Level));
                return n == 0 ? StringComparer.OrdinalIgnoreCase.Compare(a.Identity, b.Identity) : n;
            });
        }

        private void AddUrl(HashSet<string> seen, string path, FileReport report, string address, FeedSource sources)
        {
            // Distingue mudanças mesmo quando a única diferença está em parâmetros confidenciais.
            string evidence;
            using (var sha = SHA256.Create())
                evidence = Convert.ToBase64String(sha.ComputeHash(Encoding.UTF8.GetBytes(address)));
            HashSet<string> owners;
            bool resolved = report.ResolvedOwners.TryGetValue(address, out owners);
            if (!resolved) owners = new HashSet<string> { report.Owner };
            string level = (sources & FeedSource.URLhaus) != 0 ? "Crítico" : "Revisar";
            string title = sources == FeedSource.URLhaus ? "URL encontrada no URLhaus" : "URL em " + sources.Label();
            // Uma segunda fonte enriquece o título. Só a mudança de nível justifica outro aviso para a mesma URL.
            foreach (var owner in owners)
                Add(seen, path, new Finding(level, title,
                    (resolved ? "Revise o campo resolved do pacote indicado." : "Revise os links deste arquivo.") +
                    " Confira a origem do download antes de instalar.", owner, report.Area), evidence, "URL " + level);
        }

        private void Add(HashSet<string> seen, string path, Finding issue, string evidence = "", string identityTitle = null)
        {
            var alert = new Alert(path, issue, evidence, identityTitle);
            if (seen.Add(alert.Identity)) Alerts.Add(alert);
        }

        internal static int Priority(string level)
        {
            return level == "Crítico" ? 0 : level == "Alto" ? 1 : 2;
        }
    }
}

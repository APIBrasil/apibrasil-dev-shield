using System;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using JsonMap = System.Collections.Generic.Dictionary<string, object>;

namespace DevShield
{
    internal static class ProjectAutomation
    {
        private static readonly Regex GitCommand = FileScan.Pattern(
            @"(?m)^[ \t]*(?:(?:core\.)?(?:hooksPath|sshCommand|fsmonitor)[ \t]*=[ \t]*" +
            @"(?!(?:true|false|1|0|yes|no)[ \t]*\r?$)[^\s#;]|[\w.-]+[ \t]*=[ \t]*""?!)");
        private static readonly Regex GitPassword = FileScan.Pattern(
            @"(?m)^[ \t]*(?:push)?url[ \t]*=[ \t]*""?https?://[^/\s:@]{0,128}:[^/\s@]{1,512}@");
        private static readonly Regex Privileged = FileScan.Pattern(
            @"(?:^|[,{])\s*['""]?privileged['""]?\s*:\s*['""]?(?:true|yes|on|1)\b");
        private static readonly Regex HostAccess = FileScan.Pattern(
            @"(?:/(?:var/)?run/docker\.sock\b|^(?:-\s*['""]?/\s*:|(?:network_mode|pid)\s*:\s*['""]?host\b))");
        private static readonly Regex AllInterfaces = FileScan.Pattern(
            @"(?:^|[\[,])\s*['""]?(?:(?:0\.0\.0\.0|\[::\]):)?\d{1,5}(?:-\d{1,5})?:" +
            @"\d{1,5}(?:-\d{1,5})?(?:/(?:udp|tcp))?['""]?(?=\s|[,\]]|$)");
        private static readonly Regex SpecificHost = FileScan.Pattern(
            @"^host_ip:\s*['""]?(?!(?:0\.0\.0\.0|::)(?:['""\s]|$))[a-f0-9:]");
        private static readonly Regex CopiesSecret = FileScan.Pattern(
            @"^(?:copy|add)\b.{0,512}?[\s/""'](?:\.env(?:\.[\w.-]+)?|\.ssh|\.aws|\.npmrc)(?=[\s/""',]|$)");
        private static readonly Regex Recommends = FileScan.Pattern(
            @"""recommendations""\s*:\s*\[\s*""[\w-]+\.[\w.-]+""");

        public static void ReadGit(string name, string text, FileScan scan)
        {
            if (name == "config")
            {
                if (GitPassword.IsMatch(text))
                    Add(scan, Protection.Git, "Alto", "Credencial no endereço remoto do Git",
                        "Remova a senha ou o token da URL e troque a credencial caso tenha sido exposta.");
                if (GitCommand.IsMatch(text))
                    Add(scan, Protection.Git, "Revisar", "Comando ou diretório de hooks definido no Git",
                        "Confirme a origem dos comandos e o destino dos hooks antes de usar o repositório.");
                return;
            }

            string script = WithoutComments(text);
            if (String.IsNullOrWhiteSpace(script)) return;
            InstallSignals.Examine(script, "hook do Git", "", scan, Protection.Git);
            if (!scan.Report.Findings.Any(f => f.Area == Protection.Git))
                Add(scan, Protection.Git, "Revisar", "Hook do Git com comandos",
                    "Confira o script antes de usar o Git. Se estiver habilitado, ele pode executar comandos automaticamente.");
        }

        public static void ReadDocker(string name, string text, FileScan scan)
        {
            bool compose = name.EndsWith(".yml", StringComparison.Ordinal) || name.EndsWith(".yaml", StringComparison.Ordinal);
            string source = WithoutComments(text).Replace("\\\r\n", " ").Replace("\\\n", " ");
            if (compose && PublishesPorts(source))
                Add(scan, Protection.Docker, "Revisar", "Porta publicada sem restrição de interface",
                    "Confira se o serviço deve aceitar conexões de outras máquinas. Para uso local, restrinja o endereço de publicação.");
            using (var reader = new StringReader(source))
            {
                string line;
                while ((line = reader.ReadLine()) != null)
                {
                    line = line.Trim();
                    if (compose && Privileged.IsMatch(line))
                        Add(scan, Protection.Docker, "Alto", "Contêiner com privilégios elevados",
                            "Confira se o serviço precisa de modo privilegiado antes de iniciá-lo.");
                    if (compose && HostAccess.IsMatch(line))
                        Add(scan, Protection.Docker, "Alto", "Acesso do contêiner ao sistema hospedeiro",
                            "Revise a exposição do socket do Docker, dos volumes e dos recursos do host.");
                    if (!compose && CopiesSecret.IsMatch(line))
                        Add(scan, Protection.Docker, "Alto", "Cópia de arquivo sensível na imagem",
                            "Confira a origem do COPY ou ADD. Evite incluir credenciais nas camadas da imagem.");
                    if (compose || line.StartsWith("RUN ", StringComparison.OrdinalIgnoreCase))
                        InstallSignals.Examine(line, "comando do Docker", "", scan, Protection.Docker);
                }
            }
        }

        private static bool PublishesPorts(string source)
        {
            using (var reader = new StringReader(source))
            {
                bool published = false;
                bool specificHost = false;
                int indent = -1;
                string raw;
                while ((raw = reader.ReadLine()) != null)
                {
                    string line = raw.TrimStart();
                    if (line.Length == 0) continue;
                    int depth = raw.Length - line.Length;
                    bool item = line.StartsWith("- ", StringComparison.Ordinal);
                    if (item || depth <= indent)
                    {
                        if (published && !specificHost) return true;
                        published = specificHost = false;
                        if (depth < indent || !item) indent = -1;
                    }
                    if (line.StartsWith("ports:", StringComparison.Ordinal))
                    {
                        indent = depth;
                        line = line.Substring(6).TrimStart();
                    }
                    if (indent < 0) continue;
                    if (item) line = line.Substring(2).TrimStart();
                    if (AllInterfaces.IsMatch(line)) return true;
                    published |= line.StartsWith("published:", StringComparison.Ordinal);
                    specificHost |= SpecificHost.IsMatch(line);
                }
                return published && !specificHost;
            }
        }

        public static void ReadExtension(string name, string text, FileScan scan)
        {
            if (name == "extensions.json")
            {
                // O VS Code permite comentários e vírgula final nas recomendações do projeto.
                if (Recommends.IsMatch(WithoutComments(text, "//")))
                    Add(scan, Protection.Extensions, "Revisar", "Extensões recomendadas pelo projeto",
                        "Verifique o editor e as permissões de cada extensão antes de instalar.");
                return;
            }
            JsonMap manifest = NodeManifest.Parse(text);
            if (manifest == null)
            {
                scan.Report.Warning = "Manifesto de extensão do VS Code inválido ou incompleto.";
                return;
            }
            object value;
            if (manifest.TryGetValue("activationEvents", out value) && value is object[] &&
                ((object[])value).Any(e => "*".Equals(e) || "onStartupFinished".Equals(e)))
                Add(scan, Protection.Extensions, "Revisar", "Extensão ativada ao iniciar o VS Code",
                    "Confirme se reconhece a extensão e se ela precisa ser ativada em todas as sessões.");
            if (manifest.TryGetValue("scripts", out value) && value is JsonMap)
                foreach (var command in ((JsonMap)value).Values.OfType<string>())
                    InstallSignals.Examine(command, "script do manifesto da extensão", "", scan, Protection.Extensions);
        }

        private static string WithoutComments(string text, string prefix = "#")
        {
            using (var reader = new StringReader(text))
            using (var output = new StringWriter())
            {
                string line;
                while ((line = reader.ReadLine()) != null)
                    if (!line.TrimStart().StartsWith(prefix, StringComparison.Ordinal)) output.WriteLine(line);
                return output.ToString();
            }
        }

        private static void Add(FileScan scan, Protection area, string level, string title, string detail)
        {
            if (!scan.Report.Findings.Any(f => f.Title == title))
                scan.Report.Findings.Add(new Finding(level, title, detail, "", area));
        }
    }
}

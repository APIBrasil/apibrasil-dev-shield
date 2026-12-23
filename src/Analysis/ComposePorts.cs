using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Text.RegularExpressions;

namespace DevShield
{
    // Uma publicação descreve a configuração do Compose, não a acessibilidade da máquina.
    internal sealed class ComposePorts
    {
        private const int MaxPublications = 1024;
        private enum Binding { Local, Broad, Specific, Unknown }
        private static readonly Regex Variable = FileScan.Pattern(@"\$\{[^}]*\}|\$[a-z_][a-z_0-9]*");
        private static readonly Regex Numeric = FileScan.Pattern(@"\A[0-9]{1,5}(?:-[0-9]{1,5})?\z");
        private static readonly Regex LongForm = FileScan.Pattern(@"^(?:\{|[a-z_]+\s*:)");
        private string target, published, host;

        internal static void Read(string text, FileScan scan)
        {
            if (text.IndexOf("ports", StringComparison.Ordinal) < 0) return;
            var rows = new List<YamlBlock.Row>();
            using (var reader = new StringReader(text))
            {
                int number = 0;
                string raw;
                while ((raw = reader.ReadLine()) != null)
                {
                    number++;
                    string line = raw.TrimStart();
                    int depth = raw.Length - line.Length;
                    line = YamlBlock.WithoutComment(line).TrimEnd();
                    if (line.Length != 0)
                        rows.Add(new YamlBlock.Row { Number = number, Depth = depth, Text = line });
                }
            }
            int count = 0;
            var root = new YamlBlock(rows);
            foreach (var field in root.Children())
            {
                if (field.Key == "services")
                {
                    foreach (var service in field.Children())
                        if (!Inspect(service, scan, ref count)) return;
                }
                else if (field.Key == "ports") Inspect(root, scan, ref count);
            }
        }

        private static bool Inspect(YamlBlock service, FileScan scan, ref int count)
        {
            string image = "";
            YamlBlock ports = null;
            foreach (var field in service.Children())
            {
                if (field.Key == "image") image = YamlBlock.Unquote(field.Value);
                if (field.Key == "ports") ports = field;
            }
            if (ports == null) return true;
            string name = Database(image);
            string location = service.Line == 0 ? "" : "Serviço da linha " + service.Line + ". ";
            if (name != null) location += "Imagem de " + name + ". ";
            string identity = FileAnalyzer.Fingerprint(service.Key + "\0" + image);
            foreach (var item in ports.Children(true))
            {
                if (++count > MaxPublications)
                {
                    scan.Report.Warning = "Limite de portas do Compose atingido. Verificação parcial.";
                    return false;
                }
                var port = new ComposePorts();
                if (LongForm.IsMatch(item.Value) || item.Value.Length == 0) port.ReadMap(item);
                else port.ReadShort(YamlBlock.Unquote(item.Value));
                port.Review(item.Line, location, identity, scan);
            }
            return true;
        }

        private static string Database(string image)
        {
            string repository = image.Split('@')[0];
            string name = repository.Substring(repository.LastIndexOf('/') + 1).Split(':')[0];
            switch (name.ToLowerInvariant())
            {
                case "postgres": case "postgresql": return "PostgreSQL";
                case "mysql": return "MySQL";
                case "mariadb": return "MariaDB";
                case "redis": case "redis-stack": return "Redis";
                case "mongo": case "mongodb": return "MongoDB";
                case "mssql-server": case "mssql": return "SQL Server";
                case "elasticsearch": return "Elasticsearch";
                case "couchdb": return "CouchDB";
                default: return null;
            }
        }

        private void ReadMap(YamlBlock item)
        {
            foreach (var field in item.Children())
            {
                string value = YamlBlock.Unquote(field.Value);
                if (field.Key == "host_ip") host = value;
                if (field.Key == "target") target = value;
                if (field.Key == "published") published = value;
            }
        }

        private void ReadShort(string value)
        {
            // Não confundir o separador de um valor padrão de variável com o de uma porta.
            string mapping = Variable.Replace(value, "?");
            int slash = mapping.IndexOf('/');
            if (slash >= 0) mapping = mapping.Substring(0, slash);
            int last = mapping.LastIndexOf(':');
            target = mapping.Substring(last + 1);
            if (last <= 0) return;
            int first = mapping.LastIndexOf(':', last - 1);
            published = mapping.Substring(first + 1, last - first - 1);
            if (first >= 0) host = mapping.Substring(0, first);
        }

        private Binding Interface()
        {
            if (host == null) return Binding.Broad;
            IPAddress address;
            if (!IPAddress.TryParse(host.Trim('[', ']'), out address)) return Binding.Unknown;
            if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
            if (IPAddress.IsLoopback(address)) return Binding.Local;
            if (address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any)) return Binding.Broad;
            return Binding.Specific;
        }

        private static bool IsPort(string value)
        {
            if (value == null || !Numeric.IsMatch(value)) return false;
            string[] limits = value.Split('-');
            int start = Int32.Parse(limits[0]), end = Int32.Parse(limits[limits.Length - 1]);
            return start >= 1 && start <= end && end <= 65535;
        }

        private void Review(int line, string location, string identity, FileScan scan)
        {
            Binding binding = Interface();
            if (binding == Binding.Local) return;
            bool knownTarget = IsPort(target), knownPublished = published == null || IsPort(published);
            bool unknown = binding == Binding.Unknown || !knownPublished || !knownTarget;
            string title = unknown ? "Publicação de porta indeterminada" : binding == Binding.Specific ?
                "Porta publicada em interface específica" : "Porta publicada sem restrição de interface";
            string detail = "Linha " + line + ". " + location +
                (knownTarget ? "Destino " + target + ". " : "") +
                (published == null ? "Porta dinâmica no host. " : knownPublished ? "Porta " + published + " no host. " : "") +
                (unknown ? "Confira os valores efetivos antes de iniciar o serviço." :
                    "Para uso local, restrinja a publicação ao loopback.") + " O acesso externo não foi testado.";
            string evidence = FileAnalyzer.Fingerprint(identity + "\0" + host + "\0" + published + "\0" + target);
            scan.Report.Findings.Add(new Finding("Revisar", title, detail, "", Protection.Docker, evidence));
        }
    }
}

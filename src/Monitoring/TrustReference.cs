using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace DevShield
{
    // A referência só muda por aprovação explícita e nunca contém o texto analisado.
    internal sealed class TrustReference
    {
        private const int MaxBytes = 32 * 1024 * 1024;
        private readonly byte[] scope;
        public readonly string Path;

        public static TrustReference For(string directory, string root)
        {
            string key = FileAnalyzer.Fingerprint(System.IO.Path.GetFullPath(root).TrimEnd('\\').ToUpperInvariant());
            return new TrustReference(System.IO.Path.Combine(directory, "trust-" + key + ".dat"), key);
        }

        private TrustReference(string path, string key)
        {
            Path = path;
            scope = Encoding.UTF8.GetBytes(key);
        }

        public byte[] Encode(ScanResult scan)
        {
            using (var buffer = new MemoryStream())
            using (var writer = new BinaryWriter(buffer))
            {
                writer.Write(scan.Fingerprints.Count);
                foreach (var pair in scan.Fingerprints)
                {
                    writer.Write(pair.Key);
                    writer.Write(pair.Value);
                }
                byte[] data = ProtectedData.Protect(buffer.ToArray(), scope, DataProtectionScope.CurrentUser);
                if (data.Length > MaxBytes) throw new InvalidDataException();
                return data;
            }
        }

        private Dictionary<string,string> Read(ScanResult scan)
        {
            byte[] raw;
            using (var reader = new BinaryReader(File.OpenRead(Path)))
            {
                if (reader.BaseStream.Length > MaxBytes) throw new InvalidDataException();
                raw = reader.ReadBytes((int)reader.BaseStream.Length);
            }
            var saved = new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
            var bytes = ProtectedData.Unprotect(raw, scope, DataProtectionScope.CurrentUser);
            using (var reader = new BinaryReader(new MemoryStream(bytes)))
            {
                int count = reader.ReadInt32();
                if (count <= 0 || count > 60000) throw new InvalidDataException();
                for (int i = 0; i < count; i++)
                {
                    string path = reader.ReadString();
                    string fingerprint = reader.ReadString();
                    // Versões anteriores incluíam arquivos que já não fazem parte da varredura.
                    if (scan.Fingerprints.ContainsKey(path) || ExternalScripts.Candidate(path) ||
                        FileAnalyzer.Supports(System.IO.Path.Combine(scan.Root, path)))
                        saved.Add(path, fingerprint);
                }
            }
            return saved;
        }

        public void Compare(ScanResult scan, ScanBudget budget = null)
        {
            if (!File.Exists(Path)) return;
            Dictionary<string,string> approved;
            try { approved = Read(scan); }
            catch (Exception error)
            {
                if (!(error is IOException || error is UnauthorizedAccessException || error is CryptographicException ||
                    error is ArgumentException || error is InvalidDataException || error is FormatException)) throw;
                scan.TrustStatus = "Referência ilegível. Confira os dados locais.";
                scan.SourceFailed = true;
                scan.Alerts.Add(new Alert("Dev Shield", new Finding("Revisar", "Falha na memória de confiança",
                    scan.TrustStatus, "", Protection.Trust)));
                return;
            }

            scan.TrustStatus = approved.Count.ToString("N0") + " arquivos na referência aprovada";
            foreach (string path in approved.Keys.Union(scan.Fingerprints.Keys, StringComparer.OrdinalIgnoreCase))
            {
                if (budget != null && budget.Excludes(System.IO.Path.Combine(scan.Root, path))) continue;
                string before, after;
                approved.TryGetValue(path, out before);
                scan.Fingerprints.TryGetValue(path, out after);
                if (before == after || (after == null && scan.Incomplete > 0)) continue;
                string title = before == null ? "Arquivo novo" : after == null ? "Arquivo removido" : "Conteúdo alterado";
                if (before != null && after != null && before.Substring(before.IndexOf(':')) != after.Substring(after.IndexOf(':')))
                    title = "Script de instalação alterado";
                bool git = path.EndsWith(@".git\config", StringComparison.OrdinalIgnoreCase);
                var issue = new Finding("Revisar", git ? "Configuração Git alterada" : title,
                    git ? "Compare os endereços remotos e os hooks com a última configuração aprovada." :
                    "Compare com a versão aprovada antes de executar. Aprovar atualiza a referência de toda a pasta.",
                    "", git ? Protection.Git : Protection.Trust);
                scan.Alerts.Add(new Alert(path, issue, after ?? before) { Changed = true });
            }
        }
    }
}

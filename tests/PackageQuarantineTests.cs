using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Threading;

namespace DevShield
{
    internal static class PackageQuarantineTests
    {
        private const string Malware = "MAL-2026-123";
        private const string PackageKey = "npm/@example/tool@1.0.0";
        private const string Manifest = @"{""name"":""@example/tool"",""version"":""1.0.0""}";
        private const string Installed = @"node_modules\@example\tool";

        public static void Run()
        {
            var root = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "shield-q-" + Guid.NewGuid()));
            try
            {
                OnlyExplicitMalware(root.FullName);
                RefuseOtherSources(root.FullName);
                RecheckAfterConfirmation(root.FullName);
                IgnoreReferencesAndAliases(root.FullName);
                RejectUnverifiedOwner(root.FullName);
                PreserveChangedOrLinkedFiles(root.FullName);
                RestoreWithoutReplacing(root.FullName);
                RefuseTamperedVault(root.FullName);
                PreserveOtherEntries(root.FullName);
                KeepPayloadOnOriginalDrive(root.FullName);
                RejectUnrestorablePath(root.FullName);
            }
            finally { root.Delete(true); }
        }

        private static void RecheckAfterConfirmation(string root)
        {
            string project = Path.Combine(root, "confirmation");
            string path = Install(project);
            var scan = Scan(project, Malware);
            var alert = scan.Alerts.Single();
            var vault = new PackageQuarantine(Path.Combine(root, "confirmation-data"));
            Check.True(PackageQuarantine.Candidate(scan, alert, new[] { Path.Combine(path, "private") }) == null &&
                PackageQuarantine.Candidate(scan, alert, new[] { path + "-other" }) == path,
                "A exclusão de uma subpasta impede a quarentena, a de um pacote vizinho não interfere");
            string digest = vault.Preview(scan, alert, CancellationToken.None);
            string script = Path.Combine(path, "index.js");
            File.AppendAllText(script, " changed");
            var context = SynchronizationContext.Current;
            try
            {
                SynchronizationContext.SetSynchronizationContext(null);
                Refused(() => vault.IsolateAsync(scan, alert, digest, () => true, CancellationToken.None).GetAwaiter().GetResult());
                Check.Equal("example changed", File.ReadAllText(script), "Não mover uma árvore alterada após confirmação");
                File.WriteAllText(script, "example");
                Check.True(!vault.IsolateAsync(scan, alert, digest, () => false, CancellationToken.None).GetAwaiter().GetResult()
                    && File.Exists(script) && vault.Entries().Length == 0, "Revalidar seleção após conferir a árvore");
                Check.True(vault.IsolateAsync(scan, alert, digest, () => true, CancellationToken.None).GetAwaiter().GetResult(),
                    "Aceitar o item confirmado com a árvore íntegra");
                vault.Restore(vault.Entries().Single());
                Check.Equal("example", File.ReadAllText(script), "Reutilizar a restauração após isolar pelo painel");
            }
            finally { SynchronizationContext.SetSynchronizationContext(context); }
        }

        private static void RefuseOtherSources(string root)
        {
            string project = Path.Combine(root, "other-source");
            string path = Install(project);
            var scan = Scan(project, Malware);
            var alias = new Alert(scan.Alerts.Single().RelativePath,
                new Finding("Crítico", Malware, "Lista local", PackageKey), malwareId: Malware);
            scan.Alerts.Add(alias);
            var quarantine = new PackageQuarantine(Path.Combine(root, "data"));
            Check.True(!quarantine.Isolate(scan, alias) && Directory.Exists(path),
                "Um MAL sem a confirmação do OSV para a versão instalada não autoriza a quarentena");
        }

        private static ScanResult Scan(string folder, params string[] ids)
        {
            var index = new FolderIndex(folder);
            index.Update(null, CancellationToken.None);
            return ScanResult.Create(index, null, new Dictionary<string, string[]> { { PackageKey, ids } });
        }

        private static string Install(string folder)
        {
            var package = Directory.CreateDirectory(Path.Combine(folder, Installed));
            File.WriteAllText(Path.Combine(package.FullName, "package.json"), Manifest);
            File.WriteAllText(Path.Combine(package.FullName, "index.js"), "example");
            return package.FullName;
        }

        private static void OnlyExplicitMalware(string root)
        {
            var project = Path.Combine(root, "alerts");
            Install(project);
            var scan = Scan(project, Malware, "MAL-2026-1/other", "MAL-example", "CVE-2026-1234");
            Check.Equal(1, scan.Alerts.Count(a => a.Issue.Level == "Crítico"),
                "Um prefixo MAL sem identificador válido não comprova malware");
            Check.Equal(Malware, scan.Alerts.Single(a => a.MalwareId.Length > 0).MalwareId,
                "Identificar uma versão explicitamente reportada pelo OSV");
            var quarantine = new PackageQuarantine(Path.Combine(root, "data"));
            foreach (var alert in scan.Alerts.Where(a => a.MalwareId.Length == 0))
                Check.True(!quarantine.Isolate(scan, alert), "CVE e identificadores inválidos exigem revisão");
            var valid = scan.Alerts.Single(a => a.MalwareId == Malware);
            var saved = Alert.FromHistory(valid.RelativePath, valid.Issue, false, valid.NotificationKey);
            scan.Alerts.Add(saved);
            Check.True(!quarantine.Isolate(scan, saved), "O texto de um alerta histórico não autoriza isolamento");
            scan.SavedPackageCount = 1;
            Check.True(!quarantine.Isolate(scan, valid), "Prévia do painel não autoriza isolamento");
        }

        private static void IgnoreReferencesAndAliases(string root)
        {
            string project = Directory.CreateDirectory(Path.Combine(root, "references")).FullName;
            string alias = Directory.CreateDirectory(Path.Combine(project, "node_modules", "other")).FullName;
            File.WriteAllText(Path.Combine(alias, "package.json"), Manifest);
            File.WriteAllText(Path.Combine(project, "package.json"), @"{""dependencies"":{""@example/tool"":""1.0.0""}}");
            File.WriteAllText(Path.Combine(project, "package-lock.json"),
                @"{""packages"":{""node_modules/@example/tool"":{""version"":""1.0.0""}}}");
            var scan = Scan(project, Malware);
            Check.Equal(3, scan.Alerts.Count(a => a.MalwareId == Malware), "Testar declaração, lock e nome divergente");
            var quarantine = new PackageQuarantine(Path.Combine(root, "data"));
            foreach (var alert in scan.Alerts)
                Check.True(!quarantine.Isolate(scan, alert), "Nunca mover um projeto ou pacote que só referencia a versão");
            Check.Equal(3, Directory.GetFiles(project, "*", SearchOption.AllDirectories).Length, "Preservar manifestos");
        }

        private static void Refused(Action operation)
        {
            try { operation(); }
            catch (InvalidDataException) { return; }
            throw new InvalidOperationException("Uma alteração não verificada deveria ser recusada.");
        }

        private static void RejectUnverifiedOwner(string root)
        {
            string project = Path.Combine(root, "identity");
            string path = Install(project);
            var quarantine = new PackageQuarantine(Path.Combine(root, "identity-data"));
            foreach (string text in new[] {
                @"{""name"":""other"",""version"":""npm:@example/tool@1.0.0""}",
                @"{""name"":""@example/tool"",""version"":""1.0.0"",""private"":true}",
                @"{""name"":""@example/tool"",""version"":""1.0.0"",""_resolved"":""file:../tool""}" })
            {
                File.WriteAllText(Path.Combine(path, "package.json"), text);
                var scan = Scan(project, Malware);
                Refused(() => quarantine.Isolate(scan, scan.Alerts.Single(a => a.MalwareId == Malware)));
                Check.True(Directory.Exists(path), "Recusar alias, projeto privado ou origem local");
            }
        }

        private static void PreserveChangedOrLinkedFiles(string root)
        {
            string project = Path.Combine(root, "changed");
            string path = Install(project);
            string file = Path.Combine(path, "package.json");
            var scan = Scan(project, Malware);
            var alert = scan.Alerts.Single();
            var quarantine = new PackageQuarantine(Path.Combine(root, "data"));
            string secret = Path.Combine(path, ".env");
            File.WriteAllText(secret, "example");
            Refused(() => quarantine.Isolate(scan, alert));
            Check.True(File.Exists(secret), "Recusar pacote contendo .env");
            File.Delete(secret);
            File.AppendAllText(file, " ");
            Refused(() => quarantine.Isolate(scan, alert));
            Check.Equal(Manifest + " ", File.ReadAllText(file), "Preservar alteração com mesma versão");
            File.WriteAllText(file, Manifest);
            using (File.Open(file, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
                Refused(() => quarantine.Isolate(scan, alert));
            string alias = Path.Combine(root, "hardlink");
            if (CreateHardLinkW(alias, Path.Combine(path, "index.js"), IntPtr.Zero))
            {
                Refused(() => quarantine.Isolate(scan, alert));
                Check.Equal("example", File.ReadAllText(alias), "Não mover conteúdo com hardlink");
            }
            Check.True(File.Exists(file) && quarantine.Entries().Length == 0, "Falhas não isolam a pasta");
        }

        private static void RestoreWithoutReplacing(string root)
        {
            string project = Path.Combine(root, "project");
            string path = Install(project);
            string data = Path.Combine(root, "store");
            var scan = Scan(project, Malware);
            var quarantine = new PackageQuarantine(data);
            Check.True(quarantine.Isolate(scan, scan.Alerts.Single()), "Mover a pasta instalada");
            Check.True(!Directory.Exists(path), "Remover o pacote do caminho de execução");
            string vault = Directory.GetDirectories(Path.Combine(data, ".devshield-quarantine")).Single();
            Check.Equal("example", File.ReadAllText(Path.Combine(vault, "index.js")), "Isolar a pasta inteira");
            var reopened = new PackageQuarantine(data);
            var item = reopened.Entries().Single();
            Check.Equal(path, item.OriginalPath, "Recuperar caminho após reabrir");
            Check.Equal(PackageKey, item.Package, "Conferir pacote antes de restaurar");
            Check.Equal(Malware, item.MalwareId, "Preservar o motivo do isolamento");
            Check.True(item.Created.Year > 2000, "Preservar a data do isolamento");
            Directory.CreateDirectory(path);
            Refused(() => reopened.Restore(item));
            Check.True(Directory.Exists(vault) && reopened.Entries().Length == 1, "Não substituir nem uma pasta vazia");
            Directory.Delete(path);
            reopened.Restore(item);
            Check.True(!Directory.Exists(vault) && reopened.Entries().Length == 0, "Concluir a restauração");
            Check.Equal(Manifest, File.ReadAllText(Path.Combine(path, "package.json")), "Restaurar o manifesto original");
            Check.Equal("example", File.ReadAllText(Path.Combine(path, "index.js")), "Restaurar os demais arquivos");
            Refused(() => reopened.Restore(item));
        }

        private static void RefuseTamperedVault(string root)
        {
            string project = Path.Combine(root, "tampered");
            string path = Install(project);
            string data = Path.Combine(root, "store-tampered");
            var scan = Scan(project, Malware);
            var quarantine = new PackageQuarantine(data);
            Check.True(quarantine.Isolate(scan, scan.Alerts.Single()), "Preparar teste de restauração");
            var item = quarantine.Entries().Single();
            string vault = Directory.GetDirectories(Path.Combine(data, ".devshield-quarantine")).Single();
            File.WriteAllText(Path.Combine(vault, "index.js"), "changed");
            Refused(() => quarantine.Restore(item));
            Check.True(!Directory.Exists(path) && Directory.Exists(vault), "Não restaurar outro conteúdo");
        }

        private static void PreserveOtherEntries(string root)
        {
            string first = Path.Combine(root, "first");
            string second = Path.Combine(root, "second");
            string path = Install(first);
            Install(second);
            string data = Path.Combine(root, "multiple");
            var quarantine = new PackageQuarantine(data);
            var scan = Scan(first, Malware);
            Check.True(quarantine.Isolate(scan, scan.Alerts.Single()), "Isolar primeira cópia");
            var saved = quarantine.Entries().Single();
            string record = Directory.GetFiles(data).Single();
            var other = Scan(second, Malware);
            Check.True(quarantine.Isolate(other, other.Alerts.Single()), "Isolar segunda cópia");
            File.WriteAllText(record, "inválido");
            Refused(() => quarantine.Restore(saved));
            Check.True(!Directory.Exists(path), "Conferir registro atual antes de restaurar");
            var item = quarantine.Entries().Single();
            Check.Equal(Path.Combine(second, Installed), item.OriginalPath, "Preservar entradas válidas");
            quarantine.Restore(item);
            Check.True(Directory.Exists(item.OriginalPath), "Restaurar outra entrada apesar da falha");
        }

        private static void KeepPayloadOnOriginalDrive(string root)
        {
            string output = Path.GetDirectoryName(typeof(PackageQuarantineTests).Assembly.Location);
            if (String.Equals(Path.GetPathRoot(output), Path.GetPathRoot(root), StringComparison.OrdinalIgnoreCase))
                return;
            var data = Directory.CreateDirectory(Path.Combine(output, "shield-q-" + Guid.NewGuid()));
            try
            {
                string project = Path.Combine(root, "other-drive");
                string nested = Path.Combine(project, "node_modules", "parent");
                string package = Install(nested);
                var scan = Scan(project, Malware);
                var quarantine = new PackageQuarantine(data.FullName);
                Check.True(quarantine.Isolate(scan, scan.Alerts.Single()), "Isolar na unidade do projeto");
                Check.True(Directory.GetDirectories(Path.Combine(project, ".devshield-quarantine")).Length == 1 &&
                    !Directory.Exists(package), "Isolar a dependência aninhada fora da árvore instalada");
                quarantine.Restore(quarantine.Entries().Single());
                Check.True(Directory.Exists(package), "Restaurar na unidade do projeto");
            }
            finally { data.Delete(true); }
        }

        private static void RejectUnrestorablePath(string root)
        {
            string project = Path.Combine(root, "length");
            string package = Install(project);
            string data = Path.Combine(root, "long-data");
            int projected = Path.Combine(data, ".devshield-quarantine", new string('b', 32)).Length;
            File.WriteAllText(Path.Combine(package, new string('a', 260 - projected)), "example");
            var quarantine = new PackageQuarantine(data);
            var scan = Scan(project, Malware);
            Refused(() => quarantine.Isolate(scan, scan.Alerts.Single()));
            Check.True(Directory.Exists(package), "Não criar uma quarentena com caminhos longos demais para restaurar");
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern bool CreateHardLinkW(string link, string existing, IntPtr security);
    }
}

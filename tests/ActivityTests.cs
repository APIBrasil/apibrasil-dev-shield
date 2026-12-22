using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;

namespace DevShield
{
    internal static class ActivityTests
    {
        public static void Run()
        {
            var root = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "shield-events-" + Guid.NewGuid().ToString("N")));
            try
            {
                ReportEachFileDuringTheRead(root.FullName);
                ReportOnlyActualRemovals(root.FullName);
                ExplainIncompleteReads(root.FullName);
                ReportSourceProgressBeforeReturning(root.FullName);
            }
            finally { root.Delete(true); }
        }

        private static void ReportEachFileDuringTheRead(string folder)
        {
            string subfolder = Directory.CreateDirectory(Path.Combine(folder, "app")).FullName;
            string first = Path.Combine(subfolder, "package.json");
            string second = Path.Combine(subfolder, "requirements.txt");
            string other = Path.Combine(subfolder, ".env");
            File.WriteAllText(first, @"{""scripts"":{""install"":""echo SECRET""},""homepage"":""https://unit.invalid/?key=SECRET""}");
            File.WriteAllText(second, "sample==1.0\nexample==2.0");
            File.WriteAllText(other, "SECRET");
            var events = new List<string>();
            FolderIndex index = null;
            Action<string,string,string> log = (kind, path, detail) => {
                Check.True(!detail.Contains("SECRET") && !detail.Contains("unit.invalid") && !detail.Contains(folder),
                    "Não reproduzir argumentos, endereços ou a pasta do usuário");
                events.Add(kind + " " + path + " " + index.Files.Count);
            };
            index = new FolderIndex(folder, log);
            index.Update(new[] {first, other, second}, CancellationToken.None);
            Check.Equal(2, events.Count, "Uma leitura por arquivo de dependências");
            Check.Equal(@"Leitura app\package.json 1", events[0], "Informar o primeiro arquivo antes de ler o próximo");
            Check.Equal(@"Leitura app\requirements.txt 2", events[1], "Preservar o caminho relativo do segundo arquivo");
        }

        private static void ReportOnlyActualRemovals(string folder)
        {
            string file = Path.Combine(folder, "requirements.txt");
            File.WriteAllText(file, "demo==1");
            var events = new List<string>();
            var index = new FolderIndex(folder, (kind, path, detail) => events.Add(kind + " " + path));
            index.Update(new[] {file}, CancellationToken.None);
            File.WriteAllText(file, "demo==2");
            index.Update(new[] {file}, CancellationToken.None);
            Check.Equal(2, events.Count, "Alterações não são exclusões");
            File.Delete(file);
            index.Update(new[] {file, file}, CancellationToken.None);
            Check.Equal(3, events.Count, "Registrar a remoção do arquivo conhecido uma só vez");
            Check.Equal("Remoção requirements.txt", events[2], "Identificar o arquivo retirado do índice");
        }

        private static void ExplainIncompleteReads(string folder)
        {
            string project = Directory.CreateDirectory(Path.Combine(folder, "incomplete")).FullName;
            File.WriteAllText(Path.Combine(project, "package.json"), "INVALID_SECRET");
            string locked = Path.Combine(project, "requirements.txt");
            using (var oversized = File.Create(Path.Combine(project, "large.pth")))
                oversized.SetLength(9 * 1024 * 1024);
            var warnings = new List<string>();
            var index = new FolderIndex(project, (kind, path, detail) => {
                Check.True(!Path.IsPathRooted(path) && !detail.Contains(folder) && !detail.Contains("SECRET"),
                    "Não divulgar o caminho absoluto nem o conteúdo de arquivos com erro");
                if (kind == "Atenção") warnings.Add(path);
            });
            using (File.Create(locked)) index.Update(null, CancellationToken.None);
            Check.True(warnings.Contains("package.json"), "Sinalizar análise parcial do manifesto inválido");
            Check.True(warnings.Contains("requirements.txt"), "Sinalizar arquivo bloqueado");
            Check.True(warnings.Contains("large.pth"), "Sinalizar arquivo acima do limite");
            Check.Equal(3, warnings.Count, "Um aviso por problema de leitura");
        }

        private static void ReportSourceProgressBeforeReturning(string folder)
        {
            string project = Directory.CreateDirectory(Path.Combine(folder, "sources")).FullName;
            const string address = "https://unit.invalid/?key=SECRET";
            File.WriteAllText(Path.Combine(project, "package.json"), "{\"homepage\":\"" + address + "\"}");
            File.WriteAllText(Path.Combine(project, "requirements.txt"), "sample==1.2.3");
            var store = new SettingsStore(project);
            File.WriteAllText(store.ListPath, address);
            var settings = new Settings { Folder = project, Key = "SECRET" };
            var events = new List<string>();
            bool offline = false;
            Action<string,string,string> log = (kind, path, detail) => {
                string entry = kind + path + detail;
                Check.True(!entry.Contains("SECRET") && !entry.Contains("unit.invalid") && !entry.Contains(project),
                    "Omitir endereço, chave e mensagem original de exceção");
                events.Add(kind);
            };
            Func<IEnumerable<Package>, CancellationToken, Dictionary<string,string[]>> query = (items, token) => {
                Check.True(events.Contains("URLhaus") && events.Contains("OSV"),
                    "Anunciar as fontes antes de esperar pela resposta do OSV");
                events.Add("consulta");
                if (offline) throw new InvalidDataException("SECRET");
                var ids = new Dictionary<string,string[]>();
                foreach (var package in items) ids[package.Key] = new string[0];
                return ids;
            };
            var scan = new Inspection(settings, store, query, log);
            var local = scan.Run(null, CancellationToken.None);
            Check.Equal(1, local.Result.Alerts.Count, "Comparar o endereço com a lista local");
            Check.True(events.Contains("Leitura") && events.Contains("URLhaus"), "Registrar atividade local sem OSV");
            Check.True(!events.Contains("OSV") && !events.Contains("consulta"), "Não sugerir consulta com OSV desativado");
            events.Clear();
            settings.Osv = true;
            scan.Run(null, CancellationToken.None, partial => {
                Check.True(events.Contains("Leitura") && events.Contains("URLhaus"),
                    "Publicar atividade antes do resultado local");
            });
            Check.True(events.IndexOf("consulta") >= 0 && events.LastIndexOf("OSV") > events.IndexOf("consulta"),
                "Registrar o fim da consulta após o retorno do OSV");
            events.Clear();
            offline = true;
            scan.Run(null, CancellationToken.None);
            Check.True(events.IndexOf("consulta") >= 0 && events.LastIndexOf("Atenção") > events.IndexOf("consulta"),
                "Sinalizar a falha da consulta sem expor a exceção");
        }
    }
}

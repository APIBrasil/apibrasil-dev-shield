using System;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;

namespace DevShield
{
    internal static class DependencyRepairTests
    {
        private static readonly Package Npm = new Package("npm", "@group/tool", "1.2.3");
        private static readonly Package Php = new Package("Packagist", "acme/pkg", "1.2.3");
        private static readonly Package Python = new Package("PyPI", "demo-tool", "1.2.3");

        public static void Run()
        {
            var root = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "shield-repair-" + Guid.NewGuid()));
            try
            {
                RestrictTargets();
                EditOnlyDeclaredVersion(root.FullName);
                UpdateOnlyDirectPins(root.FullName);
                RejectAmbiguity(root.FullName);
                RejectChangedFilesAndLocks(root.FullName);
                RejectUnsupportedFiles(root.FullName);
            }
            finally { root.Delete(true); }
        }

        private static void RestrictTargets()
        {
            Check.True(DependencyRepair.Supports(@"app\package.json", Npm, "1.10.0"), "Comparar por segmento numérico");
            Check.True(DependencyRepair.Supports("composer.json", Php, "1.2.4"), "Packagist direto");
            Check.True(DependencyRepair.Supports("requirements.txt", Python, "1.3"), "Versão Python numérica");
            Check.True(!DependencyRepair.Supports(".env-requirements.txt", Python, "1.3"), "Nunca abrir .env para reparo");
            foreach (string target in new[] { null, "", "1.2.3", "1.2.2", "1.2.4-rc.1", "1.3.0+meta", "^2.0.0", "2.0.0\n", "2.0.0 || 3" })
                Check.True(!DependencyRepair.Supports("package.json", Npm, target), "Recusar versão não estável ou sem avanço");
            Check.True(!DependencyRepair.Supports("requirements.txt", new Package("PyPI", "demo-tool", "2.0"), "2.0.0"),
                "Componentes finais nulos não são uma atualização");
            foreach (string path in new[] { "package-lock.json", "npm-shrinkwrap.json", @"vendor\x\package.json",
                @"node_modules\a\package.json", "../package.json", @"C:\app\package.json", "foo:package.json",
                @".git\package.json", "dist/package.json", @"app\..\package.json", "composer.json" })
                Check.True(!DependencyRepair.Supports(path, Npm, "1.2.4"), "Recusar caminho fora da cobertura");
        }

        private static string Fingerprint(string path)
        {
            var report = FileAnalyzer.Analyze(path, File.ReadAllText(path));
            return report.Digest + ":" + report.InstallDigest;
        }

        // O título, os scripts e as demais declarações não fazem parte da alteração confirmada.
        private static void EditOnlyDeclaredVersion(string root)
        {
            var folder = Directory.CreateDirectory(Path.Combine(root, "frontend"));
            var path = Path.Combine(folder.FullName, "package.json");
            const string relative = @"frontend\package.json";
            const string text = "{\r\n  \"version\": \"1.2.3\", \"scripts\":{\"install\":\"echo 1.2.3\"},\r\n" +
                "  \"devDependencies\": { \"@group/tool\" : \"1.2.3\", \"other\":\"1.2.3\" }\r\n}\r\n";
            File.WriteAllText(path, text, new UTF8Encoding(true));
            Check.True(DependencyRepair.CanApply(root, relative, Npm, "1.20.0"), "Disponível sem lock");
            DependencyRepair.Apply(root, relative, Npm, "1.20.0", Fingerprint(path));
            string expected = text.Replace("\"@group/tool\" : \"1.2.3\"", "\"@group/tool\" : \"1.20.0\"");
            Check.True(File.ReadAllBytes(path).SequenceEqual(Encoding.UTF8.GetBytes("\uFEFF" + expected)),
                "Mudar uma versão preservando BOM, scripts, CRLF e espaços");
            Check.Equal(1, folder.GetFiles().Length, "Não criar arquivos auxiliares no projeto");
        }

        private static void UpdateOnlyDirectPins(string root)
        {
            string php = Path.Combine(root, "composer.json");
            const string composer = "{\"require-dev\":{\"acme\\/pkg\":\"v1.2.3\"},\"extra\":[{\"acme/pkg\":\"1.2.3\"}]}\n";
            File.WriteAllText(php, composer);
            DependencyRepair.Apply(root, "composer.json", Php, "1.2.4", Fingerprint(php));
            Check.Equal(composer.Replace("v1.2.3", "v1.2.4"), File.ReadAllText(php),
                "Identificar a chave JSON escapada do require-dev e preservar o prefixo v");

            string file = Path.Combine(root, "requirements-dev.txt");
            const string python = " # versão 1.2.3\nDemo_Tool[extra]  ==  1.2.3  # opção local\nother==1.2.3";
            File.WriteAllText(file, python);
            DependencyRepair.Apply(root, "requirements-dev.txt", Python, "2.0", Fingerprint(file));
            Check.True(File.ReadAllBytes(file).SequenceEqual(Encoding.UTF8.GetBytes(python.Replace("  1.2.3  ", "  2.0  "))),
                "Normalizar só o nome procurado e manter extras, espaços, comentários e LF sem BOM");
        }

        private static void RejectAmbiguity(string root)
        {
            foreach (string body in new[] {
                "{\"dependencies\":{\"@group/tool\":\"1.2.3\",\"@group\\/tool\":\"1.2.3\"}}",
                "{\"dependencies\":{},\"dependencies\":{\"@group/tool\":\"1.2.3\"}}",
                "{\"dependencies\":{\"@group/tool\":\"1.2.3\"},\"devDependencies\":{\"@group/tool\":\"^1\"}}",
                "{\"dependencies\":{\"@group/tool\":\"1.2.3\",\"other\":\"npm:@group/tool@1.2.3\"}}",
                "{\"peerDependencies\":{\"@group/tool\":\"1.2.3\"}}",
                "{\"dependencies\":{\"@group/tool\":\"1.2.4\"}}",
                "{\"dependencies\":{\"@group/tool\":\"^1.2.3\"}}",
                "{\"overrides\":{\"@group/tool\":\"1.2.3\"}}",
                "{\"dependencies\":{\"@group/tool\":\"1.2.3\"},\"overrides\":{\"@group/tool\":\"1.2.3\"}}" })
                Unchanged(root, "package.json", Npm, body);
            Unchanged(root, "composer.json", Php, "{\"require\":{\"acme/pkg\":\"1.2.3\"},\"require-dev\":{\"acme/pkg\":\"1.2.3\"}}");
            foreach (string body in new[] {
                "demo-tool==1.2.3 --hash=sha256:abcdef",
                "demo-tool==1.2.3 \\\n --hash=sha256:abc",
                "demo-tool==1.2.3\nDemo_Tool>=2",
                "demo-tool==1.2.3\n# comentado\rDemo_Tool>=2",
                "demo-tool==1.2.3\n-r other.txt",
                "# This file is autogenerated by pip-compile\ndemo-tool==1.2.3",
                "# uv export --locked\ndemo-tool==1.2.3",
                "demo-tool==1.2.3 ; python_version >= '3.8'",
                "demo-tool===1.2.3" })
                Unchanged(root, "requirements.txt", Python, body);
        }

        private static void Unchanged(string root, string relative, Package package, string text)
        {
            string path = Path.Combine(root, relative);
            File.WriteAllText(path, text);
            Reject(root, relative, package, Fingerprint(path));
            Check.Equal(text, File.ReadAllText(path), "Uma recusa não pode modificar o arquivo");
        }

        private static void Reject(string root, string relative, Package package, string fingerprint)
        {
            try { DependencyRepair.Apply(root, relative, package, "2.0.0", fingerprint); }
            catch (InvalidDataException error)
            {
                Check.True(error.InnerException == null && !error.Message.Contains(root) && !error.Message.Contains(package.Name),
                    "Uma recusa não deve expor dados do projeto");
                return;
            }
            throw new InvalidOperationException("Reparo indevido em " + relative);
        }

        private static void RejectChangedFilesAndLocks(string root)
        {
            string project = Directory.CreateDirectory(Path.Combine(root, "workspace")).FullName;
            string sub = Directory.CreateDirectory(Path.Combine(project, "client")).FullName;
            string path = Path.Combine(sub, "package.json");
            const string relative = @"client\package.json";
            const string raw = "{\"dependencies\":{\"@group/tool\":\"1.2.3\"}}";
            File.WriteAllText(path, raw);
            string fingerprint = Fingerprint(path);
            File.AppendAllText(path, "\n");
            Reject(project, relative, Npm, fingerprint);
            Check.Equal(raw + "\n", File.ReadAllText(path), "Não sobrescrever mudança feita durante a confirmação");
            File.WriteAllText(path, raw);
            Reject(project, relative, Npm, fingerprint + "outro");
            Reject(project, relative, Npm, null);
            foreach (string name in new[] { "package-lock.json", "yarn.lock", "npm-shrinkwrap.json", "pnpm-lock.yaml",
                "bun.lock", "bun.lockb", @"client\package-lock.json" })
            {
                string conflicting = Path.Combine(project, name);
                File.WriteAllText(conflicting, "{}");
                Check.True(!DependencyRepair.CanApply(project, relative, Npm, "1.2.4"),
                    "Recusar lock vizinho ou em diretório ancestral do workspace");
                Reject(project, relative, Npm, fingerprint);
                Check.Equal("{}", File.ReadAllText(conflicting), "Não alterar o lock");
                File.Delete(conflicting);
            }
            Check.Equal(raw, File.ReadAllText(path), "Sem alteração em caso de conflito");
            Check.True(DependencyRepair.CanApply(project, relative, Npm, "1.2.4"), "Tornar o reparo disponível após a remoção do lock");
            File.WriteAllText(Path.Combine(project, "composer.lock"), "{}");
            Unchanged(project, "composer.json", Php, "{\"require\":{\"acme/pkg\":\"1.2.3\"}}");
            File.WriteAllText(Path.Combine(project, "requirements.in"), "demo-tool");
            Unchanged(project, "requirements.txt", Python, "demo-tool==1.2.3");
            File.WriteAllText(Path.Combine(project, "uv.lock"), "fixture");
            Unchanged(project, "requirements-dev.txt", Python, "demo-tool==1.2.3");
            using (File.Open(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
                Reject(project, relative, Npm, fingerprint);
            RejectHardLinkIfSupported(project, relative, path, fingerprint, raw);
            string generated = Directory.CreateDirectory(Path.Combine(project, "node_modules", "lib")).FullName;
            Unchanged(generated, "package.json", Npm, raw);
            Check.True(!DependencyRepair.CanApply(generated, "package.json", Npm, "2.0.0"),
                "Recusar reparo dentro de dependências instaladas mesmo quando a raiz escolhida está em node_modules");
        }

        private static void RejectUnsupportedFiles(string root)
        {
            string project = Directory.CreateDirectory(Path.Combine(root, "encoding")).FullName;
            string path = Path.Combine(project, "package.json");
            const string raw = "{\"dependencies\":{\"@group/tool\":\"1.2.3\"}}";
            File.WriteAllText(path, raw, Encoding.Unicode);
            byte[] original = File.ReadAllBytes(path);
            Reject(project, "package.json", Npm, Fingerprint(path));
            Check.True(original.SequenceEqual(File.ReadAllBytes(path)), "Não converter um arquivo UTF-16");
            File.WriteAllText(path, raw);
            string fingerprint = Fingerprint(path);
            File.SetAttributes(path, FileAttributes.ReadOnly);
            try
            {
                Check.True(!DependencyRepair.CanApply(project, "package.json", Npm, "2.0.0"), "Ocultar reparo em arquivo somente leitura");
                Reject(project, "package.json", Npm, fingerprint);
                Check.Equal(raw, File.ReadAllText(path), "Preservar conteúdo de arquivo somente leitura");
            }
            finally { File.SetAttributes(path, FileAttributes.Normal); }
            File.AppendAllText(path, new string(' ', 1024 * 1024));
            Check.True(!DependencyRepair.CanApply(project, "package.json", Npm, "2.0.0"), "Ocultar reparo de arquivo grande");
            Reject(project, "package.json", Npm, fingerprint);
        }

        private static void RejectHardLinkIfSupported(string project, string relative, string path, string fingerprint, string raw)
        {
            string link = Path.Combine(project, "copy.txt");
            if (!CreateHardLinkW(link, path, IntPtr.Zero))
            {
                // Alguns volumes e ambientes de teste restritos não permitem criar um hardlink.
                int code = Marshal.GetLastWin32Error();
                if (code == 1 || code == 5 || code == 50 || code == 1314) return;
                throw new IOException("Não foi possível criar o hardlink de teste, código " + code);
            }
            Check.True(!DependencyRepair.CanApply(project, relative, Npm, "1.2.4"), "Ocultar reparo de um arquivo com hardlink");
            Reject(project, relative, Npm, fingerprint);
            Check.Equal(raw, File.ReadAllText(link), "Não alterar o arquivo com outro nome");
            File.Delete(link);
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern bool CreateHardLinkW(string link, string existing, IntPtr security);
    }
}

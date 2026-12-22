using System;
using System.Diagnostics;
using System.IO;
using System.Threading;

namespace DevShield
{
    internal static class GitEnvironmentTests
    {
        public static void Run()
        {
            var root = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "git-" + Path.GetRandomFileName()));
            try
            {
                string folder = root.CreateSubdirectory("repo com espaços").FullName;
                try
                {
                    GitEnvironment.Check(folder, new CancellationToken(true));
                    throw new InvalidOperationException("Propagar o cancelamento antes de iniciar o Git");
                }
                catch (OperationCanceledException) { }
                string git = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), @"Git\cmd\git.exe");
                if (!File.Exists(git))
                {
                    Check.Equal(GitEnvironmentStatus.Unknown, Inspect(folder), "Funcionar também sem Git for Windows");
                    return;
                }
                File.WriteAllText(Path.Combine(folder, ".gitignore"), ".env\n");
                Check.Equal(GitEnvironmentStatus.Ignored, Inspect(folder), "Reconhecer a regra do projeto antes de git init");
                RunGit(git, folder, "init -q --template=");
                CheckRules(folder);
                IgnoreScratchEvents(folder, root.CreateSubdirectory("scratch").FullName);
                CheckIndex(git, folder);
                CheckIndirectRepository(root);
            }
            finally { root.Delete(true); }
        }

        private static GitEnvironmentStatus Inspect(string directory)
        {
            return GitEnvironment.Check(directory, CancellationToken.None);
        }

        private static void CheckRules(string folder)
        {
            var sub = Directory.CreateDirectory(Path.Combine(folder, "app")).FullName;
            using (File.Create(Path.Combine(sub, ".env")))
            {
                Check.Equal(GitEnvironmentStatus.Ignored, Inspect(sub), "Respeitar a regra herdada com .env bloqueado");
                File.WriteAllText(Path.Combine(sub, ".gitignore"), "!.env\n");
                Check.Equal(GitEnvironmentStatus.Unprotected, Inspect(sub), "Uma negação na pasta prevalece sobre a regra herdada");
            }
            File.WriteAllText(Path.Combine(folder, ".gitignore"), "/app/.env\n");
            File.Delete(Path.Combine(sub, ".gitignore"));
            Check.Equal(GitEnvironmentStatus.Ignored, Inspect(sub), "Resolver a regra ancorada na raiz do projeto");
            Check.Equal(GitEnvironmentStatus.Unprotected, Inspect(folder), "A regra da subpasta não cobre a raiz");
            Directory.CreateDirectory(Path.Combine(folder, @".git\info"));
            File.WriteAllText(Path.Combine(folder, @".git\info\exclude"), ".env\n");
            Check.Equal(GitEnvironmentStatus.Unprotected, Inspect(folder), "Uma regra privada não protege a equipe");
        }

        private static void CheckIndex(string git, string folder)
        {
            // Insere só uma entrada de índice. Não é necessário criar um .env com valores de teste.
            RunGit(git, folder, "update-index --add --cacheinfo 100644,e69de29bb2d1d6434b8b29ae775ad8c2e48c5391,app/.env");
            string index = Path.Combine(folder, @".git\index");
            var modified = File.GetLastWriteTimeUtc(index);
            File.WriteAllText(Path.Combine(folder, @".git\config"), "[isto é propositalmente inválido");
            string before = Environment.GetEnvironmentVariable("GIT_INDEX_FILE");
            try
            {
                Environment.SetEnvironmentVariable("GIT_INDEX_FILE", Path.Combine(folder, "inexistente"));
                Check.Equal(GitEnvironmentStatus.Tracked, Inspect(Path.Combine(folder, "app")),
                    "Um arquivo já no índice continua rastreado mesmo com uma regra de exclusão");
                Check.Equal(GitEnvironmentStatus.Unprotected, Inspect(folder), "Distinguir os arquivos de pastas diferentes");
                string app = Path.Combine(folder, "app");
                Check.Equal(GitEnvironmentStatus.Unknown, GitEnvironment.Check(app, CancellationToken.None, app + "\\"),
                    "Não consultar o índice nem as regras acima da raiz escolhida");
                File.WriteAllText(Path.Combine(folder, ".gitignore"), "!.env\n");
                Check.Equal(GitEnvironmentStatus.TrackedUnprotected, Inspect(app),
                    "Permitir adicionar a regra quando já há rastreamento sem exclusão");
                File.WriteAllText(Path.Combine(app, ".gitignore"), "/.env\n");
                Check.Equal(GitEnvironmentStatus.Tracked, Inspect(app), "Adicionar a regra não retira o arquivo do índice");
            }
            finally { Environment.SetEnvironmentVariable("GIT_INDEX_FILE", before); }
            Check.Equal(modified, File.GetLastWriteTimeUtc(index), "Preservar o índice original");
            File.WriteAllText(index, "inválido");
            Check.Equal(GitEnvironmentStatus.Unknown, Inspect(folder), "Um índice inválido não confirma proteção");
        }

        private static void IgnoreScratchEvents(string folder, string scratch)
        {
            string before = Environment.GetEnvironmentVariable("TMP");
            try
            {
                Environment.SetEnvironmentVariable("TMP", scratch);
                using (var changes = new FolderChanges(scratch))
                {
                    Check.Equal(GitEnvironmentStatus.Unprotected, Inspect(folder), "Consultar o Git com o temporário monitorado");
                    string file = Path.Combine(scratch, "requirements.txt");
                    File.WriteAllText(file, "sample==1.0");
                    string[] batch = null;
                    Check.True(SpinWait.SpinUntil(() => changes.TryTake(out batch), 5000) &&
                        batch != null && batch.Length == 1 && batch[0] == file,
                        "A pasta temporária do Git não pode disparar outra varredura completa");
                }
            }
            finally { Environment.SetEnvironmentVariable("TMP", before); }
        }

        private static void CheckIndirectRepository(DirectoryInfo root)
        {
            string folder = root.CreateSubdirectory("linked").FullName;
            File.WriteAllText(Path.Combine(folder, ".git"), "gitdir: ../repo com espaços/.git\n");
            File.WriteAllText(Path.Combine(folder, ".gitignore"), ".env\n");
            Check.Equal(GitEnvironmentStatus.Unknown, Inspect(folder), "Recusar redirecionamentos por arquivo .git");
        }

        private static void RunGit(string git, string directory, string arguments)
        {
            var start = new ProcessStartInfo(git, "-c core.hooksPath=/dev/null " + arguments) {
                WorkingDirectory = directory, UseShellExecute = false, CreateNoWindow = true,
                RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true
            };
            start.EnvironmentVariables.Clear();
            start.EnvironmentVariables["SystemRoot"] = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            start.EnvironmentVariables["HOME"] = directory;
            start.EnvironmentVariables["PATH"] = Environment.SystemDirectory;
            start.EnvironmentVariables["GIT_CONFIG_NOSYSTEM"] = "1";
            start.EnvironmentVariables["GIT_CONFIG_GLOBAL"] = "NUL";
            using (var process = Process.Start(start))
            {
                process.StandardInput.Close();
                if (!process.WaitForExit(5000)) { process.Kill(); throw new TimeoutException(); }
                Check.Equal(0, process.ExitCode, "Preparar o repositório temporário");
            }
        }
    }
}

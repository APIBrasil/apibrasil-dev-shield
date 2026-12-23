using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;
using Microsoft.Win32.SafeHandles;

namespace DevShield
{
    internal enum GitEnvironmentStatus { Unknown, Excluded, Tracked, TrackedUnprotected, Ignored, Unprotected }

    internal static class GitEnvironment
    {
        private const long MaxIndexBytes = 64 * 1024 * 1024;
        private const long MaxIgnoreBytes = 1024 * 1024;
        private const int TimeoutMs = 2000;
        private const int PollMs = 40;
        private const int StopWaitMs = 250;
        private const string Options = "--no-pager --no-optional-locks --no-lazy-fetch " +
            "-c core.fsmonitor=false -c core.hooksPath=/dev/null -c core.excludesFile=/dev/null " +
            "-c protocol.allow=never ";
        private const string Tracked = "--icase-pathspecs ls-files --cached --error-unmatch -- .env";
        private const string Ignored = "check-ignore -q --no-index -- .env";
        // O Git reserva espaço para nomes internos no limite de caminho do Windows.
        private static readonly string ScratchPrefix = "dsg-" + Path.GetRandomFileName() + "-";

        public static bool IsScratch(string path)
        {
            return path.IndexOf("\\" + ScratchPrefix, StringComparison.OrdinalIgnoreCase) >= 0;
        }

        public static GitEnvironmentStatus Check(string directory, CancellationToken token, string boundary = null,
            ScanBudget budget = null)
        {
            token.ThrowIfCancellationRequested();
            try
            {
                if (budget != null && budget.Excludes(directory)) return GitEnvironmentStatus.Excluded;
                if (!FolderIndex.IsLocal(directory)) return GitEnvironmentStatus.Unknown;
                string index;
                bool excluded;
                string root = Project(new DirectoryInfo(directory), boundary, budget, out index, out excluded);
                if (excluded) return GitEnvironmentStatus.Excluded;
                if (root == null) return GitEnvironmentStatus.Unknown;
                string programs = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
                if (String.IsNullOrEmpty(programs)) return GitEnvironmentStatus.Unknown;
                string git = Path.Combine(programs, @"Git\cmd\git.exe");
                using (var executable = LocalSource.Open(git))
                    return Inspect(git, directory, root, index, token);
            }
            catch (Exception error)
            {
                token.ThrowIfCancellationRequested();
                if (!LocalSource.Unavailable(error) && !(error is Win32Exception)) throw;
                return GitEnvironmentStatus.Unknown;
            }
        }

        private static string Project(DirectoryInfo directory, string boundary, ScanBudget budget, out string index, out bool excluded)
        {
            index = null;
            excluded = false;
            string standalone = null;
            if (boundary != null) boundary = Path.GetFullPath(boundary).TrimEnd('\\') + "\\";
            for (var current = directory; current != null; current = current.Parent)
            {
                if (boundary != null && !(current.FullName.TrimEnd('\\') + "\\").StartsWith(boundary, StringComparison.OrdinalIgnoreCase))
                    break;
                string ignore = Path.Combine(current.FullName, ".gitignore");
                string metadata = Path.Combine(current.FullName, ".git");
                // Uma regra local pode esconder um .env já rastreado. Não consultar o Git nem presumir
                // que a ausência de acesso à pasta de metadados significa ausência de repositório.
                if (budget != null && (budget.Excludes(metadata) || budget.Excludes(ignore)))
                {
                    excluded = true;
                    return null;
                }
                if (Exists(ignore))
                {
                    using (var input = LocalSource.Open(ignore))
                        if (input.Length > MaxIgnoreBytes) return null;
                    if (boundary != null || current == directory) standalone = current.FullName;
                }
                if (!Exists(metadata)) continue;
                // Não seguir arquivos gitdir, junções, submódulos ou metadados de worktrees compartilhadas.
                if (!FolderIndex.IsLocal(metadata) || Exists(Path.Combine(metadata, "commondir")) ||
                    !File.Exists(Path.Combine(metadata, "HEAD"))) return null;
                string candidate = Path.Combine(metadata, "index");
                if (Exists(candidate)) index = candidate;
                return current.FullName;
            }
            return standalone;
        }

        private static bool Exists(string path)
        {
            try { File.GetAttributes(path); return true; }
            catch (FileNotFoundException) { return false; }
        }

        // O Git recebe apenas o índice local validado e as regras compartilhadas da árvore.
        // Uma pasta de metadados vazia impede a leitura de config, includes, hooks, remotos e info/exclude.
        private static GitEnvironmentStatus Inspect(string git, string directory, string root, string index, CancellationToken token)
        {
            string temp = Path.GetFullPath(Path.GetTempPath());
            if (!FolderIndex.IsLocal(temp)) return GitEnvironmentStatus.Unknown;
            string metadata = Path.Combine(temp, ScratchPrefix + Path.GetRandomFileName());
            Directory.CreateDirectory(metadata);
            try
            {
                Directory.CreateDirectory(Path.Combine(metadata, "refs"));
                Directory.CreateDirectory(Path.Combine(metadata, "objects"));
                File.WriteAllText(Path.Combine(metadata, "HEAD"), "ref: refs/heads/main\n");
                var start = new ProcessStartInfo(git) {
                    WorkingDirectory = directory, UseShellExecute = false, CreateNoWindow = true,
                    RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true
                };
                var env = start.EnvironmentVariables;
                env.Clear();
                env["SystemRoot"] = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
                env["PATH"] = Environment.SystemDirectory;
                env["NoDefaultCurrentDirectoryInExePath"] = "1";
                env["HOME"] = metadata;
                env["XDG_CONFIG_HOME"] = metadata;
                env["GIT_CONFIG_GLOBAL"] = "NUL";
                env["GIT_CONFIG_NOSYSTEM"] = "1";
                env["GIT_NO_LAZY_FETCH"] = "1";
                env["GIT_TERMINAL_PROMPT"] = "0";
                env["GIT_ALLOW_PROTOCOL"] = "none";
                env["GIT_DIR"] = metadata;
                env["GIT_WORK_TREE"] = root;
                bool tracked = false;
                if (index != null)
                {
                    env["GIT_INDEX_FILE"] = index;
                    int code;
                    using (var opened = LocalSource.Open(index))
                    {
                        if (opened.Length > MaxIndexBytes) return GitEnvironmentStatus.Unknown;
                        code = Run(start, Tracked, token);
                    }
                    if (code != 0 && code != 1) return GitEnvironmentStatus.Unknown;
                    tracked = code == 0;
                    env.Remove("GIT_INDEX_FILE");
                }
                switch (Run(start, Ignored, token))
                {
                    case 0: return tracked ? GitEnvironmentStatus.Tracked : GitEnvironmentStatus.Ignored;
                    case 1: return tracked ? GitEnvironmentStatus.TrackedUnprotected : GitEnvironmentStatus.Unprotected;
                    default: return tracked ? GitEnvironmentStatus.Tracked : GitEnvironmentStatus.Unknown;
                }
            }
            finally
            {
                Directory.Delete(metadata, true);
            }
        }

        // O lançador cmd\git.exe pode iniciar outro processo. Interromper o grupo desta consulta.
        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern SafeFileHandle CreateJobObjectW(IntPtr attributes, IntPtr name);

        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern bool AssignProcessToJobObject(SafeFileHandle job, IntPtr process);

        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern bool TerminateJobObject(SafeFileHandle job, uint exitCode);

        private static int Run(ProcessStartInfo start, string command, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            start.Arguments = Options + command;
            using (var job = CreateJobObjectW(IntPtr.Zero, IntPtr.Zero))
            using (var process = Process.Start(start))
            {
                bool grouped = !job.IsInvalid && AssignProcessToJobObject(job, process.Handle);
                process.StandardInput.Close();
                // Só o código de saída interessa. Não reproduzir nomes, caminhos ou erros do Git no log.
                var elapsed = Stopwatch.StartNew();
                while (!process.WaitForExit(PollMs))
                {
                    if (!token.IsCancellationRequested && elapsed.ElapsedMilliseconds < TimeoutMs) continue;
                    try
                    {
                        if (!grouped || !TerminateJobObject(job, 1)) process.Kill();
                    }
                    catch (InvalidOperationException) { /* O processo acabou entre a espera e a interrupção. */ }
                    process.WaitForExit(StopWaitMs);
                    token.ThrowIfCancellationRequested();
                    return -1;
                }
                token.ThrowIfCancellationRequested();
                return process.ExitCode;
            }
        }
    }
}

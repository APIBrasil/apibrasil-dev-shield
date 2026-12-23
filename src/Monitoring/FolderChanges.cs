using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;

namespace DevShield
{
    internal sealed class FolderChanges : IDisposable
    {
        private const int BatchLimit = 2500;
        private readonly FileSystemWatcher files;
        private readonly FileSystemWatcher directories;
        private readonly ScanBudget budget;
        private readonly HashSet<string> pending = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private bool reconcile;
        private DateTime first;
        private DateTime last;

        public FolderChanges(string folder, Settings settings = null)
        {
            budget = new ScanBudget(settings);
            // Após uma exclusão, o caminho já não distingue pastas de arquivos sem interesse.
            files = Watch(folder, NotifyFilters.LastWrite | NotifyFilters.FileName, false);
            try
            {
                directories = Watch(folder, NotifyFilters.DirectoryName, true);
                directories.EnableRaisingEvents = true;
                files.EnableRaisingEvents = true;
            }
            catch
            {
                Dispose();
                throw;
            }
        }

        private FileSystemWatcher Watch(string folder, NotifyFilters filter, bool directory)
        {
            var watcher = new FileSystemWatcher(folder) {
                IncludeSubdirectories = true,
                InternalBufferSize = 32768,
                NotifyFilter = filter
            };
            watcher.Changed += (s,e) => Queue(e.FullPath, directory);
            watcher.Created += (s,e) => Queue(e.FullPath, directory);
            watcher.Deleted += (s,e) => Queue(e.FullPath, directory);
            watcher.Renamed += (s,e) => {
                Queue(e.OldFullPath, directory);
                Queue(e.FullPath, directory);
            };
            watcher.Error += (s,e) => Queue("", true);
            return watcher;
        }

        private void Queue(string path, bool full)
        {
            if (budget.Excludes(path)) return;
            if (full && GitEnvironment.IsScratch(path)) return;
            if (!full && !EnvironmentFiles.Related(path) && !FileAnalyzer.Supports(path) &&
                !ExternalScripts.Candidate(path)) return;
            if (full && path.IndexOf(@"\.git\", StringComparison.OrdinalIgnoreCase) >= 0 &&
                !path.EndsWith(@"\.git\hooks", StringComparison.OrdinalIgnoreCase)) return;
            if (path.Length > 0 && path.Split('\\').Any(FolderIndex.IgnoredDirectory)) return;
            lock (pending)
            {
                last = DateTime.UtcNow;
                if (pending.Count == 0 && !reconcile) first = last;
                if (full || pending.Count >= BatchLimit) reconcile = true;
                else if (!reconcile) pending.Add(path);
            }
        }

        // O lote nulo solicita uma leitura completa, inclusive após perda de eventos.
        public bool TryTake(out string[] paths)
        {
            paths = null;
            lock (pending)
            {
                var now = DateTime.UtcNow;
                if (pending.Count == 0 && !reconcile) return false;
                if ((now - last).TotalMilliseconds < 650 && (now - first).TotalSeconds < 8) return false;
                if (!reconcile) paths = pending.ToArray();
                reconcile = false;
                pending.Clear();
                return true;
            }
        }

        public void Dispose()
        {
            files.Dispose();
            if (directories != null) directories.Dispose();
        }
    }
}

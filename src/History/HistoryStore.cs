using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading.Tasks;

namespace DevShield
{
    // Uma linha por verificação, com lotes independentes de logs, arquivos, pacotes e alertas.
    internal sealed class HistoryStore
    {
        private const int MaxRuns = 1000;
        private const int MaxBytes = 128 * 1024 * 1024;
        private const int ApplicationId = 0x44534831;
        private readonly string path;
        private readonly object queue = new object();
        private Task<bool> pending = Task.FromResult(true);

        public HistoryStore(string directory)
        {
            path = Path.GetFullPath(Path.Combine(directory, "history.sqlite3"));
        }

        public Task<bool> Enqueue(HistoryRun run, HistoryData data)
        {
            lock (queue)
            {
                pending = pending.ContinueWith(_ => Save(run, data), TaskScheduler.Default);
                return pending;
            }
        }

        public void Flush()
        {
            Task tail;
            lock (queue) tail = pending;
            tail.GetAwaiter().GetResult();
        }

        public bool Save(HistoryRun run, HistoryData data)
        {
            return Guard(() => {
                // Não bloquear o banco durante compactação e proteção pelo Windows.
                var groups = new[] { data.Logs, data.Files, data.Packages, data.Alerts };
                var blocks = new List<byte[]>[groups.Length];
                int size = 0;
                for (int group = 0; group < groups.Length; group++)
                {
                    blocks[group] = new List<byte[]>();
                    for (int start = 0; start < groups[group].Length; start += HistoryCodec.BatchSize)
                    {
                        byte[] bytes = HistoryCodec.Encode(groups[group], start);
                        size = checked(size + bytes.Length);
                        if (size > MaxBytes) throw new InvalidDataException();
                        blocks[group].Add(bytes);
                    }
                }

                string key = FileAnalyzer.Fingerprint(run.Folder.ToUpperInvariant());
                var folder = HistoryCodec.ProtectFolder(run.Folder);
                byte[] dashboard = null;
                if (run.Dashboard != null)
                {
                    Guard(() => dashboard = DashboardHistory.Encode(run, key));
                    if (dashboard != null && size + dashboard.Length <= MaxBytes) size += dashboard.Length;
                    else dashboard = null;
                }
                using (var db = Open())
                {
                    db.Execute("BEGIN IMMEDIATE");
                    db.Execute("INSERT OR IGNORE INTO folders(id, name) VALUES(?, ?)", key, folder);
                    db.Execute("INSERT INTO runs(folder, started, kind, status, files, alerts, packages, incomplete, bytes) " +
                        "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)", key, run.Started.ToBinary(), run.Kind, run.Status,
                        run.FileCount, run.AlertCount, run.PackageCount, run.Incomplete, size);
                    long id = Scalar(db, "SELECT last_insert_rowid()");
                    if (dashboard != null)
                    {
                        db.Execute("CREATE TABLE IF NOT EXISTS dashboards(" +
                            "run INTEGER PRIMARY KEY REFERENCES runs(id) ON DELETE CASCADE, body BLOB NOT NULL)");
                        db.Execute("INSERT INTO dashboards(run, body) VALUES(?, ?)", id, dashboard);
                        if (run.Dashboard.ComparisonScope.Length > 0 && run.Status == "Concluída" && !run.UsingPrevious)
                        {
                            db.Execute("CREATE TABLE IF NOT EXISTS comparison_scopes(" +
                                "run INTEGER PRIMARY KEY REFERENCES runs(id) ON DELETE CASCADE, scope TEXT NOT NULL)");
                            db.Execute("INSERT INTO comparison_scopes(run, scope) VALUES(?, ?)", id, run.Dashboard.ComparisonScope);
                        }
                    }
                    for (int group = 0; group < blocks.Length; group++)
                        for (int part = 0; part < blocks[group].Count; part++)
                            db.Execute("INSERT INTO entries(run, section, part, body) VALUES(?, ?, ?, ?)",
                                id, group, part, blocks[group][part]);
                    Trim(db);
                    db.Execute("COMMIT");
                    run.Id = id;
                }
            });
        }

        private static void Trim(LocalSqlite db)
        {
            long bytes = 0;
            int count = 0;
            foreach (var row in db.Query("SELECT id, bytes FROM runs ORDER BY id DESC"))
            {
                bytes += (long)row[1];
                if (++count <= MaxRuns && bytes <= MaxBytes) continue;
                db.Execute("DELETE FROM runs WHERE id <= ?", row[0]);
                db.Execute("DELETE FROM folders WHERE NOT EXISTS(SELECT 1 FROM runs WHERE runs.folder = folders.id)");
                return;
            }
        }

        internal HistoryRun LatestDashboard(string folder, string scope = null)
        {
            HistoryRun result = null;
            Guard(() => {
                if (!File.Exists(path)) return;
                string root = Path.GetFullPath(folder).TrimEnd('\\').ToUpperInvariant();
                using (var db = Open())
                {
                    // Não recarregar o inventário e os logs de milhares de arquivos ao abrir a janela.
                    const string select = "SELECT id, folder, started, files, packages, alerts, status FROM runs " +
                        "WHERE folder IN (?, ?) AND kind IN ('Completa', 'Alterações', 'Reavaliação') ";
                    string key = FileAnalyzer.Fingerprint(root), alternate = FileAnalyzer.Fingerprint(root + "\\");
                    var rows = scope == null
                        ? db.Query(select + "AND status IN ('Concluída', 'Parcial') ORDER BY id DESC LIMIT 1", key, alternate)
                        : db.Query(select + "AND status='Concluída' AND id IN (SELECT run FROM comparison_scopes WHERE scope=?) " +
                            "ORDER BY id DESC LIMIT 1", key, alternate, scope);
                    if (rows.Count == 0) return;
                    var row = rows[0];
                    result = new HistoryRun {
                        Id = (long)row[0], Folder = folder, Started = DateTime.FromBinary((long)row[2]),
                        FileCount = checked((int)(long)row[3]), PackageCount = checked((int)(long)row[4]),
                        AlertCount = checked((int)(long)row[5]), Status = (string)row[6]
                    };
                    // Bancos anteriores conservam somente os totais, sem inventar detalhes dos alertas.
                    if (Scalar(db, "SELECT count(*) FROM sqlite_master WHERE type='table' AND name='dashboards'") == 0) return;
                    var payload = db.Query("SELECT body FROM dashboards WHERE run=? AND length(body)<=?",
                        result.Id, DashboardHistory.MaxBytes);
                    if (payload.Count == 1) DashboardHistory.Restore(result, (string)row[1], (byte[])payload[0][0]);
                }
            });
            return result;
        }

        public HistoryRun[] Runs()
        {
            var result = new List<HistoryRun>();
            Flush();
            bool ok = Guard(() => {
                if (!File.Exists(path)) return;
                using (var db = Open())
                {
                    db.Execute("BEGIN");
                    var names = db.Query("SELECT id, name FROM folders");
                    var runs = db.Query("SELECT id, folder, started, kind, status, files, alerts, packages, incomplete " +
                                        "FROM runs ORDER BY id DESC LIMIT ?", MaxRuns);
                    db.Execute("COMMIT");
                    var folders = names.ToDictionary(row => (string)row[0], row => HistoryCodec.Folder((byte[])row[1]));
                    foreach (var row in runs)
                        result.Add(new HistoryRun {
                            Id = (long)row[0], Folder = folders[(string)row[1]], Started = DateTime.FromBinary((long)row[2]),
                            Kind = (string)row[3], Status = (string)row[4], FileCount = checked((int)(long)row[5]),
                            AlertCount = checked((int)(long)row[6]), PackageCount = checked((int)(long)row[7]),
                            Incomplete = checked((int)(long)row[8])
                        });
                }
            });
            return ok ? result.ToArray() : null;
        }

        public HistoryData Read(long id)
        {
            HistoryData result = null;
            Guard(() => {
                if (!File.Exists(path)) return;
                using (var db = Open())
                {
                    db.Execute("BEGIN");
                    if (db.Query("SELECT 1 FROM runs WHERE id = ?", id).Count == 0) return;
                    var blocks = db.Query("SELECT section, body FROM entries WHERE run = ? ORDER BY section, part", id);
                    // Liberar o bloqueio de leitura antes de decifrar e descompactar o inventário.
                    db.Execute("COMMIT");
                    var groups = new[] { new List<ActivityEntry>(), new List<ActivityEntry>(),
                        new List<ActivityEntry>(), new List<ActivityEntry>() };
                    foreach (var row in blocks)
                        HistoryCodec.Decode((byte[])row[1], groups[(long)row[0]]);
                    result = new HistoryData {
                        Logs = groups[0].ToArray(), Files = groups[1].ToArray(),
                        Packages = groups[2].ToArray(), Alerts = groups[3].ToArray()
                    };
                }
            });
            return result;
        }

        public bool Clear()
        {
            Flush();
            return Guard(() => {
                if (!File.Exists(path)) return;
                using (var db = Open())
                {
                    db.Execute("BEGIN IMMEDIATE");
                    db.Execute("DELETE FROM runs");
                    db.Execute("DELETE FROM folders");
                    db.Execute("COMMIT");
                }
            });
        }

        private static bool Guard(Action action)
        {
            try
            {
                action();
                return true;
            }
            catch (Exception)
            {
                // Histórico indisponível não deve interromper o monitor nem alterar o código da pré-instalação.
                return false;
            }
        }

        private LocalSqlite Open()
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path));
            var db = new LocalSqlite(path);
            try
            {
                db.Execute("PRAGMA foreign_keys = ON");
                db.Execute("PRAGMA trusted_schema = OFF");
                db.Execute("PRAGMA secure_delete = ON");
                if (Scalar(db, "PRAGMA user_version") == 0) Initialize(db);
                if (Scalar(db, "PRAGMA user_version") != 1 || Scalar(db, "PRAGMA application_id") != ApplicationId)
                    throw new InvalidDataException();
                return db;
            }
            catch { db.Dispose(); throw; }
        }

        private static long Scalar(LocalSqlite db, string query)
        {
            return (long)db.Query(query).Single()[0];
        }

        private static void Initialize(LocalSqlite db)
        {
            db.Execute("BEGIN IMMEDIATE");
            if (Scalar(db, "PRAGMA user_version") == 0)
            {
                if (Scalar(db, "PRAGMA application_id") != 0 ||
                    Scalar(db, "SELECT count(*) FROM sqlite_master") != 0) throw new InvalidDataException();
                db.Execute("CREATE TABLE folders(id TEXT PRIMARY KEY, name BLOB NOT NULL)");
                db.Execute("CREATE TABLE runs(id INTEGER PRIMARY KEY AUTOINCREMENT, folder TEXT NOT NULL REFERENCES folders(id), " +
                    "started INTEGER NOT NULL, kind TEXT NOT NULL, status TEXT NOT NULL, files INTEGER NOT NULL, " +
                    "alerts INTEGER NOT NULL, packages INTEGER NOT NULL, incomplete INTEGER NOT NULL, bytes INTEGER NOT NULL)");
                db.Execute("CREATE INDEX runs_by_folder ON runs(folder, id)");
                db.Execute("CREATE TABLE entries(run INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE, " +
                    "section INTEGER NOT NULL, part INTEGER NOT NULL, body BLOB NOT NULL, PRIMARY KEY(run, section, part))");
                db.Execute("PRAGMA application_id = " + ApplicationId);
                db.Execute("PRAGMA user_version = 1");
            }
            db.Execute("COMMIT");
        }
    }
}

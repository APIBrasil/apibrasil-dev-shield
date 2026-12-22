using System;
using System.Diagnostics;
using System.IO;
using System.Linq;

namespace DevShield
{
    internal static class LocalSqliteTests
    {
        public static void Run()
        {
            string root = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "shield-sql-" + Guid.NewGuid())).FullName;
            string path = Path.Combine(root, "histórico de ações.sqlite");
            try
            {
                PersistsTypedValues(path);
                RejectsInvalidStatementsWithoutLeakingData(path);
                ReleasesStatementsAndRollsBackOnClose(path);
                LimitsLockWait(path);
                RefusesNonlocalNamesAndCorruptFiles(root);
            }
            finally { Directory.Delete(root, true); }
        }

        // Uma execução pode ter campos ausentes e blocos vazios com significados distintos.
        private static void PersistsTypedValues(string path)
        {
            const string label = "olá, ação \U0001F50E\0'; DROP TABLE events; --";
            var block = new byte[] { 0, 128, 255, 1, 0 };
            using (var db = new LocalSqlite(path))
            {
                db.Execute("PRAGMA journal_mode=WAL");
                db.Execute("CREATE TABLE events (id INTEGER PRIMARY KEY, stamp INTEGER, label TEXT, block BLOB, extra)");
                db.Execute("INSERT INTO events VALUES (?, ?, ?, ?, ?)", 1, Int64.MaxValue, label, block, null);
                db.Execute("INSERT INTO events VALUES (?, ?, ?, ?, ?); ", 2, Int64.MinValue, "", new byte[0], 7);
                block[1] = 0;
            }
            using (var db = new LocalSqlite(path))
            {
                var mode = db.Query("PRAGMA journal_mode");
                Check.Equal(1, mode.Count, "PRAGMA com retorno");
                Check.Equal("wal", (string)mode.Single()[0], "Modo de diário persistido");
                var rows = db.Query("SELECT * FROM events WHERE id >= ? ORDER BY id", 1);
                Check.Equal(2, rows.Count, "Persistir após fechar e reabrir o banco");
                Check.Equal(1L, (long)rows[0][0], "Parâmetro inteiro lido como Int64");
                Check.Equal(Int64.MaxValue, (long)rows[0][1], "Limite superior de Int64");
                Check.Equal(Int64.MinValue, (long)rows[1][1], "Limite inferior de Int64");
                Check.Equal(label, (string)rows[0][2], "Texto UTF-8 com NUL e delimitadores de SQL");
                Check.True(((byte[])rows[0][3]).SequenceEqual(new byte[] { 0, 128, 255, 1, 0 }), "Bloco binário íntegro");
                Check.True(rows[0][4] == null, "NULL não vira string ou inteiro");
                Check.Equal("", (string)rows[1][2], "Texto vazio não vira NULL");
                Check.Equal(0, ((byte[])rows[1][3]).Length, "BLOB vazio não vira NULL");
                Check.True(db.Query("SELECT ?", null).Single()[0] == null, "NULL como único parâmetro");
                Check.Equal(0, db.Query("SELECT id FROM events WHERE id = ?", -1).Count, "Consulta sem linhas");
            }
        }

        private static void RejectsInvalidStatementsWithoutLeakingData(string path)
        {
            using (var db = new LocalSqlite(path))
            {
                ExpectFailure(() => db.Execute("SELECT * FROM privado"));
                ExpectFailure(() => db.Execute("DELETE FROM events; SELECT 'privado'"));
                ExpectFailure(() => db.Execute("DELETE FROM events\0SELECT 'privado'"));
                ExpectFailure(() => db.Execute("DELETE FROM events WHERE id = ?"));
                ExpectFailure(() => db.Query("SELECT 1", "privado"));
                ExpectFailure(() => db.Query("SELECT ?", DateTime.Today));
                ExpectFailure(() => db.Execute(" -- privado"));
                ExpectFailure(() => db.Execute("INSERT INTO events(id, label) VALUES (?, ?)", 1, "privado"));
                Check.Equal(2L, (long)db.Query("SELECT count(*) FROM events").Single()[0],
                    "Não executar a primeira parte de um script ou uma instrução incompleta");
            }
        }

        private static void ReleasesStatementsAndRollsBackOnClose(string path)
        {
            var db = new LocalSqlite(path);
            using (db)
            {
                db.Execute("BEGIN IMMEDIATE");
                db.Execute("DELETE FROM events");
                Check.Equal(0L, (long)db.Query("SELECT count(*) FROM events").Single()[0], "Transação ativa");
            }
            db.Dispose();
            bool closed = false;
            try { db.Query("SELECT 1"); } catch (ObjectDisposedException) { closed = true; }
            Check.True(closed, "Não usar conexão fechada");
            using (var reopened = new LocalSqlite(path))
                Check.Equal(2L, (long)reopened.Query("SELECT count(*) FROM events").Single()[0],
                    "Fechar sem COMMIT desfaz as alterações");
            using (var stream = File.Open(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
                Check.True(stream.Length > 0, "Liberar handles após falha de instrução e fechamento");
        }

        private static void LimitsLockWait(string path)
        {
            using (var owner = new LocalSqlite(path))
            using (var other = new LocalSqlite(path))
            {
                owner.Execute("BEGIN IMMEDIATE");
                var watch = Stopwatch.StartNew();
                ExpectFailure(() => other.Execute("BEGIN IMMEDIATE"));
                Check.True(watch.ElapsedMilliseconds >= 100 && watch.ElapsedMilliseconds < 5000,
                    "Aguardar brevemente outra gravação sem travar o monitor");
                owner.Execute("ROLLBACK");
                other.Execute("BEGIN IMMEDIATE");
                other.Execute("COMMIT");
            }
        }

        private static void RefusesNonlocalNamesAndCorruptFiles(string root)
        {
            foreach (string path in new[] { "", "privado.db", @"\\server.invalid\privado.db",
                Path.Combine(root, "arquivo:privado"), Path.Combine(root, "privado.db") + "\0" })
                ExpectFailure(() => { using (new LocalSqlite(path)) { } });
            string corrupt = Path.Combine(root, "privado.db");
            File.WriteAllText(corrupt, new string('x', 512));
            ExpectFailure(() => { using (var db = new LocalSqlite(corrupt)) db.Query("SELECT * FROM sqlite_master"); });
            Check.Equal(new string('x', 512), File.ReadAllText(corrupt), "Nunca substituir banco corrompido");
        }

        private static void ExpectFailure(Action action)
        {
            try { action(); }
            catch (InvalidDataException error)
            {
                Check.True(error.InnerException == null && !error.ToString().Contains("privado"),
                    "Falha do banco não expõe caminho, SQL ou valores");
                return;
            }
            throw new InvalidOperationException("O banco aceitou uma operação inválida");
        }
    }
}

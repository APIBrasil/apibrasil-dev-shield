using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace DevShield
{
    internal sealed class LocalSqlite : IDisposable
    {
        private const int OpenReadWrite = 2;
        private const int OpenCreate = 4;
        private const int BusyTimeoutMs = 500;
        private const int Row = 100;
        private const int Done = 101;
        private const int Integer = 1;
        private const int Text = 3;
        private const int Blob = 4;
        private const int Null = 5;
        private static readonly UTF8Encoding Utf8 = new UTF8Encoding(false, true);
        private static readonly IntPtr Transient = new IntPtr(-1);
        private readonly Connection database;

        public LocalSqlite(string path)
        {
            try
            {
                CheckLocalPath(path);
                Check(sqlite3_open_v2(Utf8.GetBytes(path + "\0"), out database, OpenReadWrite | OpenCreate, IntPtr.Zero));
                Check(sqlite3_busy_timeout(database, BusyTimeoutMs));
            }
            catch (Exception)
            {
                // O SQLite pode alocar a conexão mesmo quando não consegue abrir o arquivo.
                if (database != null) database.Dispose();
                throw Failure();
            }
        }

        private static void CheckLocalPath(string path)
        {
            if (String.IsNullOrWhiteSpace(path) || path.Length < 4 || path[1] != ':' || path[2] != '\\' ||
                path.IndexOf(':', 2) >= 0 || path.IndexOf('\0') >= 0 || Path.GetFullPath(path) != path)
                throw Failure();
            var drive = new DriveInfo(path.Substring(0, 3));
            if (drive.DriveType != DriveType.Fixed && drive.DriveType != DriveType.Removable) throw Failure();
            for (var folder = new FileInfo(path).Directory; folder != null; folder = folder.Parent)
                if (!folder.Exists || (folder.Attributes & FileAttributes.ReparsePoint) != 0) throw Failure();
            foreach (string suffix in new[] { "", "-journal", "-wal", "-shm" })
            {
                var file = new FileInfo(path + suffix);
                if (file.Exists && (file.Attributes & FileAttributes.ReparsePoint) != 0) throw Failure();
            }
        }

        public void Execute(string sql, params object[] values)
        {
            Run(sql, values, null);
        }

        public List<object[]> Query(string sql, params object[] values)
        {
            var rows = new List<object[]>();
            Run(sql, values, rows);
            return rows;
        }

        private void Run(string sql, object[] values, List<object[]> rows)
        {
            lock (database)
            {
                if (database.IsClosed) throw new ObjectDisposedException("LocalSqlite");
                IntPtr statement = IntPtr.Zero;
                try
                {
                    Prepare(sql, out statement);
                    // Em C#, Query("SELECT ?", null) passa um vetor nulo a params.
                    if (values == null) values = new object[] { null };
                    if (sqlite3_bind_parameter_count(statement) != values.Length) throw Failure();
                    for (int i = 0; i < values.Length; i++) Bind(statement, i + 1, values[i]);

                    // Mesmo Execute precisa consumir os resultados de PRAGMAs até SQLITE_DONE.
                    int result;
                    while ((result = sqlite3_step(statement)) == Row)
                    {
                        if (rows == null) continue;
                        var row = new object[sqlite3_column_count(statement)];
                        for (int i = 0; i < row.Length; i++) row[i] = ReadColumn(statement, i);
                        rows.Add(row);
                    }
                    if (result != Done) throw Failure();
                }
                catch (Exception)
                {
                    // Diagnósticos nativos e erros de codificação podem conter dados privados.
                    throw Failure();
                }
                finally
                {
                    if (statement != IntPtr.Zero) sqlite3_finalize(statement);
                }
            }
        }

        private void Prepare(string sql, out IntPtr statement)
        {
            if (String.IsNullOrWhiteSpace(sql) || sql.IndexOf('\0') >= 0) throw Failure();
            byte[] bytes = Utf8.GetBytes(sql.TrimEnd() + "\0");
            // O ponteiro para o restante da consulta só é válido enquanto os bytes estiverem fixos.
            var pinned = GCHandle.Alloc(bytes, GCHandleType.Pinned);
            try
            {
                IntPtr start = pinned.AddrOfPinnedObject(), tail;
                Check(sqlite3_prepare_v2(database, start, bytes.Length, out statement, out tail));
                if (statement == IntPtr.Zero || tail != IntPtr.Add(start, bytes.Length - 1)) throw Failure();
            }
            finally { pinned.Free(); }
        }

        private static void Bind(IntPtr statement, int index, object value)
        {
            if (value == null) Check(sqlite3_bind_null(statement, index));
            else if (value is int || value is long)
                Check(sqlite3_bind_int64(statement, index, Convert.ToInt64(value)));
            else if (value is string)
            {
                byte[] bytes = Utf8.GetBytes((string)value + "\0");
                Check(sqlite3_bind_text(statement, index, bytes, bytes.Length - 1, Transient));
            }
            else if (value is byte[])
            {
                var bytes = (byte[])value;
                // Mesmo com tamanho zero, um ponteiro nulo significaria SQL NULL.
                var data = bytes.Length == 0 ? new byte[1] : bytes;
                Check(sqlite3_bind_blob(statement, index, data, bytes.Length, Transient));
            }
            else throw Failure();
        }

        private static object ReadColumn(IntPtr statement, int column)
        {
            int type = sqlite3_column_type(statement, column);
            if (type == Null) return null;
            if (type == Integer) return sqlite3_column_int64(statement, column);
            if (type != Text && type != Blob) throw Failure();
            IntPtr data = type == Text ? sqlite3_column_text(statement, column) : sqlite3_column_blob(statement, column);
            var bytes = new byte[sqlite3_column_bytes(statement, column)];
            if (bytes.Length != 0) Marshal.Copy(data, bytes, 0, bytes.Length);
            if (type == Text) return Utf8.GetString(bytes);
            return bytes;
        }

        private static void Check(int result)
        {
            if (result != 0) throw Failure();
        }

        private static InvalidDataException Failure()
        {
            return new InvalidDataException("Não foi possível acessar o histórico local.");
        }

        public void Dispose()
        {
            lock (database) database.Dispose();
        }

        private sealed class Connection : SafeHandleZeroOrMinusOneIsInvalid
        {
            private Connection() : base(true) { }
            protected override bool ReleaseHandle() { return sqlite3_close_v2(handle) == 0; }
        }

        private const string Library = "winsqlite3.dll";

        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport(Library, ExactSpelling = true)]
        private static extern int sqlite3_open_v2(byte[] path, out Connection connection, int flags, IntPtr vfs);

        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport(Library, ExactSpelling = true)]
        private static extern int sqlite3_close_v2(IntPtr connection);

        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport(Library, ExactSpelling = true)]
        private static extern int sqlite3_busy_timeout(Connection connection, int milliseconds);

        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport(Library, ExactSpelling = true)]
        private static extern int sqlite3_prepare_v2(Connection connection, IntPtr sql, int bytes,
            out IntPtr statement, out IntPtr tail);

        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport(Library, ExactSpelling = true)]
        private static extern int sqlite3_finalize(IntPtr statement);

        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport(Library, ExactSpelling = true)]
        private static extern int sqlite3_bind_parameter_count(IntPtr statement);

        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport(Library, ExactSpelling = true)]
        private static extern int sqlite3_bind_int64(IntPtr statement, int index, long value);

        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport(Library, ExactSpelling = true)]
        private static extern int sqlite3_bind_null(IntPtr statement, int index);

        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport(Library, ExactSpelling = true)]
        private static extern int sqlite3_bind_text(IntPtr statement, int index, byte[] text, int bytes, IntPtr destructor);

        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport(Library, ExactSpelling = true)]
        private static extern int sqlite3_bind_blob(IntPtr statement, int index, byte[] data, int bytes, IntPtr destructor);

        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport(Library, ExactSpelling = true)]
        private static extern int sqlite3_step(IntPtr statement);

        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport(Library, ExactSpelling = true)]
        private static extern int sqlite3_column_count(IntPtr statement);

        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport(Library, ExactSpelling = true)]
        private static extern int sqlite3_column_type(IntPtr statement, int column);

        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport(Library, ExactSpelling = true)]
        private static extern long sqlite3_column_int64(IntPtr statement, int column);

        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport(Library, ExactSpelling = true)]
        private static extern IntPtr sqlite3_column_text(IntPtr statement, int column);

        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport(Library, ExactSpelling = true)]
        private static extern IntPtr sqlite3_column_blob(IntPtr statement, int column);

        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport(Library, ExactSpelling = true)]
        private static extern int sqlite3_column_bytes(IntPtr statement, int column);
    }
}

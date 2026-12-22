using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;

namespace DevShield
{
    // A proteção é aplicada antes do SQLite. Nem o diário de transações recebe texto dos projetos.
    internal static class HistoryCodec
    {
        internal const int BatchSize = 1024;
        private const int MaxBlock = 6 * 1024 * 1024;
        private static readonly byte[] Scope = Encoding.UTF8.GetBytes("APIBrasil Dev Shield · Histórico v1");

        public static byte[] ProtectFolder(string folder)
        {
            return ProtectedData.Protect(Encoding.UTF8.GetBytes(folder), Scope, DataProtectionScope.CurrentUser);
        }

        public static string Folder(byte[] bytes)
        {
            if (bytes.Length > 65536) throw new InvalidDataException();
            return Encoding.UTF8.GetString(ProtectedData.Unprotect(bytes, Scope, DataProtectionScope.CurrentUser));
        }

        public static byte[] Encode(ActivityEntry[] items, int start)
        {
            using (var output = new MemoryStream())
            {
                using (var stream = new DeflateStream(output, CompressionLevel.Fastest, true))
                // Agrupar as pequenas escritas de campos antes de chamar o compressor.
                using (var writer = new BinaryWriter(new BufferedStream(stream)))
                {
                    int count = Math.Min(BatchSize, items.Length - start);
                    writer.Write(count);
                    for (int i = start; i < start + count; i++)
                    {
                        var entry = items[i];
                        writer.Write(entry.Time.ToBinary());
                        writer.Write(entry.Kind);
                        writer.Write(entry.Path);
                        writer.Write(entry.Detail);
                    }
                }
                return ProtectedData.Protect(output.ToArray(), Scope, DataProtectionScope.CurrentUser);
            }
        }

        public static void Decode(byte[] bytes, List<ActivityEntry> destination)
        {
            if (bytes.Length > MaxBlock) throw new InvalidDataException();
            var clear = ProtectedData.Unprotect(bytes, Scope, DataProtectionScope.CurrentUser);
            using (var stream = new DeflateStream(new MemoryStream(clear), CompressionMode.Decompress))
            using (var reader = new BinaryReader(new BufferedStream(stream)))
            {
                int count = reader.ReadInt32();
                if (count < 1 || count > BatchSize) throw new InvalidDataException();
                for (int i = 0; i < count; i++)
                {
                    var time = DateTime.FromBinary(reader.ReadInt64());
                    destination.Add(new ActivityEntry(time, reader.ReadString(), reader.ReadString(), reader.ReadString()));
                }
            }
        }
    }
}

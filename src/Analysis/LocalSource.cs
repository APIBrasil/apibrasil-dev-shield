using System;
using System.IO;
using System.Security;

namespace DevShield
{
    // As fontes externas à pasta também precisam de validação antes da primeira leitura.
    internal static class LocalSource
    {
        public static FileStream Open(string path, bool allowReplacement = false)
        {
            if (String.IsNullOrWhiteSpace(path) || path.Length < 4 || path[1] != ':' || path[2] != '\\' ||
                path.IndexOf(':', 2) != -1 || Path.GetFullPath(path) != path ||
                Path.GetFileName(path).StartsWith(".env", StringComparison.OrdinalIgnoreCase) ||
                !FolderIndex.IsLocal(Path.GetDirectoryName(path)) ||
                (File.GetAttributes(path) & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != 0)
                throw new InvalidDataException();
            var share = allowReplacement ? FileShare.Read | FileShare.Delete : FileShare.Read;
            var stream = new FileStream(path, FileMode.Open, FileAccess.Read, share);
            if (FolderIndex.MatchesPath(stream.SafeFileHandle, path)) return stream;
            stream.Dispose();
            throw new InvalidDataException();
        }

        public static bool Unavailable(Exception error)
        {
            return error is InvalidDataException || error is IOException || error is UnauthorizedAccessException ||
                error is SecurityException || error is ArgumentException || error is NotSupportedException;
        }
    }
}

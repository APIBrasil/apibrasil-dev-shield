using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;

namespace DevShield
{
    internal sealed class AlertLocation
    {
        internal delegate int OpenFolder(IntPtr item, uint count, IntPtr children, uint flags);
        internal OpenFolder Open = SHOpenFolderAndSelectItems;

        // Um identificador completo e zero filhos pedem ao Shell a seleção do item na pasta pai.
        // Não construir uma linha de comando nem abrir o arquivo pela associação da extensão.
        internal bool Select(string path)
        {
            IntPtr item = ILCreateFromPathW(path);
            if (item == IntPtr.Zero) return false;
            try
            {
                var actual = new StringBuilder(MaxPath);
                return SHGetPathFromIDListW(item, actual) &&
                    path.Equals(actual.ToString(), StringComparison.OrdinalIgnoreCase) &&
                    Open(item, 0, IntPtr.Zero, 0) >= 0;
            }
            finally { Marshal.FreeCoTaskMem(item); }
        }

        [DllImport("shell32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern IntPtr ILCreateFromPathW(string path);

        [DllImport("shell32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern bool SHGetPathFromIDListW(IntPtr item, StringBuilder path);

        [DllImport("shell32.dll", ExactSpelling = true)]
        private static extern int SHOpenFolderAndSelectItems(IntPtr item, uint count, IntPtr children, uint flags);

        private const int MaxPath = 260;
        private const string ExtensionPrefix = @"%USERPROFILE%\.vscode\extensions\";
        private static readonly Regex Device = FileScan.Pattern(
            @"\A(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[0-9¹²³]) *(?:\.|\z)");

        internal static string Resolve(string root, Alert alert, string extensions = null)
        {
            if (alert == null || String.IsNullOrWhiteSpace(root)) return null;
            string relative = alert.RelativePath;
            if (String.IsNullOrWhiteSpace(relative) || relative.Length >= MaxPath || relative == "Dev Shield") return null;
            // O índice externo só registra manifestos. Não expandir variáveis vindas do projeto ou do histórico.
            if (relative.StartsWith(ExtensionPrefix, StringComparison.OrdinalIgnoreCase))
            {
                if (alert.Issue.Area != Protection.Extensions) return null;
                relative = relative.Substring(ExtensionPrefix.Length);
                string[] parts = relative.Split('\\', '/');
                if (parts.Length != 2 || parts[1] != "package.json") return null;
                root = extensions ?? ExtensionIndex.DirectoryPath;
            }
            try
            {
                string[] parts = relative.Split('\\', '/');
                foreach (string name in parts)
                    if (name.Length == 0 || name.TrimEnd('.', ' ') != name ||
                        name.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0 || Device.IsMatch(name)) return null;
                if (!FolderIndex.IsLocal(root)) return null;
                string path = Path.GetFullPath(root);
                if (!path.TrimEnd('\\').Equals(root.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase)) return null;
                for (int i = 0; i < parts.Length; i++)
                {
                    path = Path.Combine(path, parts[i]);
                    if (path.Length >= MaxPath) return null;
                    // Mesmo para .env, bastam os atributos. Não atravessar uma junção para consultar o próximo nome.
                    var attributes = File.GetAttributes(path);
                    if ((attributes & FileAttributes.ReparsePoint) != 0 ||
                        attributes.HasFlag(FileAttributes.Directory) != (i < parts.Length - 1)) return null;
                }
                return path;
            }
            catch (Exception error)
            {
                if (!LocalSource.Unavailable(error)) throw;
                return null;
            }
        }
    }
}

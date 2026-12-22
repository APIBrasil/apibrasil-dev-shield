using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace DevShield
{
    internal sealed class WindowsPackage
    {
        private const int ErrorInsufficientBuffer = 122;
        internal static readonly WindowsPackage Current = new WindowsPackage(DetectIdentity());
        internal readonly bool HasIdentity;

        internal WindowsPackage(bool hasIdentity)
        {
            HasIdentity = hasIdentity;
        }

        internal string CommandPath
        {
            get
            {
                if (!HasIdentity) return Application.ExecutablePath;
                // O Windows preserva o alias quando a pasta versionada do MSIX muda.
                string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData,
                    Environment.SpecialFolderOption.DoNotVerify);
                return Path.Combine(local, @"Microsoft\WindowsApps\APIBrasilDevShield.exe");
            }
        }

        private static bool DetectIdentity()
        {
            try
            {
                // Consultar o tamanho basta para saber se o processo tem identidade de pacote.
                uint length = 0;
                return GetCurrentPackageFullName(ref length, IntPtr.Zero) == ErrorInsufficientBuffer;
            }
            catch (EntryPointNotFoundException)
            {
                // A API de identidade não existe antes do Windows 8.
                return false;
            }
        }

        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern int GetCurrentPackageFullName(ref uint length, IntPtr name);
    }
}

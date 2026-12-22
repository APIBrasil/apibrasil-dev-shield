using System;
using System.Windows.Forms;
using Microsoft.Win32;

namespace DevShield
{
    internal static class Startup
    {
        private const string Path = @"Software\Microsoft\Windows\CurrentVersion\Run";
        private const string Name = "APIBrasilDevShield";
        private static string Command { get { return "\"" + Application.ExecutablePath + "\" --tray"; } }

        public static bool Enabled()
        {
            if (WindowsPackage.Current.HasIdentity) return false;
            using (var key = Registry.CurrentUser.OpenSubKey(Path))
                return key != null && String.Equals(key.GetValue(Name) as string, Command,
                                                     StringComparison.OrdinalIgnoreCase);
        }

        public static void Update(bool enabled)
        {
            if (WindowsPackage.Current.HasIdentity || enabled == Enabled()) return;
            using (var key = Registry.CurrentUser.CreateSubKey(Path))
            {
                if (enabled) key.SetValue(Name, Command, RegistryValueKind.String);
                else key.DeleteValue(Name, false);
            }
        }
    }
}

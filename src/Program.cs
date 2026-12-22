using System;
using System.IO;
using System.Reflection;
using System.Runtime.Versioning;
using System.Threading;
using System.Windows.Forms;

[assembly: AssemblyTitle("APIBrasil Dev Shield")]
[assembly: AssemblyProduct("APIBrasil Dev Shield")]
[assembly: AssemblyCompany("APIBrasil")]
[assembly: AssemblyVersion("0.1.0.0")]
[assembly: AssemblyFileVersion("0.1.0.0")]
[assembly: TargetFramework(".NETFramework,Version=v4.8")]

namespace DevShield
{
    internal static class Program
    {
        [STAThread]
        private static void Main(string[] args)
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            bool owner;
            using (var signal = new EventWaitHandle(false, EventResetMode.AutoReset,
                @"Local\APIBrasil.DevShield.0.1.Show", out owner))
            {
                if (!owner) { signal.Set(); return; }
                string home = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                                           "APIBrasil", "DevShieldData");
                using (var app = new ShieldContext(new SettingsStore(home), true))
                {
                    app.Start(Array.IndexOf(args, "--tray") >= 0, signal);
                    Application.Run(app);
                }
            }
        }
    }
}

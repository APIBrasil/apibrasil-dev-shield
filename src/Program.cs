using System;
using System.IO;
using System.Reflection;
using System.Runtime.Versioning;
using System.Threading;
using System.Windows.Forms;

[assembly: AssemblyTitle("APIBrasil Dev Shield")]
[assembly: AssemblyProduct("APIBrasil Dev Shield")]
[assembly: AssemblyCompany("APIBrasil")]
[assembly: TargetFramework(".NETFramework,Version=v4.8")]

namespace DevShield
{
    internal static class Program
    {
        [STAThread]
        private static int Main(string[] args)
        {
            string home = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                                       "APIBrasil", "DevShieldData");
            var store = new SettingsStore(home);
            if (args.Length == 2 && args[0] == "--apply-update") return UpdateRunner.Apply(home, args[1]);
            string updateId = null;
            if (args.Length == 2 && args[0] == "--finish-update")
            {
                updateId = args[1];
                args = new string[0];
            }
            if (args.Length != 0 && args[0] != "--tray")
            {
                if (args[0] == "--check" && args.Length == 2) return Preflight.Run(args[1], store);
                if (args[0] == "--check-staged" && args.Length == 1) return StagedChanges.Check(Console.OpenStandardInput());
                return 2;
            }
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            bool owner;
            using (var signal = new EventWaitHandle(false, EventResetMode.AutoReset,
                @"Local\APIBrasil.DevShield.0.1.Show", out owner))
            {
                if (!owner) { signal.Set(); return 0; }
                using (var app = new ShieldContext(store, true))
                {
                    app.Start(Array.IndexOf(args, "--tray") >= 0, signal);
                    if (updateId != null) UpdateRunner.Confirm(home, updateId);
                    if (!WindowsPackage.Current.HasIdentity) ThreadPool.QueueUserWorkItem(delegate { UpdateRunner.Prune(home); });
                    Application.Run(app);
                }
            }
            return 0;
        }
    }
}

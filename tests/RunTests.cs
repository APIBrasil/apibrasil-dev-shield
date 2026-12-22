using System;
using System.Linq;
using System.Reflection;

namespace DevShield
{
    internal static class RunTests
    {
        [STAThread]
        private static int Main(string[] args)
        {
            try
            {
                if (args.Length == 2 && args[0] == "--verify-update")
                {
                    UpdateTests.VerifyRelease(args[1]);
                    Console.WriteLine("Assinatura da atualização, versão do EXE e hashes do EXE e do MSI conferidos.");
                    return 0;
                }
                if (Array.IndexOf(args, "--tray-smoke") >= 0)
                {
                    DesktopTests.CheckTray();
                    Console.WriteLine("Bandeja, reabertura e encerramento verificados.");
                    return 0;
                }
                if (Array.IndexOf(args, "--osv-public-example") >= 0)
                {
                    var sample = new Package("PyPI", "jinja2", "2.4.1");
                    var response = new OsvClient().Query(new[] {sample}, System.Threading.CancellationToken.None);
                    Check.True(response[sample.Key].Length > 0, "Exemplo público sem resposta do OSV");
                    Console.WriteLine("OSV respondeu ao exemplo público.");
                    return 0;
                }
                if (Array.IndexOf(args, "--public-cve") >= 0)
                {
                    CveTests.PublicExample();
                    return 0;
                }
                if (Array.IndexOf(args, "--public-url-lists") >= 0)
                {
                    SourceTests.CheckPublicDownloads();
                    return 0;
                }
                if (Array.IndexOf(args, "--public-package-lists") >= 0)
                {
                    SourceTests.CheckPublicDownloads(true);
                    return 0;
                }
                var tests = Assembly.GetExecutingAssembly().GetTypes()
                    .Where(t => t.Name.EndsWith("Tests") && t != typeof(RunTests))
                    .OrderBy(t => t.Name).ToArray();
                Check.True(tests.Length > 0, "Nenhuma suíte disponível.");
                foreach (var type in tests)
                {
                    var before = Check.Count;
                    type.GetMethod("Run").Invoke(null, null);
                    Console.WriteLine("OK  {0} ({1})", type.Name, Check.Count - before);
                }
                Console.WriteLine("OK  {0} verificações", Check.Count - 1);
                return 0;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine(ex.GetBaseException());
                return 1;
            }
        }
    }
}

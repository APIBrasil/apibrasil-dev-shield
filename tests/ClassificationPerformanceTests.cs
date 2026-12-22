using System;

namespace DevShield
{
    internal static class ClassificationPerformanceTests
    {
        public static void Run()
        {
            PreservesRuleOrder();
            LimitsPathCopies();
        }

        private static void PreservesRuleOrder()
        {
            Expect(@"D:\App\NODE_MODULES/lib\PACKAGE.JSON", null, FileAnalyzer.Kind.Manifest);
            Expect(@"vendor\Acme/lib\COMPOSER.JSON", null, FileAnalyzer.Kind.Unsupported, true);
            Expect(@"dist/tools\pkg.DIST-INFO/METADATA", null, FileAnalyzer.Kind.Metadata);
            Expect(@".VENV/lib\SITE-PACKAGES/demo.START", null, FileAnalyzer.Kind.Startup);
            Expect(@"D:\app\Requirements/DEV.TXT", null, FileAnalyzer.Kind.Requirements);
            Expect(@"D:\app\Requirements//PROD.TXT", null, FileAnalyzer.Kind.Requirements);
            Expect(@"D:\app\vendor-old\src\client.TS", Protection.Credentials);
            Expect(@"settings\config.local.JSONC", Protection.Credentials);
            Expect(@"src\.NPMRC", Protection.Credentials);
            Expect(@".Git\HOOKS/pre-PUSH", Protection.Git);
            Expect(@".githooks\post-commit", Protection.Git);
            Expect(@".github\WORKFLOWS/compose.YML", Protection.Git);
            Expect(@".VSCODE-insiders\extensions/demo\PACKAGE.JSON", Protection.Extensions, FileAnalyzer.Kind.Manifest);
            Expect(@".cursor\RULES/set\notes.MDC", Protection.Agents);
            Expect(@".claude/hooks\script.min.JS", Protection.Agents);
            Expect(@"src\Dockerfile.dev.js", Protection.Docker);
            Expect(@"build\api.DOCKERFILE", Protection.Docker);
            foreach (string path in new[] { @".Git\hooks/Package.JSON", @"src\.GIT/objects\go.sum",
                @".husky\sub/script.js", @".githooks\script.py", @"NODE_modules\pkg/AGENTS.md",
                @".vscode-insiders/extensions\pkg/main.ts", @"dist/foo.php", @"src\.ENV-requirements.txt",
                @"vendor\pkg\.git/package.json", ".dockerfile", "C:AGENTS.md" })
                Check.True(!FileAnalyzer.Supports(path), "Manter fora da leitura " + path);
        }

        private static void Expect(string path, Protection? workspace, FileAnalyzer.Kind type = FileAnalyzer.Kind.Unsupported,
            bool package = false)
        {
            var input = new FileAnalyzer.Classification(path);
            Check.True(input.Supported && input.Workspace == workspace && input.Type == type && input.PackageFormat == package,
                "Preservar as regras aplicáveis a " + path);
        }

        private static void LimitsPathCopies()
        {
            const int batches = 150;
            string root = @"D:\Projetos\" + new string('a', 96) + @"\";
            string[] files = { @"node_modules\@acme\widget\lib.js", @"vendor\lib\client.php", @"assets\icon.png",
                @"src\app.TS", @".cache\logs\client.log", @".vscode-insiders\extensions\demo\main.js",
                @"docs\readme.txt", @"lib\site-packages\demo.start" };
            var paths = new string[batches * files.Length];
            for (int i = 0; i < paths.Length; i++)
            {
                paths[i] = root + i + @"\" + files[i % files.Length];
                if (i < files.Length) FileAnalyzer.Supports(paths[i]);
            }
            long start = GC.GetAllocatedBytesForCurrentThread();
            int supported = 0;
            foreach (string path in paths)
                if (FileAnalyzer.Supports(path)) supported++;
            long bytes = GC.GetAllocatedBytesForCurrentThread() - start;
            Check.Equal(batches * 2, supported, "Indexar o fonte e a inicialização do Python em cada lote");
            Check.True(bytes < paths.Length * 192L,
                "Evitar cópias do caminho inteiro na classificação. Bytes por entrada " + bytes / paths.Length);
        }
    }
}

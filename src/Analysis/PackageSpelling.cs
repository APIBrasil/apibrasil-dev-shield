using System;
using System.Collections.Generic;
using System.Text.RegularExpressions;

namespace DevShield
{
    // A referência é local e pequena. Semelhança de grafia, por si só, não prova abuso.
    internal static class PackageSpelling
    {
        private static readonly Dictionary<string, string[]> Reference = new Dictionary<string, string[]> {
            { "npm", new[] { "express", "lodash", "react", "axios", "typescript", "eslint", "webpack",
                "prettier", "dotenv", "mongoose", "moment", "jquery", "nodemon", "socket.io", "tailwindcss" } },
            { "PyPI", new[] { "requests", "numpy", "pandas", "django", "flask", "pillow", "urllib3",
                "setuptools", "beautifulsoup4", "tensorflow", "fastapi", "pytest", "pydantic", "cryptography" } },
            { "Packagist", new[] { "laravel/framework", "symfony/console", "guzzlehttp/guzzle",
                "monolog/monolog", "phpunit/phpunit", "vlucas/phpdotenv" } },
            { "NuGet", new[] { "newtonsoft.json", "entityframework", "serilog", "automapper" } },
            { "crates.io", new[] { "serde", "tokio", "reqwest", "serde_json", "anyhow" } },
            { "Go", new[] { "golang.org/x/crypto", "github.com/gin-gonic/gin", "github.com/stretchr/testify" } }
        };
        private static readonly Regex SafeName = FileScan.Pattern(@"\A[a-z0-9][a-z0-9._-]*(?:/[a-z0-9][a-z0-9._-]*)*\z");

        public static void Check(FileScan scan, string ecosystem, string name)
        {
            string[] candidates;
            if (String.IsNullOrEmpty(name) || name.Length < 5 || name.Length > 64 ||
                !Reference.TryGetValue(ecosystem, out candidates) || !SafeName.IsMatch(name)) return;
            string lower = name.ToLowerInvariant();
            if (Array.IndexOf(candidates, lower) >= 0) return;
            foreach (string candidate in candidates)
            {
                if (!IsSimilar(lower, candidate)) continue;
                string label = ecosystem + "/" + name;
                foreach (var finding in scan.Report.Findings)
                    if (finding.Area == Protection.Typos && finding.Package == label) return;
                scan.Report.Findings.Add(new Finding("Revisar", "Nome de pacote parecido",
                    "O nome lembra “" + candidate + "”. Confira a grafia e o mantenedor antes de instalar.",
                    label, Protection.Typos));
                return;
            }
        }

        private static bool IsSimilar(string name, string reference)
        {
            if (Math.Abs(name.Length - reference.Length) > 1) return false;
            string longer = name.Length > reference.Length ? name : reference;
            string shorter = name.Length > reference.Length ? reference : name;
            int i = 0;
            while (i < shorter.Length && shorter[i] == longer[i]) i++;
            // Evita marcar extensões pelo simples acréscimo de uma letra no fim.
            if (i == shorter.Length) return longer.Length > i && longer[i] == longer[i - 1];
            if (longer.Length != shorter.Length)
                return i > 0 && String.CompareOrdinal(longer, i + 1, shorter, i, shorter.Length - i) == 0;
            int remaining = shorter.Length - i - 1;
            if (String.CompareOrdinal(shorter, i + 1, longer, i + 1, remaining) == 0)
                return shorter[i] != '/' && longer[i] != '/';
            return remaining > 0 && shorter[i] == longer[i + 1] && shorter[i + 1] == longer[i] &&
                String.CompareOrdinal(shorter, i + 2, longer, i + 2, remaining - 1) == 0;
        }
    }
}

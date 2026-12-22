using System;
using System.Collections.Generic;

namespace DevShield
{
    // A FIRST define as mesmas equações de nota base no CVSS 3.0 e 3.1.
    // https://www.first.org/cvss/v3.1/specification-document · seções 6 e 7 e apêndice A
    internal static class Cvss3
    {
        private const int MaxVectorLength = 128;
        private static readonly string[] Required = { "AV", "AC", "PR", "UI", "S", "C", "I", "A" };
        private static readonly Dictionary<string,string> Allowed = new Dictionary<string,string> {
            { "AV", "NALP" }, { "AC", "LH" }, { "PR", "NLH" }, { "UI", "NR" },
            { "S", "UC" }, { "C", "HLN" }, { "I", "HLN" }, { "A", "HLN" },
            { "E", "XHFPU" }, { "RL", "XUWTO" }, { "RC", "XCRU" },
            { "CR", "XHML" }, { "IR", "XHML" }, { "AR", "XHML" },
            { "MAV", "XNALP" }, { "MAC", "XLH" }, { "MPR", "XNLH" }, { "MUI", "XNR" },
            { "MS", "XUC" }, { "MC", "XNLH" }, { "MI", "XNLH" }, { "MA", "XNLH" }
        };

        public static double? BaseScore(string vector)
        {
            if (String.IsNullOrEmpty(vector) || vector.Length > MaxVectorLength) return null;
            var parts = vector.Split('/');
            if (parts[0] != "CVSS:3.0" && parts[0] != "CVSS:3.1") return null;
            var metrics = new Dictionary<string,char>();
            for (int i = 1; i < parts.Length; i++)
            {
                string pair = parts[i];
                int separator = pair.IndexOf(':');
                if (separator < 1 || separator != pair.Length - 2) return null;
                string key = pair.Substring(0, separator);
                char value = pair[separator + 1];
                string allowed;
                if (!Allowed.TryGetValue(key, out allowed) || allowed.IndexOf(value) < 0 || metrics.ContainsKey(key))
                    return null;
                metrics.Add(key, value);
            }
            foreach (var key in Required) if (!metrics.ContainsKey(key)) return null;

            bool changed = metrics["S"] == 'C';
            double iss = 1 - (1 - Impact(metrics["C"])) * (1 - Impact(metrics["I"])) * (1 - Impact(metrics["A"]));
            double impact = changed ? 7.52 * (iss - 0.029) - 3.25 * Math.Pow(iss - 0.02, 15) : 6.42 * iss;
            if (impact <= 0) return 0;
            char av = metrics["AV"];
            double attackVector = av == 'N' ? 0.85 : av == 'A' ? 0.62 : av == 'L' ? 0.55 : 0.2;
            double complexity = metrics["AC"] == 'L' ? 0.77 : 0.44;
            double interaction = metrics["UI"] == 'N' ? 0.85 : 0.62;
            double exploitability = 8.22 * attackVector * complexity * Privileges(metrics["PR"], changed) * interaction;
            double score = (changed ? 1.08 : 1) * (impact + exploitability);
            // O arredondamento para cima não deve aumentar um décimo por imprecisão de ponto flutuante.
            int scaled = (int)Math.Round(Math.Min(score, 10) * 100000, MidpointRounding.AwayFromZero);
            return ((scaled + 9999) / 10000) / 10.0;
        }

        private static double Impact(char value)
        {
            return value == 'H' ? 0.56 : value == 'L' ? 0.22 : 0;
        }

        private static double Privileges(char value, bool changed)
        {
            if (value == 'N') return 0.85;
            if (value == 'L') return changed ? 0.68 : 0.62;
            return changed ? 0.50 : 0.27;
        }
    }
}

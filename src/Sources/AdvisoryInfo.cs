namespace DevShield
{
    // Apenas campos normalizados. O texto remoto nunca vai diretamente para o painel ou o histórico.
    internal sealed class AdvisoryInfo
    {
        public string[] Ids = new string[0];
        public string Fixed = "", Category = "", Severity = "";
        public double? Score;
        public bool Withdrawn;
    }
}

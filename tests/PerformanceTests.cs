using System;
using System.Linq;

namespace DevShield
{
    internal static class PerformanceTests
    {
        public static void Run()
        {
            EmptyReports();
            ScanCounters();
            ProgressUpdates();
            LatestFiles();
            FullLog();
        }

        internal static void ScanCounters()
        {
            var progress = new ScanProgress();
            var report = new FileReport();
            string[] paths = Enumerable.Range(1, 1000).Select(i => "src\\subpasta\\arquivo-" + i + ".js").ToArray();
            progress.Begin();
            progress.Record("package.json", report);
            var first = progress.Read();
            long start = GC.GetAllocatedBytesForCurrentThread();
            foreach (string path in paths) progress.Record(path, report);
            long bytes = GC.GetAllocatedBytesForCurrentThread() - start;
            progress.End();
            Check.True(first.Files == 1 && progress.Read().Files == 1001 && progress.Read().Manifests == 1,
                "Publicar o progresso final sem modificar a prévia anterior");
            Check.True(bytes < 256 * 1024, "Evitar um evento e um resumo provisório por arquivo lido");
        }

        internal static void EmptyReports()
        {
            const int samples = 1000;
            var reports = new FileReport[samples];
            var first = new FileReport();
            first.Findings.Add(new Finding("Alto", "Teste", "", ""));
            long start = GC.GetAllocatedBytesForCurrentThread();
            int entries = 0;
            for (int i = 0; i < samples; i++)
            {
                var report = reports[i] = new FileReport();
                entries += report.Findings.Count + report.Scripts.Count + report.Urls.Count + report.Packages.Count;
            }
            long bytes = GC.GetAllocatedBytesForCurrentThread() - start;
            Check.Equal(0, entries, "Não compartilhar entradas entre relatórios");
            Check.True(bytes < samples * 200L, "Evitar coleções vazias por arquivo no índice");
            GC.KeepAlive(reports);
        }

        internal static void ProgressUpdates()
        {
            using (var view = new Dashboard())
            {
                view.BeginFolder();
                var handle = view.Overview.Handle;
                var progress = new ScanProgressSnapshot(100, 2, 3, 4, 0, "arquivo.js");
                view.ShowProgress(progress);
                int redraws = 0;
                int width = 0;
                view.Overview.Invalidated += (s,e) => { redraws++; width = e.InvalidRect.Width; };
                view.ShowProgress(progress);
                view.Journal.Write("Leitura", "outro.js", "Arquivo analisado");
                view.ShowProgress(new ScanProgressSnapshot(100, 2, 3, 4, 1, "outro.js"));
                Check.Equal(0, redraws, "Não repintar os mesmos totais a cada consulta do timer");
                Check.Equal("outro.js", view.Activity.Latest, "Exibir atividade mesmo com totais iguais");
                view.ShowProgress(new ScanProgressSnapshot(101, 2, 3, 4, 1, "outro.js"));
                Check.True(redraws > 0 && view.Overview.Files == 101, "Repintar alterações reais");
                Check.True(width > 0 && width < view.Overview.Width, "Restringir a pintura ao indicador alterado");
            }
        }

        internal static void LatestFiles()
        {
            using (var recent = new RecentActivity())
            {
                var log = new ActivityJournal();
                for (int i = 0; i < ActivityJournal.Capacity; i++) log.Write("Leitura", "antigo.js", "");
                recent.Reset(log);
                log.Write("Leitura", "primeiro.js", "");
                log.Write("Monitor", "", "Atualizando");
                log.Write("Leitura", "segundo.js", "");
                recent.RefreshFrom(log, "");
                Check.Equal("segundo.js", recent.Latest, "Ler o fim do diário após a rotação");
                Check.True(recent.AccessibleDescription.Contains("primeiro.js") &&
                    !recent.AccessibleDescription.Contains("antigo.js"), "Não incluir outra pasta no recorte");
                log.Write("Leitura", "terceiro.js", "");
                long before = GC.GetAllocatedBytesForCurrentThread();
                recent.RefreshFrom(log, "");
                Check.True(GC.GetAllocatedBytesForCurrentThread() - before < 8192,
                    "Ler os recentes sem copiar os 2000 eventos do diário");
                log.Clear();
                recent.RefreshFrom(log, "");
                Check.Equal("", recent.Latest, "Descartar os eventos após limpar o diário");
            }
        }

        internal static void FullLog()
        {
            var log = new ActivityJournal();
            using (var panel = new LogPanel(log))
            {
                var handle = panel.Entries.Handle;
                for (int i = 0; i < ActivityJournal.Capacity; i++) log.Write("Leitura", i + ".js", "");
                panel.RefreshEntries();
                log.Write("Leitura", "seguinte.js", "");
                panel.RefreshEntries();
                log.Write("Leitura", "ultimo.js", "");
                long before = GC.GetAllocatedBytesForCurrentThread();
                panel.RefreshEntries();
                long bytes = GC.GetAllocatedBytesForCurrentThread() - before;
                var rows = panel.VisibleEntries();
                Check.True(rows.SequenceEqual(log.Read()) && rows[0].Path == "2.js",
                    "Preservar a ordem e o limite do diário ao acrescentar eventos");
                Check.True(bytes < 128 * 1024, "Não reconstruir 2000 itens por evento");
                foreach (int batch in new[] { 32, 33, ActivityJournal.Capacity + 1 })
                {
                    for (int i = 0; i < batch; i++) log.Write("Leitura", "pasta\\" + i + ".js", "");
                    panel.RefreshEntries();
                    Check.True(panel.VisibleEntries().SequenceEqual(log.Read()), "Manter a ordem após lote de " + batch);
                }
                panel.Search.Text = "1999.js";
                log.Write("Leitura", "outro\\1999.js", "");
                panel.RefreshEntries();
                Check.Equal(2, panel.VisibleEntries().Length, "Aplicar o filtro aos eventos novos e aos anteriores");
                panel.Search.Clear();
                Check.True(panel.VisibleEntries().SequenceEqual(log.Read()), "Restaurar todo o recorte ao sair do filtro");
            }
        }
    }
}

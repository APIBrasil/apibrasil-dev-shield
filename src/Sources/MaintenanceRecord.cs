using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using JsonMap = System.Collections.Generic.Dictionary<string, object>;

namespace DevShield
{
    // O cache retém apenas sinais da publicação. Mensagens, e-mails e URLs do registro não saem do leitor.
    internal sealed class MaintenanceRecord
    {
        public long Published;
        public string[] Maintainers = new string[0];
        public bool Replaced;
        public bool Unpublished;
        public List<string> Deprecated = new List<string>();
        public List<string> Withdrawn = new List<string>();
        private bool incompleteDates;

        public static MaintenanceRecord Read(string json, Package package, DateTime now)
        {
            var root = NodeManifest.Parse(json);
            if (root == null) throw new InvalidDataException();
            var record = new MaintenanceRecord();
            if (package.Ecosystem == "npm") record.ReadNpm(root, package);
            else record.ReadPyPI(root, package);
            // A versão sem data pode ser a mais recente. A retirada e a descontinuação continuam verificáveis.
            if (record.incompleteDates || record.Published > now.Ticks) record.Published = 0;
            return record;
        }

        private void ReadNpm(JsonMap root, Package package)
        {
            if (Text(root, "name") != package.Name) throw new InvalidDataException();
            var releases = PackageFormats.Field(root, "versions") as JsonMap;
            var time = PackageFormats.Field(root, "time") as JsonMap;
            var removal = PackageFormats.Field(time, "unpublished") as JsonMap;
            if (removal != null)
            {
                var versions = PackageFormats.Field(removal, "versions") as object[];
                if (versions != null)
                    Withdrawn.AddRange(versions.OfType<string>().Where(v => NodeManifest.Resolve(package.Name, v) != null));
                Unpublished = (releases == null || releases.Count == 0) &&
                    NodeManifest.PublishedAt(Text(removal, "time")) != DateTime.MinValue;
            }
            if (releases == null && !Unpublished) throw new InvalidDataException();
            if (releases != null)
                foreach (var pair in releases)
                {
                    var release = pair.Value as JsonMap;
                    if (release == null) throw new InvalidDataException();
                    if (NodeManifest.IsDeprecated(release)) Deprecated.Add(pair.Key);
                    Include(Text(time, pair.Key));
                }
            var owners = PackageFormats.Field(root, "maintainers") as object[];
            if (owners == null || owners.Length > 256) return;
            var names = new HashSet<string>();
            foreach (var item in owners)
            {
                string name = Text(item as JsonMap, "name");
                // Uma lista parcial nunca sustenta uma conclusão sobre troca de todos os mantenedores.
                if (String.IsNullOrWhiteSpace(name) || name.Length > 214 || name.Any(Char.IsControl)) return;
                names.Add(FileAnalyzer.Fingerprint(name.Trim().ToLowerInvariant()));
            }
            Maintainers = names.ToArray();
        }

        private void ReadPyPI(JsonMap root, Package package)
        {
            var info = PackageFormats.Field(root, "info") as JsonMap;
            var project = PythonPackages.Resolve(Text(info, "name"), package.Version);
            if (project == null || project.Name != package.Name) throw new InvalidDataException();
            var releases = PackageFormats.Field(root, "releases") as JsonMap;
            if (releases == null)
            {
                // Sem o histórico, o registro só afirma o estado da versão identificada por info.
                string version = Text(info, "version");
                if (PythonPackages.Resolve(package.Name, version) == null) throw new InvalidDataException();
                if (true.Equals(PackageFormats.Field(info, "yanked"))) Withdrawn.Add(PythonPackages.VersionKey(version));
                return;
            }
            foreach (var pair in releases)
            {
                var files = pair.Value as object[];
                if (files == null) throw new InvalidDataException();
                if (files.Length == 0) incompleteDates = true;
                bool yanked = files.Length > 0;
                foreach (var item in files)
                {
                    var file = item as JsonMap;
                    if (file == null) throw new InvalidDataException();
                    yanked &= true.Equals(PackageFormats.Field(file, "yanked"));
                    Include(Text(file, "upload_time_iso_8601") ?? Text(file, "upload_time"));
                }
                if (yanked && PythonPackages.Resolve(package.Name, pair.Key) != null)
                    Withdrawn.Add(PythonPackages.VersionKey(pair.Key));
            }
        }

        private void Include(string timestamp)
        {
            DateTime date = NodeManifest.PublishedAt(timestamp);
            if (date == DateTime.MinValue) incompleteDates = true;
            else Published = Math.Max(Published, date.Ticks);
        }

        private static string Text(JsonMap map, string field)
        {
            return PackageFormats.Field(map, field) as string;
        }

        internal void Compare(MaintenanceRecord previous)
        {
            Replaced = previous != null && previous.Maintainers.Length > 0 && Maintainers.Length > 0 &&
                !previous.Maintainers.Intersect(Maintainers).Any();
        }
    }
}

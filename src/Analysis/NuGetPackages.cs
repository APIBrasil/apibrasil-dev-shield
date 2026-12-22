using System;
using System.IO;
using System.Text.RegularExpressions;
using System.Xml;
using JsonMap = System.Collections.Generic.Dictionary<string, object>;

namespace DevShield
{
    internal static class NuGetPackages
    {
        private static readonly Regex Name = FileScan.Pattern(@"\A[a-z0-9_]+(?:[.-][a-z0-9_]+)*\z");

        internal static Package Resolve(string name, string version)
        {
            return !String.IsNullOrEmpty(name) && name.Length <= 100 && Name.IsMatch(name) &&
                PackageFormats.IsRelease(version) ? new Package("NuGet", name, version) : null;
        }

        public static void ReadLock(string path, string text, FileScan scan)
        {
            var root = PackageFormats.Object(text, scan);
            var frameworks = PackageFormats.Field(root, "dependencies") as JsonMap;
            if (frameworks == null) { scan.Report.Warning = PackageFormats.Invalid; return; }
            foreach (var framework in frameworks.Values)
            {
                var entries = framework as JsonMap;
                if (entries == null) { scan.Report.Warning = PackageFormats.Invalid; continue; }
                foreach (var pair in entries)
                {
                    var package = pair.Value as JsonMap;
                    if (package == null) { scan.Report.Warning = PackageFormats.Invalid; continue; }
                    if (String.Equals(PackageFormats.Field(package, "type") as string, "Project", StringComparison.OrdinalIgnoreCase))
                        continue;
                    scan.Add(Resolve(pair.Key, PackageFormats.Field(package, "resolved") as string));
                }
            }
        }

        public static void ReadConfig(string path, string text, FileScan scan)
        {
            var settings = new XmlReaderSettings {
                DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersInDocument = 8 * 1024 * 1024
            };
            try
            {
                using (var xml = XmlReader.Create(new StringReader(text), settings))
                {
                    if (xml.MoveToContent() != XmlNodeType.Element || xml.Name != "packages")
                    {
                        scan.Report.Warning = PackageFormats.Invalid;
                        return;
                    }
                    while (xml.Read())
                        if (xml.NodeType == XmlNodeType.Element && xml.Depth == 1 && xml.Name == "package")
                            scan.Add(Resolve(xml.GetAttribute("id"), xml.GetAttribute("version")));
                }
            }
            catch (XmlException) { scan.Report.Warning = PackageFormats.Invalid; }
        }
    }
}

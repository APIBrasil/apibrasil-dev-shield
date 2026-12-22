using System;
using System.Text.RegularExpressions;

namespace DevShield
{
    internal static class PackageLink
    {
        // Nunca abrir um endereço lido do manifesto ou declarado no campo resolved.
        internal static string For(string label)
        {
            if (String.IsNullOrEmpty(label) || label.Length > 530) return null;
            int slash = label.IndexOf('/');
            bool explicitRegistry = slash > 0 && label[0] != '@';
            string registry = explicitRegistry ? label.Substring(0, slash) : "npm";
            string id = explicitRegistry ? label.Substring(slash + 1) : label;
            int split = id.LastIndexOf('@');
            bool versioned = split > 0;
            // Os scripts npm podem trazer o rótulo nome@versão sem prefixo.
            if (!explicitRegistry && !versioned) return null;
            string name = versioned ? id.Substring(0, split) : id;
            string version = versioned ? id.Substring(split + 1) : null;
            try
            {
                var package = Validate(registry, name, version);
                if (package == null || (versioned && package.Version != version)) return null;
                return Address(registry, package.Name, versioned ? Uri.EscapeDataString(package.Version) : "");
            }
            catch (RegexMatchTimeoutException) { return null; }
        }

        private static Package Validate(string registry, string name, string version)
        {
            // Para alertas de grafia sem versão, validar o nome com o mesmo analisador do manifesto.
            string release = version ?? "1.0.0";
            switch (registry)
            {
                case "npm": return NodeManifest.Resolve(name, release);
                case "PyPI": return PythonPackages.Resolve(name, release);
                case "Packagist": return ComposerPackages.Resolve(name, release);
                case "NuGet": return NuGetPackages.Resolve(name, release);
                case "Go": return GoPackages.Resolve(name, "v" + release);
                case "crates.io":
                    return TomlPackages.CrateName.IsMatch(name) && PackageFormats.IsRelease(release)
                        ? new Package(registry, name, release) : null;
                default: return null;
            }
        }

        private static string Address(string registry, string name, string version)
        {
            bool release = version.Length > 0;
            switch (registry)
            {
                case "npm": return "https://www.npmjs.com/package/" + name + (release ? "/v/" + version : "");
                case "PyPI": return "https://pypi.org/project/" + name + "/" + (release ? version + "/" : "");
                case "Packagist": return "https://packagist.org/packages/" + name + (release ? "#" + version : "");
                case "NuGet": return "https://www.nuget.org/packages/" + name + (release ? "/" + version : "");
                case "Go": return "https://pkg.go.dev/" + name + (release ? "@v" + version : "");
                case "crates.io": return "https://crates.io/crates/" + name + (release ? "/" + version : "");
                default: return null;
            }
        }
    }
}

using System;
using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Text;
using System.Text.RegularExpressions;

namespace DevShield
{
    // A confiança fica limitada ao certificado da release, sem instalar uma raiz na máquina.
    internal sealed class UpdateManifest
    {
        private const string Certificate = "42DD3DAFF4F45D58D6692E5B38D952AA7B46CE1469F1D2200248DCAECA92ABCC";
        internal const int MaxBytes = 64 * 1024;
        private const string Sha256Oid = "2.16.840.1.101.3.4.2.1";
        internal readonly Version Version;
        private readonly string exe, msi;

        private UpdateManifest(string[] lines)
        {
            Version = ParseVersion(lines[1]);
            exe = lines[2];
            msi = lines[3];
        }

        internal static Version ParseVersion(string value)
        {
            Version version;
            if (!System.Version.TryParse(value, out version) || version.Build < 0 || version.Revision >= 0 ||
                version.Major > 255 || version.Minor > 255 || version.Build > 65535 || version.ToString() != value)
                throw new InvalidDataException();
            return version;
        }

        internal static UpdateManifest Read(byte[] signed, string expected = Certificate)
        {
            if (signed.Length > MaxBytes) throw new InvalidDataException();
            var cms = new SignedCms();
            cms.Decode(signed);
            if (cms.SignerInfos.Count != 1) throw new InvalidDataException();
            var signer = cms.SignerInfos[0];
            var cert = signer.Certificate;
            if (cert == null || Hash(cert.RawData) != expected || signer.DigestAlgorithm.Value != Sha256Oid ||
                DateTime.Now < cert.NotBefore || DateTime.Now >= cert.NotAfter)
                throw new InvalidDataException();
            signer.CheckSignature(true);
            string text = Encoding.ASCII.GetString(cms.ContentInfo.Content);
            if (!Regex.IsMatch(text, @"\ADevShield-v1\n[0-9.]{5,13}\n[A-F0-9]{64}\n[A-F0-9]{64}\n\z"))
                throw new InvalidDataException();
            return new UpdateManifest(text.Split('\n'));
        }

        internal void Validate(byte[] file, bool installer)
        {
            if (Hash(file) != (installer ? msi : exe)) throw new InvalidDataException();
        }

        internal static string Hash(byte[] data)
        {
            using (var sha = SHA256.Create()) return BitConverter.ToString(sha.ComputeHash(data)).Replace("-", "");
        }
    }
}

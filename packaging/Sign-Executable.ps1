#requires -Version 7.2
param([switch]$UpdateManifest)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$exe = Join-Path $PSScriptRoot '..\dist\DevShield.exe'
if (!$env:DEVSHIELD_SIGNING_PFX -or !$env:DEVSHIELD_SIGNING_PASSWORD) {
    throw 'Faltam os Secrets de assinatura. A release foi interrompida.'
}

# O PFX é aberto somente neste processo. Não gravar cópias da chave no workspace do runner.
$certificate = $null
$bytes = $null
try {
    $bytes = [Convert]::FromBase64String($env:DEVSHIELD_SIGNING_PFX)
    $certificate = [Security.Cryptography.X509Certificates.X509Certificate2]::new($bytes, $env:DEVSHIELD_SIGNING_PASSWORD)
    if (!$certificate.HasPrivateKey -or (Get-Date) -lt $certificate.NotBefore -or (Get-Date) -ge $certificate.NotAfter) {
        throw 'Certificado de assinatura fora da validade ou sem chave privada.'
    }
    if ($UpdateManifest) {
        # O MSI incorpora o EXE já assinado. Vincular os dois arquivos finais à mesma versão.
        $version = [Reflection.AssemblyName]::GetAssemblyName($exe).Version.ToString(3)
        $dist = Split-Path -Parent $exe
        $msi = Join-Path $dist "APIBrasil-Dev-Shield-$version.msi"
        $exeHash = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash
        $msiHash = (Get-FileHash -LiteralPath $msi -Algorithm SHA256).Hash
        $data = [Text.Encoding]::ASCII.GetBytes("DevShield-v1`n$version`n$exeHash`n$msiHash`n")
        $cms = [Security.Cryptography.Pkcs.SignedCms]::new([Security.Cryptography.Pkcs.ContentInfo]::new($data))
        $signer = [Security.Cryptography.Pkcs.CmsSigner]::new($certificate)
        $signer.DigestAlgorithm = [Security.Cryptography.Oid]::new('2.16.840.1.101.3.4.2.1')
        $signer.IncludeOption = [Security.Cryptography.X509Certificates.X509IncludeOption]::EndCertOnly
        $cms.ComputeSignature($signer)
        [IO.File]::WriteAllBytes((Join-Path $dist 'DevShield-update.p7m'), $cms.Encode())
    } else {
        Set-AuthenticodeSignature -LiteralPath $exe -Certificate $certificate -HashAlgorithm SHA256 -IncludeChain Signer | Out-Null
    }
} finally {
    $env:DEVSHIELD_SIGNING_PFX = $null
    $env:DEVSHIELD_SIGNING_PASSWORD = $null
    if ($bytes) { [Array]::Clear($bytes, 0, $bytes.Length) }
    if ($certificate) { $certificate.Dispose() }
}

#requires -Version 7.2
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
    Set-AuthenticodeSignature -LiteralPath $exe -Certificate $certificate -HashAlgorithm SHA256 -IncludeChain Signer | Out-Null
} finally {
    $env:DEVSHIELD_SIGNING_PFX = $null
    $env:DEVSHIELD_SIGNING_PASSWORD = $null
    if ($bytes) { [Array]::Clear($bytes, 0, $bytes.Length) }
    if ($certificate) { $certificate.Dispose() }
}

#requires -Version 7.2
# O certificado da release é autoassinado. Verificar a identidade sem instalar uma raiz de confiança.
param([string]$Path = (Join-Path $PSScriptRoot '..\dist\DevShield.exe'))
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$expected = '42DD3DAFF4F45D58D6692E5B38D952AA7B46CE1469F1D2200248DCAECA92ABCC'
$signature = Get-AuthenticodeSignature -LiteralPath $Path
if ($signature.SignatureType -ne 'Authenticode' -or !$signature.SignerCertificate -or
    $signature.SignerCertificate.GetCertHashString('SHA256') -ne $expected) {
    throw 'O executável precisa da assinatura do certificado de release do APIBrasil Dev Shield.'
}

# Get-AuthenticodeSignature agrupa CERT_E_UNTRUSTEDROOT com outros erros em UnknownError.
$untrustedRoot = [ComponentModel.Win32Exception]::new([int]0x800B0109).Message
if ($signature.Status -ne 'Valid' -and
    !($signature.Status -eq 'UnknownError' -and $signature.StatusMessage -eq $untrustedRoot)) {
    throw "Falha na assinatura do executável. $($signature.StatusMessage)"
}
Write-Output "Assinatura Authenticode conferida. SHA-256 do certificado: $expected"

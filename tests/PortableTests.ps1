#requires -Version 5.1
# O ZIP deve abrir sem instalador e distribuir os mesmos arquivos validados no MSI.
param([version]$ExpectedVersion)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$root = Split-Path -Parent $PSScriptRoot
if (!$ExpectedVersion) { $ExpectedVersion = [version](Get-Content -LiteralPath (Join-Path $root 'VERSION') -Raw).Trim() }
$package = Join-Path $root "dist\APIBrasil-Dev-Shield-$ExpectedVersion-portable.zip"
$expected = @{
    'DevShield.exe' = Join-Path $root 'dist\DevShield.exe'
    'LICENSE' = Join-Path $root 'LICENSE'
    'README.md' = Join-Path $root 'docs\guia\README.md'
}

if (!(Test-Path -LiteralPath $package -PathType Leaf)) { throw "ZIP portátil ausente em $package." }
Add-Type -AssemblyName System.IO.Compression.FileSystem
$archive = [IO.Compression.ZipFile]::OpenRead($package)
try {
    if ($archive.Entries.Count -ne $expected.Count) { throw 'O ZIP deve conter apenas o executável, a licença e o guia.' }
    foreach ($name in $expected.Keys) {
        $entry = $archive.GetEntry($name)
        if (!$entry -or !$entry.Length) { throw "Arquivo ausente ou vazio no ZIP: $name." }
        $stream = $entry.Open()
        try {
            if ((Get-FileHash -InputStream $stream).Hash -ne (Get-FileHash -LiteralPath $expected[$name]).Hash) {
                throw "Conteúdo divergente no ZIP: $name."
            }
        } finally {
            $stream.Dispose()
        }
    }
} finally {
    $archive.Dispose()
}
Write-Output 'ZIP portátil verificado. Executável, licença e guia conferidos.'

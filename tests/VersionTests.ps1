#requires -Version 5.1
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'packaging\Version.ps1')

$existing = @('APIBrasil-Dev-Shield-0.4.10.msi', 'APIBrasil-Dev-Shield-0.4.9.msi', 'outro-1.0.0.msi')
if ((Get-ShieldVersion '0.4.0' @()) -ne [version]'0.4.1') { throw 'Avance a versão mesmo em uma pasta vazia.' }
if ((Get-ShieldVersion '0.4.0' $existing) -ne [version]'0.4.11') { throw 'Preserve os pacotes existentes em ordem numérica.' }
if ((Get-ShieldVersion '0.4.12' $existing) -ne [version]'0.4.13') { throw 'Respeite a última versão registrada.' }
if ((Get-ShieldVersion '0.4.1' @() -SkipMsi) -ne [version]'0.4.1') { throw 'Compilar sem gerar o MSI não consome uma versão.' }
Write-Output 'OK  VersionTests (4)'

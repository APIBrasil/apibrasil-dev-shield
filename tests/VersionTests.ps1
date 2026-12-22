#requires -Version 5.1
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'packaging\Version.ps1')

$existing = @('APIBrasil-Dev-Shield-0.4.10.msi', 'APIBrasil-Dev-Shield-0.4.9.msi', 'outro-1.0.0.msi')
if ((Get-ShieldVersion '0.4.0' @()) -ne [version]'0.4.1') { throw 'Avance a versão mesmo em uma pasta vazia.' }
if ((Get-ShieldVersion '0.4.0' $existing) -ne [version]'0.4.11') { throw 'Preserve os pacotes existentes em ordem numérica.' }
if ((Get-ShieldVersion '0.4.12' $existing) -ne [version]'0.4.13') { throw 'Respeite a última versão registrada.' }
if ((Get-ShieldVersion '0.4.1' @() -SkipMsi) -ne [version]'0.4.1') { throw 'Compilar sem gerar o MSI não consome uma versão.' }

# Um runner limpo não tem os MSI das publicações anteriores.
$tags = @('v0.4.10', 'v0.4.9', 'v0.4.12-rc.1', 'outro-v1.0.0')
if ((Get-ShieldVersion '0.4.4' @() -ReleaseTags $tags) -ne [version]'0.4.11') { throw 'Avance a maior tag estável em ordem numérica.' }
if ((Get-ShieldVersion '0.5.0' @() -ReleaseTags $tags) -ne [version]'0.5.1') { throw 'Uma tag antiga não pode reduzir a versão do projeto.' }
if ((Get-ShieldVersion '0.4.4' @() -ReleaseTags @()) -ne [version]'0.4.5') { throw 'A primeira publicação deve avançar VERSION.' }
Write-Output 'OK  VersionTests (7)'

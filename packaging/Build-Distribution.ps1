#requires -Version 5.1
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

Push-Location (Split-Path -Parent $PSScriptRoot)
try {
    $exe = Get-Item -LiteralPath 'dist\DevShield.exe'
    $version = [Reflection.AssemblyName]::GetAssemblyName($exe.FullName).Version.ToString(3)
    & .\packaging\Build-Msi.ps1
    & .\tests\InstallerTests.ps1 -ExpectedVersion $version
    $portable = "dist\APIBrasil-Dev-Shield-$version-portable.zip"
    Compress-Archive -LiteralPath 'dist\DevShield.exe','LICENSE','docs\guia\README.md' -DestinationPath $portable -Force
    & .\tests\PortableTests.ps1 -ExpectedVersion $version
    Set-Content -LiteralPath 'VERSION' -Encoding Ascii -Value $version
} finally {
    Pop-Location
}

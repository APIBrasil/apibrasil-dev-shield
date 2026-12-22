#requires -Version 5.1
[CmdletBinding()]
param([switch]$SkipMsi, [string[]]$ReleaseTags = @())
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Invoke-ShieldTool([string]$Executable, [string[]]$Arguments) {
    & $Executable @Arguments
    if ($LASTEXITCODE -ne 0) { throw "Falha ($LASTEXITCODE) em $Executable" }
}

Push-Location $PSScriptRoot
try {
    $compiler = Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
    if (!(Test-Path -LiteralPath $compiler)) {
        $compiler = Join-Path $env:SystemRoot 'Microsoft.NET\Framework\v4.0.30319\csc.exe'
    }
    $runtime = Get-ItemPropertyValue -LiteralPath 'HKLM:\Software\Microsoft\NET Framework Setup\NDP\v4\Full' -Name Release
    if ($runtime -lt 528040) { throw 'Instale o .NET Framework 4.8 ou superior.' }
    New-Item -ItemType Directory -Path 'dist','obj' -Force | Out-Null
    . .\packaging\Version.ps1
    & .\tests\VersionTests.ps1
    $lastRelease = (Get-Content -LiteralPath 'VERSION' -Raw).Trim()
    $packages = @(Get-ChildItem -LiteralPath 'dist' -Filter 'APIBrasil-Dev-Shield-*.msi' -File -Name)
    $version = Get-ShieldVersion $lastRelease $packages -SkipMsi:$SkipMsi -ReleaseTags $ReleaseTags
    Write-Output "Compilando APIBrasil Dev Shield $version"
    Set-Content -LiteralPath 'obj\Version.cs' -Encoding Ascii -Value @(
        ('[assembly: System.Reflection.AssemblyVersion("{0}.0")]' -f $version)
        ('[assembly: System.Reflection.AssemblyFileVersion("{0}.0")]' -f $version)
    )
    $flags = @('/nologo','/warn:4','/warnaserror+','/codepage:65001','/optimize+','/platform:anycpu')
    Invoke-ShieldTool $compiler ($flags + @('/out:obj\GenerateIcon.exe','packaging\GenerateIcon.cs'))
    Invoke-ShieldTool '.\obj\GenerateIcon.exe' @('assets\mapa.png','obj\DevShield.ico')
    $shared = $flags + @('/r:System.Web.Extensions.dll','/r:System.Net.Http.dll','/r:System.Security.dll',
        '/win32icon:obj\DevShield.ico','/resource:assets\apibrasil.png,DevShield.apibrasil.png')
    Invoke-ShieldTool $compiler ($shared + @('/target:exe','/main:DevShield.RunTests',
        '/out:obj\Tests.exe','/recurse:src\*.cs','/recurse:tests\*.cs','obj\Version.cs'))
    Invoke-ShieldTool '.\obj\Tests.exe' @()
    Invoke-ShieldTool $compiler ($shared + @('/target:winexe','/out:dist\DevShield.exe','/recurse:src\*.cs','obj\Version.cs'))
    if (!$SkipMsi) {
        & .\packaging\Build-Msi.ps1
        & .\tests\InstallerTests.ps1 -ExpectedVersion $version
        $portable = "dist\APIBrasil-Dev-Shield-$version-portable.zip"
        Compress-Archive -LiteralPath 'dist\DevShield.exe','LICENSE','docs\guia\README.md' -DestinationPath $portable -Force
        & .\tests\PortableTests.ps1 -ExpectedVersion $version
        Set-Content -LiteralPath 'VERSION' -Encoding Ascii -Value $version.ToString()
    }
} finally {
    Pop-Location
}

#requires -Version 5.1
[CmdletBinding()]
param([switch]$SkipMsi)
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
    $flags = @('/nologo','/warn:4','/warnaserror+','/codepage:65001','/optimize+','/platform:anycpu')
    Invoke-ShieldTool $compiler ($flags + @('/out:obj\GenerateIcon.exe','packaging\GenerateIcon.cs','src\Desktop\Theme.cs'))
    Invoke-ShieldTool '.\obj\GenerateIcon.exe' @('obj\DevShield.ico')
    $shared = $flags + @('/r:System.Web.Extensions.dll','/r:System.Net.Http.dll','/r:System.Security.dll',
        '/win32icon:obj\DevShield.ico')
    Invoke-ShieldTool $compiler ($shared + @('/target:exe','/main:DevShield.RunTests',
        '/out:obj\Tests.exe','/recurse:src\*.cs','/recurse:tests\*.cs'))
    Invoke-ShieldTool '.\obj\Tests.exe' @()
    Invoke-ShieldTool $compiler ($shared + @('/target:winexe','/out:dist\DevShield.exe','/recurse:src\*.cs'))
    if (!$SkipMsi) {
        & .\packaging\Build-Msi.ps1
        & .\tests\InstallerTests.ps1
    }
} finally {
    Pop-Location
}

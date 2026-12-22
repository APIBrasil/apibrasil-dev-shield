#requires -Version 5.1
param([string]$MakeAppx, [switch]$TestPackage)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Get-StoreIdentity {
    $test = [ordered]@{
        STORE_IDENTITY_NAME = 'DevShield.PackageTest'
        STORE_PUBLISHER = 'CN=DevShield Package Test'
        STORE_PUBLISHER_DISPLAY_NAME = 'DevShield Package Test'
        STORE_DISPLAY_NAME = 'Dev Shield (teste)'
    }
    if ($TestPackage) { return $test }

    $identity = @{}
    foreach ($field in $test.Keys) {
        $value = [Environment]::GetEnvironmentVariable($field)
        $guidance = "Preencha $field com o valor exato do Partner Center."
        if ([string]::IsNullOrWhiteSpace($value) -or $value -ne $value.Trim() -or
            $value -match '\p{Cc}' -or $value -eq $test[$field]) { throw $guidance }
        switch ($field) {
            'STORE_IDENTITY_NAME' {
                # Nomes de dispositivo e prefixos reservados pelo Windows também são inválidos no MSIX.
                if ($value -cnotmatch '^[A-Za-z0-9.-]{3,50}$' -or $value.EndsWith('.') -or
                    $value -match '^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\.|$)' -or
                    $value -match '(^|\.)xn--') { throw $guidance }
            }
            'STORE_PUBLISHER' {
                if ($value -cnotmatch '^CN=\S' -or $value.Length -gt 8192) { throw $guidance }
                try { [void][Security.Cryptography.X509Certificates.X500DistinguishedName]::new($value) }
                catch { throw $guidance }
            }
            default {
                if ($value.Length -gt 256 -or $value -match '^ms-resource:') { throw $guidance }
            }
        }
        $identity[$field] = $value
    }
    return $identity
}

function Find-MakeAppx {
    $bin = Join-Path ([Environment]::GetFolderPath('ProgramFilesX86')) 'Windows Kits\10\bin'
    $versions = Get-ChildItem -LiteralPath $bin -Directory -ErrorAction SilentlyContinue |
        Where-Object Name -Match '^10\.0\.\d+\.\d+$' | Sort-Object { [version]$_.Name } -Descending
    foreach ($sdk in $versions) {
        $tool = Join-Path $sdk.FullName 'x64\makeappx.exe'
        if (Test-Path -LiteralPath $tool -PathType Leaf) { return $tool }
    }
}

function New-StoreLogo($Image, [int]$Size, [string]$Path) {
    $scale = $Size / [Math]::Max($Image.Width, $Image.Height)
    $width = [int]($Image.Width * $scale)
    $height = [int]($Image.Height * $scale)
    $bitmap = [Drawing.Bitmap]::new($Size, $Size)
    try {
        $graphics = [Drawing.Graphics]::FromImage($bitmap)
        try {
            $graphics.InterpolationMode = [Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
            $graphics.PixelOffsetMode = [Drawing.Drawing2D.PixelOffsetMode]::HighQuality
            $graphics.DrawImage($Image, [int](($Size - $width) / 2), [int](($Size - $height) / 2), $width, $height)
        } finally {
            $graphics.Dispose()
        }
        $bitmap.Save($Path, [Drawing.Imaging.ImageFormat]::Png)
    } finally {
        $bitmap.Dispose()
    }
}

function New-StoreManifest([string]$Path) {
    $manifest = [xml]::new()
    $manifest.Load((Join-Path $PSScriptRoot 'AppxManifest.xml'))
    $package = $manifest.Package
    $package.Identity.Name = $identity.STORE_IDENTITY_NAME
    $package.Identity.Publisher = $identity.STORE_PUBLISHER
    $package.Identity.Version = $version.ToString()
    $package.Properties.PublisherDisplayName = $identity.STORE_PUBLISHER_DISPLAY_NAME
    $package.Properties.DisplayName = $identity.STORE_DISPLAY_NAME
    $app = $package.Applications.Application
    $app.VisualElements.DisplayName = $identity.STORE_DISPLAY_NAME
    $startup = $app.Extensions.Extension | Where-Object Category -CEQ 'windows.startupTask'
    $startup.StartupTask.DisplayName = $identity.STORE_DISPLAY_NAME
    $manifest.Save($Path)
}

$identity = Get-StoreIdentity
if (!$MakeAppx) { $MakeAppx = Find-MakeAppx }
if (!$MakeAppx -or !(Test-Path -LiteralPath $MakeAppx -PathType Leaf)) {
    throw 'Instale o Windows SDK ou informe o caminho de makeappx.exe com -MakeAppx.'
}
$root = Split-Path -Parent $PSScriptRoot
$exe = Get-Item -LiteralPath (Join-Path $root 'dist\DevShield.exe')
$assembly = [Reflection.AssemblyName]::GetAssemblyName($exe.FullName).Version
if ($assembly.Revision -ne 0 -or $assembly.Major -ge 65535 -or $assembly.ToString() -ne $exe.VersionInfo.FileVersion) {
    throw 'Compile o DevShield.exe com versões de arquivo e assembly iguais e compatíveis com a Store.'
}
# A Store exige o primeiro campo positivo e reserva o quarto para as próprias revisões.
$version = [version]::new(($assembly.Major + 1), $assembly.Minor, $assembly.Build, 0)
$work = New-Item -ItemType Directory -Path (Join-Path $root 'obj\Store') -Force
$staging = New-Item -ItemType Directory -Path $work.FullName -Name ('build-' + [guid]::NewGuid().ToString('N'))
try {
    $payload = Join-Path $staging.FullName 'payload'
    $assets = New-Item -ItemType Directory -Path (Join-Path $payload 'Assets') -Force
    Copy-Item -LiteralPath $exe.FullName,(Join-Path $root 'LICENSE'),(Join-Path $root 'docs\guia\README.md') -Destination $payload
    New-StoreManifest (Join-Path $payload 'AppxManifest.xml')
    Add-Type -AssemblyName System.Drawing
    $image = [Drawing.Image]::FromFile((Join-Path $root 'assets\mapa.png'))
    try {
        New-StoreLogo $image 44 (Join-Path $assets.FullName 'Square44x44Logo.png')
        New-StoreLogo $image 150 (Join-Path $assets.FullName 'Square150x150Logo.png')
        New-StoreLogo $image 50 (Join-Path $assets.FullName 'StoreLogo.png')
    } finally {
        $image.Dispose()
    }

    $package = Join-Path $staging.FullName 'DevShield.msix'
    & $MakeAppx pack /d $payload /p $package
    if ($LASTEXITCODE -ne 0) { throw 'Falha ao gerar o MSIX. Confira o manifesto e os dados do Partner Center.' }
    & (Join-Path $root 'tests\StoreTests.ps1') -Path $package -TestPackage:$TestPackage
    if ($TestPackage) {
        $destination = Join-Path $work.FullName "APIBrasil-Dev-Shield-$version-test.msix"
    } else {
        $store = New-Item -ItemType Directory -Path (Join-Path $root 'dist\Store') -Force
        $destination = Join-Path $store.FullName "APIBrasil-Dev-Shield-$version.msix"
    }
    [IO.File]::Copy($package, $destination, $true)
    Write-Output "MSIX gerado em $destination"
} finally {
    if ($staging.Parent.FullName -eq $work.FullName -and $staging.Name -match '^build-[a-f0-9]{32}$') {
        Remove-Item -LiteralPath $staging.FullName -Recurse -Force
    }
}

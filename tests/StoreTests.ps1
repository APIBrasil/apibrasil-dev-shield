#requires -Version 5.1
# Abre o MSIX sem instalar. A Store deve receber o mesmo executável, uma tarefa opcional e somente a identidade reservada.
param([Parameter(Mandatory)][string]$Path, [switch]$TestPackage)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$root = Split-Path -Parent $PSScriptRoot
$files = @{
    'DevShield.exe' = Join-Path $root 'dist\DevShield.exe'
    'LICENSE' = Join-Path $root 'LICENSE'
    'README.md' = Join-Path $root 'docs\guia\README.md'
}
$logos = @{
    'Assets/Square44x44Logo.png' = 44
    'Assets/Square150x150Logo.png' = 150
    'Assets/StoreLogo.png' = 50
}

function Assert-Store([bool]$Condition, [string]$Failure) {
    if (!$Condition) { throw $Failure }
}

function Test-StoreManifest([xml]$Manifest) {
    $package = $Manifest.Package
    $identity = $package.Identity
    $app = $package.Applications.Application
    $visual = $app.VisualElements
    $version = [version](Get-Item -LiteralPath $files['DevShield.exe']).VersionInfo.FileVersion
    $expected = [version]::new(($version.Major + 1), $version.Minor, $version.Build, 0)
    Assert-Store ($identity.Version -ceq $expected.ToString() -and $identity.ProcessorArchitecture -ceq 'neutral') 'Versão ou arquitetura incorreta no MSIX.'
    if ($TestPackage) {
        $name = 'DevShield.PackageTest'
        $publisher = 'CN=DevShield Package Test'
        $publisherDisplayName = 'DevShield Package Test'
        $displayName = 'Dev Shield (teste)'
    } else {
        $name = $env:STORE_IDENTITY_NAME
        $publisher = $env:STORE_PUBLISHER
        $publisherDisplayName = $env:STORE_PUBLISHER_DISPLAY_NAME
        $displayName = $env:STORE_DISPLAY_NAME
        Assert-Store ($name -ne 'DevShield.PackageTest' -and $publisher -ne 'CN=DevShield Package Test') 'Identidade de teste em pacote da Store.'
    }
    Assert-Store ($identity.Name -ceq $name -and $identity.Publisher -ceq $publisher -and
        $package.Properties.PublisherDisplayName -ceq $publisherDisplayName) 'A identidade do MSIX diverge da configuração.'
    Assert-Store ($package.Properties.DisplayName -ceq $displayName -and $visual.DisplayName -ceq $displayName) 'Nome de exibição incorreto no MSIX.'
    $target = $package.Dependencies.TargetDeviceFamily
    Assert-Store ($target.Name -ceq 'Windows.Desktop' -and $target.MinVersion -ceq '10.0.19041.0' -and
        $package.Resources.Resource.Language -ceq 'pt-BR') 'Plataforma ou idioma incorreto no MSIX.'
    Assert-Store ($package.Properties.Logo -ceq 'Assets\StoreLogo.png' -and
        $visual.Square44x44Logo -ceq 'Assets\Square44x44Logo.png' -and
        $visual.Square150x150Logo -ceq 'Assets\Square150x150Logo.png') 'Ícones não vinculados ao aplicativo.'
    Assert-Store ($package.Capabilities.ChildNodes.Count -eq 1 -and $package.Capabilities.Capability.Name -ceq 'runFullTrust' -and
        $package.Applications.ChildNodes.Count -eq 1 -and $app.Id -ceq 'APIBrasilDevShield') 'Aplicativo ou permissões inesperados no MSIX.'
    $extensions = $app.Extensions.Extension
    Assert-Store ($extensions.Count -eq 2) 'O MSIX deve registrar apenas o alias e a inicialização opcional.'
    foreach ($entry in @($app) + $extensions) {
        Assert-Store ($entry.Executable -ceq 'DevShield.exe' -and $entry.EntryPoint -ceq 'Windows.FullTrustApplication') 'Ponto de entrada inválido no MSIX.'
    }
    $alias = $extensions | Where-Object Category -CEQ 'windows.appExecutionAlias'
    Assert-Store ($alias.NamespaceURI -ceq 'http://schemas.microsoft.com/appx/manifest/uap/windows10/5' -and
        $alias.AppExecutionAlias.ChildNodes.Count -eq 1 -and
        $alias.AppExecutionAlias.ExecutionAlias.Alias -ceq 'APIBrasilDevShield.exe') 'Alias incorreto para a linha de comando.'
    $startup = $extensions | Where-Object Category -CEQ 'windows.startupTask'
    Assert-Store ($startup.NamespaceURI -ceq 'http://schemas.microsoft.com/appx/manifest/desktop/windows10' -and
        $startup.StartupTask.TaskId -ceq 'APIBrasilDevShield' -and $startup.StartupTask.Enabled -ceq 'false' -and
        $startup.StartupTask.DisplayName -ceq $displayName -and
        $startup.GetAttribute('Parameters', 'http://schemas.microsoft.com/appx/manifest/uap/windows10/10') -ceq '--tray') 'A inicialização na bandeja deve vir desativada.'
}

Assert-Store (Test-Path -LiteralPath $Path -PathType Leaf) "MSIX ausente em $Path."
Add-Type -AssemblyName System.IO.Compression.FileSystem
Add-Type -AssemblyName System.Drawing
$archive = [IO.Compression.ZipFile]::OpenRead((Get-Item -LiteralPath $Path).FullName)
try {
    $entries = @('AppxManifest.xml', 'AppxBlockMap.xml', '[Content_Types].xml') + $files.Keys + $logos.Keys
    Assert-Store ($archive.Entries.Count -eq $entries.Count) 'Entradas extras ou ausentes no MSIX.'
    foreach ($name in $entries) {
        $entry = $archive.GetEntry($name)
        Assert-Store ($entry -and $entry.Length -gt 0) "Entrada ausente ou vazia no MSIX: $name."
        $stream = $entry.Open()
        try {
            if ($files.ContainsKey($name)) {
                Assert-Store ((Get-FileHash -InputStream $stream).Hash -eq (Get-FileHash -LiteralPath $files[$name]).Hash) "Conteúdo divergente no MSIX: $name."
            } elseif ($logos.ContainsKey($name)) {
                $image = [Drawing.Image]::FromStream($stream)
                try {
                    Assert-Store ($image.RawFormat.Guid -eq [Drawing.Imaging.ImageFormat]::Png.Guid -and
                        $image.Width -eq $logos[$name] -and $image.Height -eq $logos[$name]) "Ícone inválido no MSIX: $name."
                } finally {
                    $image.Dispose()
                }
            } elseif ($name -eq 'AppxManifest.xml') {
                $manifest = [xml]::new()
                $manifest.XmlResolver = $null
                $manifest.Load($stream)
                Test-StoreManifest $manifest
            }
        } finally {
            $stream.Dispose()
        }
    }
} finally {
    $archive.Dispose()
}
Write-Output 'MSIX verificado. Identidade, versão, extensões, ícones e arquivos conferidos.'

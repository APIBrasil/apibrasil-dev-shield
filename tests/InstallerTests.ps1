#requires -Version 5.1
# O teste abre o banco somente para leitura. Nenhuma ação do MSI é executada.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$root = Split-Path -Parent $PSScriptRoot
$dist = Join-Path $root 'dist'
$package = Join-Path $dist 'APIBrasil-Dev-Shield-0.1.0.msi'

function Assert-Installer([bool]$Condition, [string]$Failure) {
    if (-not $Condition) { throw $Failure }
}

function Read-MsiTable([string]$Table, [string[]]$Columns) {
    $view = $database.OpenView(('SELECT * FROM `{0}`' -f $Table))
    try {
        [void]$view.Execute()
        while ($record = $view.Fetch()) {
            $row = @{}
            for ($index = 0; $index -lt $Columns.Length; $index++) {
                $row[$Columns[$index]] = $record.StringData($index + 1)
            }
            [pscustomobject]$row
            [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($record)
        }
    } finally {
        [void]$view.Close()
        [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($view)
    }
}

function Test-UserInstall {
    $properties = @{}
    foreach ($row in Read-MsiTable Property Property,Value) {
        $properties[$row.Property] = $row.Value
    }
    Assert-Installer ($properties.ProductName -ceq 'APIBrasil Dev Shield' -and $properties.ProductVersion -eq '0.1.0') 'Produto ou versão incorreta.'
    Assert-Installer ([guid]$properties.ProductCode -ne [guid]::Empty) 'Produto sem identificador para remoção.'
    foreach ($property in 'ALLUSERS', 'ARPSYSTEMCOMPONENT', 'ARPNOREMOVE') {
        Assert-Installer (-not $properties.ContainsKey($property)) "Propriedade incompatível com a instalação por usuário ou remoção em Aplicativos: $property"
    }

    $summary = $database.SummaryInformation(0)
    Assert-Installer (($summary.Property(15) -band 10) -eq 10) 'O MSI deve conter o gabinete e dispensar elevação.'
    Assert-Installer ([guid]$summary.Property(9) -ne [guid]::Empty) 'Falta o código do pacote.'

    [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($summary)
    $paths = @{}
    foreach ($row in Read-MsiTable Directory Id,Parent,Name) {
        $paths[$row.Id] = $row
    }
    $component = @(Read-MsiTable Component Id,Guid,Directory,Attributes,Condition,KeyPath)
    Assert-Installer ($component.Count -eq 1 -and !([int]$component[0].Attributes -band 16)) 'Deve existir um componente removível.'
    $app = $component[0]
    Assert-Installer ($app.Attributes -eq '4') 'ICE38 e ICE43 exigem um KeyPath do Registro para o aplicativo e seu atalho.'
    $folder = $paths[$app.Directory]
    $vendor = $paths[$folder.Parent]
    Assert-Installer ($vendor.Parent -ceq 'LocalAppDataFolder' -and $vendor.Name.Split('|')[-1] -ceq 'APIBrasil' -and $folder.Name.Split('|')[-1] -ceq 'DevShield') 'Destino fora de LocalAppData\APIBrasil\DevShield.'
    Assert-Installer ($paths.ProgramMenuFolder.Parent -eq 'TARGETDIR') 'O menu Iniciar deve ser do usuário.'
    $feature = Read-MsiTable Feature Id,Parent,Title,Description,Display,Level
    $link = Read-MsiTable FeatureComponents Feature,Component
    Assert-Installer ($feature.Level -eq '1' -and $link.Feature -ceq $feature.Id -and $link.Component -ceq $app.Id) 'O componente precisa estar selecionado na instalação padrão.'

    $shortcuts = @(Read-MsiTable Shortcut Id,Directory,Name,Component,Target,Arguments)
    Assert-Installer ($shortcuts.Count -eq 1 -and $shortcuts[0].Directory -eq 'ProgramMenuFolder' -and $shortcuts[0].Name.Split('|')[-1] -ceq 'APIBrasil Dev Shield') 'Atalho ausente ou fora do menu Iniciar.'
    Assert-Installer ($shortcuts[0].Target -ceq '[#DevShieldExe]' -and $shortcuts[0].Component -ceq $app.Id -and !$shortcuts[0].Arguments) 'O atalho deve abrir somente o executável do produto.'
    return $app
}

function Test-RegistryScope($App, $Conditions) {
    $markerKey = 'Software\APIBrasil\DevShield'
    $runKey = 'Software\Microsoft\Windows\CurrentVersion\Run'
    $registry = @(Read-MsiTable Registry Id,Root,Key,Name,Value,Component)
    $marker = @($registry | Where-Object Id -CEQ $App.KeyPath)
    Assert-Installer ($marker.Count -eq 1 -and $marker[0].Key -ceq $markerKey) 'O KeyPath deve apontar para o marcador do Dev Shield.'
    foreach ($row in $registry) {
        Assert-Installer ($row.Component -ceq $App.Id -and $row.Root -eq '1' -and $row.Name -ceq 'APIBrasilDevShield') 'O MSI só deve gerenciar o valor APIBrasilDevShield em HKCU.'
        Assert-Installer ($row.Value -ceq 'Installed') 'A instalação só pode gravar o marcador de presença.'
    }

    $other = @($registry | Where-Object Id -CNE $App.KeyPath)
    Assert-Installer ($other.Count -eq 1 -and $other[0].Key -ceq '[StartupCleanupPath]') 'A segunda entrada deve depender da propriedade privada de remoção.'
    $default = @(Read-MsiTable Property Id,Value | Where-Object Id -CEQ 'StartupCleanupPath')
    Assert-Installer ($default.Count -eq 1 -and $default[0].Value -ceq $markerKey) 'Na instalação e no reparo, as duas entradas devem limitar-se ao mesmo marcador fora de Run.'

    $setters = @(Read-MsiTable CustomAction Action,Type,Source,Target)
    Assert-Installer ($setters.Count -eq 1 -and $setters[0].Type -eq '51' -and $setters[0].Source -ceq 'StartupCleanupPath' -and
        $setters[0].Target -ceq $runKey) 'Só é permitido definir o caminho privado de remoção por ação de tipo 51.'
    $removing = '(?{0}=3) AND (${0}=2)' -f $App.Id
    Assert-Installer ($Conditions[$setters[0].Action] -ceq $removing -and $Conditions.RemoveRegistryValues -ceq $removing) 'Run só pode ser selecionado durante a transição de instalado para ausente.'
    $writing = '(${0}=3) AND (StartupCleanupPath="{1}")' -f $App.Id,$markerKey
    Assert-Installer ($Conditions.WriteRegistryValues -ceq $writing) 'A gravação deve exigir instalação local e limitar-se à chave privada do aplicativo.'
    $ui = (Read-MsiTable InstallUISequence Action,Condition,Sequence).Action
    foreach ($action in $setters[0].Action,'RemoveRegistryValues','WriteRegistryValues') {
        Assert-Installer ($ui -notcontains $action) "Ação de registro indevida na sequência de interface: $action"
    }
}

function Test-UninstallScope($App) {
    $tables = (Read-MsiTable _Tables Name).Name
    foreach ($table in 'RemoveFile','MoveFile','RemoveRegistry') {
        Assert-Installer ($tables -notcontains $table) "A tabela $table pode atingir arquivos ou dados externos."
    }

    $actions = @{}
    $conditions = @{}
    foreach ($row in Read-MsiTable InstallExecuteSequence Action,Condition,Sequence) {
        if ($row.Action -notin 'SelectStartupForRemoval','RemoveRegistryValues','WriteRegistryValues') {
            Assert-Installer (!$row.Condition) "A ação $($row.Action) pode ser ignorada."
        }
        $conditions[$row.Action] = $row.Condition
        $actions[$row.Action] = [int]$row.Sequence
    }
    $previous = 0
    foreach ($action in 'CostInitialize','FileCost','CostFinalize','InstallValidate','InstallInitialize',
        'ProcessComponents','UnpublishFeatures','SelectStartupForRemoval','RemoveRegistryValues','RemoveShortcuts','RemoveFiles',
        'InstallFiles','CreateShortcuts','WriteRegistryValues','RegisterProduct','PublishFeatures','PublishProduct','InstallFinalize') {
        Assert-Installer ($actions[$action] -gt $previous) "Ação ausente ou fora de ordem: $action"
        $previous = $actions[$action]
    }

    Test-RegistryScope $App $conditions
}

function Export-EmbeddedCabinet([string]$Path) {
    $view = $database.OpenView('SELECT `Data` FROM `_Streams` WHERE `Name` = ''payload.cab''')
    try {
        [void]$view.Execute()
        $record = $view.Fetch()
        Assert-Installer ($null -ne $record) 'Gabinete interno ausente.'
        # msiReadStreamBytes entrega um caractere por byte, inclusive para NUL.
        $stream = $record.ReadStream(1, $record.DataSize(1), 1)
        [IO.File]::WriteAllBytes($Path, [Text.Encoding]::GetEncoding(28591).GetBytes($stream))
        [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($record)
    } finally {
        [void]$view.Close()
        [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($view)
    }
}

function Test-EmbeddedFiles($App, [string]$Destination) {
    $expected = @{
        DevShieldExe = Join-Path $dist 'DevShield.exe'
        LicenseFile = Join-Path $root 'LICENSE'
        ReadmeFile = Join-Path $root 'README.md'
    }
    $media = Read-MsiTable Media Disk,LastSequence,Prompt,Cabinet
    Assert-Installer ($media.Cabinet -ceq '#payload.cab' -and $media.LastSequence -eq '3') 'Os três arquivos devem estar no gabinete interno.'
    $files = @(Read-MsiTable File Id,Component,Name,Size,Version,Language,Attributes,Sequence | Sort-Object Sequence)
    Assert-Installer ($files.Count -eq 3 -and $files.Id -ccontains 'DevShieldExe') 'O MSI deve gerenciar somente o executável, a licença e o guia.'

    $cabinet = Join-Path $Destination 'payload.cab'
    Export-EmbeddedCabinet $cabinet
    for ($index = 0; $index -lt $files.Count; $index++) {
        $file = $files[$index]
        Assert-Installer ($expected.ContainsKey($file.Id) -and $file.Component -ceq $App.Id -and [int]$file.Sequence -eq ($index + 1)) 'Arquivo extra ou fora do componente instalado.'
        $original = Get-Item -LiteralPath $expected[$file.Id]
        Assert-Installer ($file.Name.Split('|')[-1] -ceq $original.Name -and $original.Length -gt 0 -and [int]$file.Size -eq $original.Length) "Nome ou tamanho incorreto: $($file.Id)"
        & "$env:SystemRoot\System32\expand.exe" $cabinet "-F:$($file.Id)" $Destination | Out-Null
        Assert-Installer ($LASTEXITCODE -eq 0) "Falha ao extrair $($file.Id)."
        $extracted = Join-Path $Destination $file.Id
        Assert-Installer ((Get-FileHash -LiteralPath $extracted).Hash -eq (Get-FileHash -LiteralPath $original.FullName).Hash) "Conteúdo divergente: $($file.Id)"
        $expected.Remove($file.Id)
    }
}

Assert-Installer (Test-Path -LiteralPath $package -PathType Leaf) 'MSI ausente. Execute packaging/Build-Msi.ps1 antes dos testes.'
$destination = New-Item -ItemType Directory -Path $dist -Name ('verify-' + [guid]::NewGuid().ToString('N'))
$installer = New-Object -ComObject WindowsInstaller.Installer
$database = $null
try {
    $database = $installer.OpenDatabase($package, 0)
    $component = Test-UserInstall
    Test-UninstallScope $component
    Test-EmbeddedFiles $component $destination.FullName
    Write-Output 'MSI verificado em modo de leitura. Arquivos extraídos, hashes, destino, atalho e regras de remoção conferidos.'
} finally {
    if ($null -ne $database) { [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($database) }
    [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($installer)
    if ($destination.Parent.FullName -eq $dist -and $destination.Name -match '^verify-[a-f0-9]{32}$') {
        Remove-Item -LiteralPath $destination.FullName -Recurse -Force
    }
}

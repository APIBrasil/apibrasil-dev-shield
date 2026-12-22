#requires -Version 5.1
# O teste abre o banco somente para leitura. Nenhuma ação do MSI é executada.
param([version]$ExpectedVersion)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$root = Split-Path -Parent $PSScriptRoot
$dist = Join-Path $root 'dist'
$exe = Join-Path $dist 'DevShield.exe'
if (!$ExpectedVersion) { $ExpectedVersion = [version](Get-Content -LiteralPath (Join-Path $root 'VERSION') -Raw).Trim() }
$package = Join-Path $dist "APIBrasil-Dev-Shield-$ExpectedVersion.msi"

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

function Test-MajorUpgrade($Properties) {
    $tables = (Read-MsiTable _Tables Name).Name
    Assert-Installer ($tables -ccontains 'Upgrade') 'Sem a tabela Upgrade, a versão 0.1.0 permanece instalada em paralelo.'
    $rules = @(Read-MsiTable Upgrade Code,Min,Max,Language,Attributes,Remove,Property)
    Assert-Installer ($rules.Count -eq 2) 'É preciso substituir a versão anterior e detectar versões iguais ou mais recentes.'
    foreach ($rule in $rules) {
        Assert-Installer ($rule.Code -ceq $Properties.UpgradeCode -and !$rule.Language -and !$rule.Remove) 'A atualização deve abranger todo o produto e somente a família Dev Shield.'
        Assert-Installer ($rule.Property -cmatch '^[A-Z_]+$' -and !$Properties.ContainsKey($rule.Property) -and
            $Properties.SecureCustomProperties.Split(';') -ccontains $rule.Property) 'A detecção precisa chegar à execução sem valores predefinidos.'
    }
    $older = @($rules | Where-Object Attributes -EQ '0')
    Assert-Installer ($older.Count -eq 1 -and !$older[0].Min -and $older[0].Max -eq $Properties.ProductVersion) 'Remova somente versões anteriores, sem ignorar falhas.'
    # OnlyDetect (2) e VersionMinInclusive (256) impedem substituir um produto igual ou mais novo.
    $blocked = @($rules | Where-Object Attributes -EQ '258')
    Assert-Installer ($blocked.Count -eq 1 -and !$blocked[0].Max -and $blocked[0].Min -eq $Properties.ProductVersion -and
        $blocked[0].Property -cne $older[0].Property) 'A regra para versões iguais ou mais novas deve apenas detectá-las.'
    $guards = @(Read-MsiTable LaunchCondition Condition,Description)
    Assert-Installer ($guards.Count -eq 1 -and $guards[0].Condition -ceq "Installed OR NOT $($blocked[0].Property)" -and
        $guards[0].Description) 'Bloqueie instalações duplicadas sem impedir o reparo ou a remoção.'

    $ui = @{}
    foreach ($row in Read-MsiTable InstallUISequence Action,Condition,Sequence) {
        Assert-Installer (!$row.Condition) "A ação de interface $($row.Action) pode ser ignorada."
        $ui[$row.Action] = [int]$row.Sequence
    }
    Assert-Installer ($ui.FindRelatedProducts -gt 0 -and $ui.FindRelatedProducts -lt $ui.LaunchConditions -and
        $ui.LaunchConditions -lt $ui.ExecuteAction -and !$ui.ContainsKey('RemoveExistingProducts')) 'A interface deve detectar e validar o produto antes da execução.'
}

function Test-UserInstall {
    $properties = @{}
    foreach ($row in Read-MsiTable Property Property,Value) {
        $properties[$row.Property] = $row.Value
    }
    Assert-Installer ($properties.ProductName -ceq 'APIBrasil Dev Shield' -and $properties.ProductVersion -ceq $ExpectedVersion.ToString()) 'Produto ou versão incorreta.'
    Assert-Installer ([guid]$properties.ProductCode -ne [guid]::Empty) 'Produto sem identificador para remoção.'
    Assert-Installer ($properties.ProductCode -ne '{BCE08FCB-6437-45A4-A023-AF11D9C06DCB}' -and
        $properties.ProductCode -ne '{2700FFF2-4060-4827-B7BA-53AAE908A3EE}' -and
        $properties.ProductCode -ne '{1C6A2F67-6FC1-4526-AD9A-EC46FAF0334A}' -and
        $properties.ProductCode -ne '{673A3867-CF9D-44BE-8D5E-E871E22356C8}' -and
        $properties.ProductCode -ne '{B0B23DA6-C778-4AA2-A847-743B413D6599}' -and
        $properties.ProductCode -ne '{95BE6B61-5697-4782-B65B-D3ECC5F8027D}') 'O ProductCode deve mudar a cada atualização principal do MSI.'
    Assert-Installer ($properties.UpgradeCode -ceq '{ABD39C35-2C44-489C-8567-C62554F86C36}') 'O pacote precisa reconhecer a família da versão 0.1.0.'
    foreach ($property in 'ALLUSERS', 'ARPSYSTEMCOMPONENT', 'ARPNOREMOVE') {
        Assert-Installer (-not $properties.ContainsKey($property)) "Propriedade incompatível com a instalação por usuário ou remoção em Aplicativos: $property"
    }

    $summary = $database.SummaryInformation(0)
    Assert-Installer (($summary.Property(15) -band 10) -eq 10) 'O MSI deve conter o gabinete e dispensar elevação.'
    Assert-Installer ([guid]$summary.Property(9) -ne [guid]::Empty) 'Falta o código do pacote.'
    Assert-Installer ($properties.ProductLanguage -eq '1046' -and $summary.Property(7) -ceq 'Intel;1046') 'A plataforma e o idioma devem ser compatíveis com a versão 0.1.0.'

    [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($summary)
    Test-MajorUpgrade $properties
    $paths = @{}
    foreach ($row in Read-MsiTable Directory Id,Parent,Name) {
        $paths[$row.Id] = $row
    }
    $component = @(Read-MsiTable Component Id,Guid,Directory,Attributes,Condition,KeyPath)
    Assert-Installer ($component.Count -eq 1 -and !([int]$component[0].Attributes -band 16)) 'Deve existir um componente removível.'
    $app = $component[0]
    Assert-Installer ($app.Guid -ceq '{291E5C4D-E63F-46DE-8789-6CF7A38AA311}' -and !$app.Condition) 'A atualização deve manter o componente da versão 0.1.0 para preservar a preferência de inicialização.'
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
    Assert-Installer ($Conditions[$setters[0].Action] -ceq "$removing AND NOT UPGRADINGPRODUCTCODE" -and
        $Conditions.RemoveRegistryValues -ceq $removing) 'Run só pode ser selecionado na desinstalação explícita, nunca em uma atualização.'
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
    foreach ($action in 'FindRelatedProducts','LaunchConditions','CostInitialize','FileCost','CostFinalize','InstallValidate','InstallInitialize',
        'ProcessComponents','UnpublishFeatures','SelectStartupForRemoval','RemoveRegistryValues','RemoveShortcuts','RemoveFiles',
        'InstallFiles','CreateShortcuts','WriteRegistryValues','RegisterProduct','PublishFeatures','PublishProduct',
        'InstallExecute','RemoveExistingProducts','InstallFinalize') {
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
        DevShieldExe = $exe
        LicenseFile = Join-Path $root 'LICENSE'
        ReadmeFile = Join-Path $root 'docs\guia\README.md'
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
        if ($file.Id -ceq 'DevShieldExe') {
            Assert-Installer ($file.Version -eq "$ExpectedVersion.0" -and $file.Version -eq $original.VersionInfo.FileVersion -and
                $file.Version -eq [Reflection.AssemblyName]::GetAssemblyName($exe).Version.ToString()) 'A versão do executável deve coincidir com a versão do MSI.'
        }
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
    Write-Output 'MSI verificado em modo de leitura. Arquivos extraídos, hashes, destino, atalho e regras de atualização e remoção conferidos.'
} finally {
    if ($null -ne $database) { [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($database) }
    [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($installer)
    if ($destination.Parent.FullName -eq $dist -and $destination.Name -match '^verify-[a-f0-9]{32}$') {
        Remove-Item -LiteralPath $destination.FullName -Recurse -Force
    }
}

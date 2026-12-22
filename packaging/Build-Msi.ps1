#requires -Version 5.1
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$root = Split-Path -Parent $PSScriptRoot
$dist = Join-Path $root 'dist'
$exe = Join-Path $dist 'DevShield.exe'
$version = [Reflection.AssemblyName]::GetAssemblyName($exe).Version.ToString(3)
$upgradeCode = '{ABD39C35-2C44-489C-8567-C62554F86C36}'
$productName = 'APIBrasil Dev Shield'
$packageName = "APIBrasil-Dev-Shield-$version.msi"

# A ordem no gabinete deve corresponder a File.Sequence.
$payload = [ordered]@{
    DevShieldExe = Get-Item -LiteralPath $exe
    LicenseFile = Get-Item -LiteralPath (Join-Path $root 'LICENSE')
    ReadmeFile = Get-Item -LiteralPath (Join-Path $root 'docs\guia\README.md')
}

foreach ($inputFile in $payload.Values) {
    if ($inputFile -isnot [IO.FileInfo] -or !$inputFile.Length) {
        throw "Arquivo de entrada inválido ou vazio em $($inputFile.FullName)."
    }
}
if ($payload.DevShieldExe.VersionInfo.FileVersion -ne "$version.0") {
    throw "Compile o DevShield.exe na versão $version.0 antes de gerar o MSI."
}

function New-PayloadCabinet([string]$Directory) {
    # Caminhos relativos evitam que makecab interprete caracteres do diretório de origem como diretivas.
    $directives = @(
        '.OPTION EXPLICIT'
        '.Set Cabinet=ON'
        '.Set Compress=ON'
        '.Set CompressionType=MSZIP'
        '.Set CabinetNameTemplate=payload.cab'
        '.Set DiskDirectoryTemplate=.'
        '.Set MaxDiskSize=0'
        '.Set MaxCabinetSize=0'
    )
    foreach ($file in $payload.GetEnumerator()) {
        Copy-Item -LiteralPath $file.Value.FullName -Destination (Join-Path $Directory $file.Key)
        $directives += $file.Key
    }
    Push-Location -LiteralPath $Directory
    try {
        Set-Content -LiteralPath 'payload.ddf' -Value $directives -Encoding Ascii
        $output = & "$env:SystemRoot\System32\makecab.exe" /F 'payload.ddf'
        if ($LASTEXITCODE -ne 0) { throw "Falha ao criar gabinete. $output" }
    } finally {
        Pop-Location
    }
}

function Initialize-MsiDatabase {
    $schema = @(
        'CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` CHAR(0) NOT NULL LOCALIZABLE PRIMARY KEY `Property`)'
        'CREATE TABLE `Upgrade` (`UpgradeCode` CHAR(38) NOT NULL, `VersionMin` CHAR(20), `VersionMax` CHAR(20), `Language` CHAR(255), `Attributes` SHORT NOT NULL, `Remove` CHAR(255), `ActionProperty` CHAR(72) NOT NULL PRIMARY KEY `UpgradeCode`, `VersionMin`, `VersionMax`, `Language`, `Attributes`)'
        'CREATE TABLE `LaunchCondition` (`Condition` CHAR(255) NOT NULL, `Description` CHAR(255) NOT NULL LOCALIZABLE PRIMARY KEY `Condition`)'
        'CREATE TABLE `Directory` (`Directory` CHAR(72) NOT NULL, `Directory_Parent` CHAR(72), `DefaultDir` CHAR(255) NOT NULL LOCALIZABLE PRIMARY KEY `Directory`)'
        'CREATE TABLE `Component` (`Component` CHAR(72) NOT NULL, `ComponentId` CHAR(38), `Directory_` CHAR(72) NOT NULL, `Attributes` SHORT NOT NULL, `Condition` CHAR(255), `KeyPath` CHAR(72) PRIMARY KEY `Component`)'
        'CREATE TABLE `Feature` (`Feature` CHAR(38) NOT NULL, `Feature_Parent` CHAR(38), `Title` CHAR(64) LOCALIZABLE, `Description` CHAR(255) LOCALIZABLE, `Display` SHORT, `Level` SHORT NOT NULL, `Directory_` CHAR(72), `Attributes` SHORT NOT NULL PRIMARY KEY `Feature`)'
        'CREATE TABLE `FeatureComponents` (`Feature_` CHAR(38) NOT NULL, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Feature_`, `Component_`)'
        'CREATE TABLE `File` (`File` CHAR(72) NOT NULL, `Component_` CHAR(72) NOT NULL, `FileName` CHAR(255) NOT NULL LOCALIZABLE, `FileSize` LONG NOT NULL, `Version` CHAR(72), `Language` CHAR(20), `Attributes` SHORT, `Sequence` SHORT NOT NULL PRIMARY KEY `File`)'
        'CREATE TABLE `Media` (`DiskId` SHORT NOT NULL, `LastSequence` SHORT NOT NULL, `DiskPrompt` CHAR(64) LOCALIZABLE, `Cabinet` CHAR(255), `VolumeLabel` CHAR(32), `Source` CHAR(72) PRIMARY KEY `DiskId`)'
        'CREATE TABLE `Shortcut` (`Shortcut` CHAR(72) NOT NULL, `Directory_` CHAR(72) NOT NULL, `Name` CHAR(128) NOT NULL LOCALIZABLE, `Component_` CHAR(72) NOT NULL, `Target` CHAR(72) NOT NULL, `Arguments` CHAR(255), `Description` CHAR(255) LOCALIZABLE, `Hotkey` SHORT, `Icon_` CHAR(72), `IconIndex` SHORT, `ShowCmd` SHORT, `WkDir` CHAR(72) PRIMARY KEY `Shortcut`)'
        'CREATE TABLE `Registry` (`Registry` CHAR(72) NOT NULL, `Root` SHORT NOT NULL, `Key` CHAR(255) NOT NULL LOCALIZABLE, `Name` CHAR(255) LOCALIZABLE, `Value` CHAR(0) LOCALIZABLE, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Registry`)'
        'CREATE TABLE `CustomAction` (`Action` CHAR(72) NOT NULL, `Type` SHORT NOT NULL, `Source` CHAR(72), `Target` CHAR(0), `ExtendedType` LONG PRIMARY KEY `Action`)'
        'CREATE TABLE `InstallExecuteSequence` (`Action` CHAR(72) NOT NULL, `Condition` CHAR(255), `Sequence` SHORT PRIMARY KEY `Action`)'
        'CREATE TABLE `InstallUISequence` (`Action` CHAR(72) NOT NULL, `Condition` CHAR(255), `Sequence` SHORT PRIMARY KEY `Action`)'
    )
    foreach ($query in $schema) {
        $view = $database.OpenView($query)
        [void]$view.Execute()
        [void]$view.Close()
        [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($view)
    }
}

function Add-MsiRecord([string]$Table, [object[]]$Values) {
    $record = $installer.CreateRecord($Values.Length)
    for ($index = 0; $index -lt $Values.Length; $index++) {
        $value = $Values[$index]
        if ($null -eq $value) { continue }
        if ($value -is [int]) {
            $record.IntegerData($index + 1) = $value
        } elseif ($value -is [IO.FileInfo]) {
            [void]$record.SetStream($index + 1, $value.FullName)
        } else {
            $record.StringData($index + 1) = [string]$value
        }
    }
    $view = $database.OpenView(('SELECT * FROM `{0}`' -f $Table))
    try {
        [void]$view.Execute()
        [void]$view.Modify(1, $record)
    } finally {
        [void]$view.Close()
        [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($view)
        [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($record)
    }
}

function Set-PackageMetadata {
    $summary = $database.SummaryInformation(10)
    $summary.Property(1) = 1252
    $summary.Property(2) = 'Installation Database'
    $summary.Property(3) = $productName
    $summary.Property(4) = 'APIBrasil'
    $summary.Property(7) = 'Intel;1046'
    $summary.Property(9) = [guid]::NewGuid().ToString('B').ToUpperInvariant()
    $summary.Property(14) = 500
    # PID_WORDCOUNT: gabinete comprimido (2) e instalação sem elevação (8).
    $summary.Property(15) = 10
    $summary.Property(18) = 'APIBrasil'
    $summary.Property(19) = 2
    [void]$summary.Persist()
    [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($summary)

    # ALLUSERS ausente seleciona o contexto por usuário. O código do produto identifica esta versão.
    Add-MsiRecord Property 'ProductCode',([guid]::NewGuid().ToString('B').ToUpperInvariant())
    Add-MsiRecord Property 'UpgradeCode',$upgradeCode
    Add-MsiRecord Property 'ProductName',$productName
    Add-MsiRecord Property 'ProductVersion',$version
    Add-MsiRecord Property 'ProductLanguage','1046'
    Add-MsiRecord Property 'Manufacturer','APIBrasil'
    Add-MsiRecord Property 'ARPNOMODIFY','1'

    # As duas detecções precisam chegar à sequência de execução mesmo quando há interface.
    Add-MsiRecord Property 'SecureCustomProperties','DEVSHIELD_OLDER;DEVSHIELD_SAME_OR_NEWER'
    Add-MsiRecord Upgrade $upgradeCode,$null,$version,$null,0,$null,'DEVSHIELD_OLDER'
    $onlyDetect = 2
    $includeMinimum = 256
    Add-MsiRecord Upgrade $upgradeCode,$version,$null,$null,($onlyDetect -bor $includeMinimum),$null,'DEVSHIELD_SAME_OR_NEWER'
    Add-MsiRecord LaunchCondition 'Installed OR NOT DEVSHIELD_SAME_OR_NEWER','Já existe uma versão igual ou mais recente do [ProductName] neste perfil.'
}

function Add-Application([string]$Directory) {
    Add-MsiRecord Directory 'TARGETDIR',$null,'SourceDir'
    Add-MsiRecord Directory 'LocalAppDataFolder','TARGETDIR','.'
    Add-MsiRecord Directory 'VendorFolder','LocalAppDataFolder','APIBRA~1|APIBrasil'
    Add-MsiRecord Directory 'AppFolder','VendorFolder','DEVSHI~1|DevShield'
    Add-MsiRecord Directory 'ProgramMenuFolder','TARGETDIR','.'
    # ICE38 e ICE43 exigem um marcador em HKCU para o perfil e o atalho não anunciado.
    Add-MsiRecord Component 'Application','{291E5C4D-E63F-46DE-8789-6CF7A38AA311}','AppFolder',4,$null,'InstallMarker'
    Add-MsiRecord Feature 'Main',$null,$productName,$null,1,1,$null,8
    Add-MsiRecord FeatureComponents 'Main','Application'
    Add-MsiRecord Shortcut 'StartMenu','ProgramMenuFolder',"DEVSHI~1|$productName",'Application','[#DevShieldExe]',$null,$productName,$null,$null,$null,1,'AppFolder'

    $sequence = 0
    foreach ($file in $payload.GetEnumerator()) {
        $sequence++
        $name = $file.Value.Name
        $fileVersion = $null
        if ($file.Key -eq 'DevShieldExe') {
            $name = 'DEVSHI~1.EXE|DevShield.exe'
            $fileVersion = $file.Value.VersionInfo.FileVersion
        }
        Add-MsiRecord File $file.Key,'Application',$name,([int]$file.Value.Length),$fileVersion,$null,512,$sequence
    }
    Add-MsiRecord Media 1,$sequence,$null,'#payload.cab',$null,$null
    Add-MsiRecord _Streams 'payload.cab',(Get-Item -LiteralPath (Join-Path $Directory 'payload.cab'))

    # As duas linhas gravam o mesmo marcador. Só na desinstalação a ação 51 muda o
    # caminho da segunda para remover a preferência criada pelo usuário.
    $markerKey = 'Software\APIBrasil\DevShield'
    Add-MsiRecord Registry 'InstallMarker',1,$markerKey,'APIBrasilDevShield','Installed','Application'
    Add-MsiRecord Property 'StartupCleanupPath',$markerKey
    Add-MsiRecord Registry 'Startup',1,'[StartupCleanupPath]','APIBrasilDevShield','Installed','Application'
    Add-MsiRecord CustomAction 'SelectStartupForRemoval',51,'StartupCleanupPath','Software\Microsoft\Windows\CurrentVersion\Run',$null
}

function Add-InstallationSequence {
    $actions = [ordered]@{
        FindRelatedProducts = 25
        LaunchConditions = 100
        CostInitialize = 800
        FileCost = 900
        CostFinalize = 1000
        InstallValidate = 1400
        InstallInitialize = 1500
        ProcessComponents = 1600
        UnpublishFeatures = 1800
        RemoveShortcuts = 3200
        RemoveFiles = 3500
        InstallFiles = 4000
        CreateShortcuts = 4500
        RegisterUser = 6000
        RegisterProduct = 6100
        PublishFeatures = 6300
        PublishProduct = 6400
        # A versão 0.1.0 limpa Run quando o componente é removido. Registrar a nova
        # referência antes de retirar o produto antigo mantém o componente instalado.
        InstallExecute = 6500
        RemoveExistingProducts = 6550
        InstallFinalize = 6600
    }
    foreach ($action in $actions.GetEnumerator()) {
        Add-MsiRecord InstallExecuteSequence $action.Key,$null,$action.Value
    }
    # O estado 3 indica instalação local e 2 indica remoção. A propriedade privada
    # também impede que a linha de comando redirecione as gravações para Run.
    $removing = '(?Application=3) AND ($Application=2)'
    $writing = '($Application=3) AND (StartupCleanupPath="Software\APIBrasil\DevShield")'
    Add-MsiRecord InstallExecuteSequence 'SelectStartupForRemoval',"$removing AND NOT UPGRADINGPRODUCTCODE",2500
    Add-MsiRecord InstallExecuteSequence 'RemoveRegistryValues',$removing,2600
    Add-MsiRecord InstallExecuteSequence 'WriteRegistryValues',$writing,5000
    foreach ($action in 'FindRelatedProducts','LaunchConditions','CostInitialize','FileCost','CostFinalize') {
        Add-MsiRecord InstallUISequence $action,$null,$actions[$action]
    }
    Add-MsiRecord InstallUISequence 'ExecuteAction',$null,1300
}

$staging = New-Item -ItemType Directory -Path $dist -Name ('msi-' + [guid]::NewGuid().ToString('N'))
try {
    New-PayloadCabinet $staging.FullName
    $package = Join-Path $staging.FullName $packageName
    $installer = New-Object -ComObject WindowsInstaller.Installer
    $database = $null
    try {
        $database = $installer.OpenDatabase($package, 3)
        Initialize-MsiDatabase
        Set-PackageMetadata
        Add-Application $staging.FullName
        Add-InstallationSequence
        [void]$database.Commit()
    } finally {
        if ($null -ne $database) { [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($database) }
        [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($installer)
    }
    [IO.File]::Copy($package, (Join-Path $dist $packageName), $false)
    Write-Output "MSI gerado em $(Join-Path $dist $packageName)"
} finally {
    if ($staging.Parent.FullName -eq $dist -and $staging.Name -match '^msi-[a-f0-9]{32}$') {
        Remove-Item -LiteralPath $staging.FullName -Recurse -Force
    }
}

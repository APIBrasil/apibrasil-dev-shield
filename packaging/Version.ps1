#requires -Version 5.1
function Get-ShieldVersion([version]$LastRelease, [string[]]$Packages, [switch]$SkipMsi, [string[]]$ReleaseTags = @()) {
    if ($LastRelease.Build -lt 0 -or $LastRelease.Revision -ge 0) {
        throw 'VERSION deve conter três números, como 0.4.1.'
    }
    # Uma nova série começa em x.y.0 até que exista uma tag ou um MSI dessa série.
    $firstInSeries = $LastRelease.Build -eq 0
    foreach ($name in $Packages) {
        if ($name -match '^APIBrasil-Dev-Shield-(\d+\.\d+\.\d+)\.msi$') {
            $candidate = [version]$Matches[1]
            if ($candidate -ge $LastRelease) { $firstInSeries = $false }
            if ($candidate -gt $LastRelease) { $LastRelease = $candidate }
        }
    }
    foreach ($tag in $ReleaseTags) {
        if ($tag -cmatch '^v(\d+\.\d+\.\d+)$') {
            $candidate = [version]$Matches[1]
            if ($candidate -ge $LastRelease) { $firstInSeries = $false }
            if ($candidate -gt $LastRelease) { $LastRelease = $candidate }
        }
    }
    if ($SkipMsi -or $firstInSeries) { return $LastRelease }
    return [version]::new($LastRelease.Major, $LastRelease.Minor, $LastRelease.Build + 1)
}

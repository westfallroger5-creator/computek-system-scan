Set-StrictMode -Version 2.0

$script:DefaultCatalogPath = Join-Path $PSScriptRoot 'RemoteAccessSignatures.json'
$script:CollectorWarnings = New-Object System.Collections.Generic.List[string]
$script:CollectorFailures = New-Object System.Collections.Generic.List[string]

$script:StageClock = [Diagnostics.Stopwatch]::StartNew()
function Write-CompuTekScanStage {
    param([Parameter(Mandatory)][string]$Message)

    $line = "SCAN STAGE: $Message"
    if ($env:COMPUTEK_SCANNER_APP -eq '1') {
        [Console]::Out.WriteLine($line)
        [Console]::Out.Flush()
    } else {
        Write-Host ("[{0:hh\:mm\:ss}] {1}" -f $script:StageClock.Elapsed,$line) -ForegroundColor Cyan
    }
}

function Add-CompuTekCollectorWarning {
    param([string]$Message)
    if ($Message -and -not $script:CollectorWarnings.Contains($Message)) {
        $script:CollectorWarnings.Add($Message)
    }
}

function Add-CompuTekCollectorFailure {
    param([string]$Message)
    if ($Message -and -not $script:CollectorFailures.Contains($Message)) {
        $script:CollectorFailures.Add($Message)
    }
}

function Assert-CompuTekNotCancelled {
    $cancelFile = [string]$env:COMPUTEK_SCANNER_CANCEL_FILE
    if ($cancelFile -and (Test-Path -LiteralPath $cancelFile -PathType Leaf -ErrorAction SilentlyContinue)) {
        throw (New-Object OperationCanceledException 'The technician canceled the running CompuTek workflow.')
    }
}

function Test-CompuTekKnownWindowsProtectedCoveragePath {
    param([Parameter(Mandatory)][string]$Path)

    try { $normalizedPath = [IO.Path]::GetFullPath($Path).TrimEnd('\') }
    catch { return $false }
    if ($normalizedPath -match '(?i)\\Users\\[^\\]+\\AppData\\Local\\Microsoft\\Feeds(?:\\|$)') {
        return $true
    }
    if ([string]::IsNullOrWhiteSpace($env:ProgramData)) { return $false }
    # Only the exact Windows Update provider directory, never third-party siblings.
    $updateProvider = Join-Path $env:ProgramData 'Microsoft\UOPProviders\Microsoft.Windows.Update.AutomaticAppUpdater'
    if ($normalizedPath.Equals($updateProvider,[StringComparison]::OrdinalIgnoreCase)) { return $true }
    $protectedPrefixes = @(
        'Microsoft\Crypto',
        'Microsoft\Diagnosis',
        'Microsoft\Network\Downloader',
        'Microsoft\Provisioning',
        'Microsoft\Search',
        'Microsoft\Windows\CapabilityAccessManager',
        'Microsoft\Windows\AppRepository',
        'Microsoft\Windows\Containers',
        'Microsoft\Windows\SystemData',
        'Microsoft\Windows\WER',
        'Microsoft\Windows Defender',
        'Microsoft\Windows Defender Advanced Threat Protection',
        'McAfee\Proxy\data',
        'Packages',
        'USOPrivate',
        'USOShared'
    ) | ForEach-Object { Join-Path $env:ProgramData $_ }
    foreach ($prefix in $protectedPrefixes) {
        $normalizedPrefix = [IO.Path]::GetFullPath($prefix).TrimEnd('\')
        if ($normalizedPath.Equals($normalizedPrefix,[StringComparison]::OrdinalIgnoreCase) -or
            $normalizedPath.StartsWith($normalizedPrefix + '\',[StringComparison]::OrdinalIgnoreCase)) {
            return $true
        }
    }
    return $false
}

function Get-CompuTekCandidateFilesSafe {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Root,
        [string[]]$Extensions = @(),
        [int]$MaxDepth = -1
    )

    try {
        $rootItem = Get-Item -LiteralPath $Root -Force -ErrorAction Stop
        if (($rootItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            Add-CompuTekCollectorWarning "Skipped reparse-point scan root '$Root' to prevent a traversal loop."
            return
        }
    } catch {
        Add-CompuTekCollectorFailure "File scan root could not be opened: $Root ($($_.Exception.Message))"
        return
    }

    $extensionSet = @{}
    foreach ($extension in $Extensions) {
        if ($extension) { $extensionSet[$extension.ToLowerInvariant()] = $true }
    }

    $pending = New-Object 'System.Collections.Generic.Queue[object]'
    $pending.Enqueue([pscustomobject]@{Path=$Root;Depth=0})
    $visitedDirectories = @{}
    $filesInspected = 0
    $candidateFiles = 0
    $blockingReadErrors = New-Object System.Collections.Generic.List[string]
    $protectedReadErrors = New-Object System.Collections.Generic.List[string]

    while ($pending.Count -gt 0) {
        Assert-CompuTekNotCancelled
        $entry = $pending.Dequeue()
        try { $directoryKey = [IO.Path]::GetFullPath([string]$entry.Path).TrimEnd('\').ToLowerInvariant() } catch { $directoryKey = ([string]$entry.Path).ToLowerInvariant() }
        if ($visitedDirectories.ContainsKey($directoryKey)) { continue }
        $visitedDirectories[$directoryKey] = $true

        $directoryErrors = @()
        $children = @(Get-ChildItem -LiteralPath $entry.Path -Force -ErrorAction SilentlyContinue -ErrorVariable +directoryErrors)
        if (@($directoryErrors).Count -gt 0) {
            $failedDirectory = [string]$entry.Path
            if (Test-CompuTekKnownWindowsProtectedCoveragePath -Path $failedDirectory) {
                if (-not $protectedReadErrors.Contains($failedDirectory)) { $protectedReadErrors.Add($failedDirectory) }
            } else {
                if (-not $blockingReadErrors.Contains($failedDirectory)) { $blockingReadErrors.Add($failedDirectory) }
            }
        }
        foreach ($child in $children) {
            if ($child.PSIsContainer) {
                if ($MaxDepth -ge 0 -and [int]$entry.Depth -ge $MaxDepth) { continue }
                if (($child.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
                $pending.Enqueue([pscustomobject]@{Path=$child.FullName;Depth=([int]$entry.Depth + 1)})
                continue
            }

            $filesInspected++
            if (($filesInspected % 2500) -eq 0) {
                Write-CompuTekScanStage -Message ("Inspected {0:N0} files under {1}" -f $filesInspected,$Root)
            }
            if ($extensionSet.Count -eq 0 -or $extensionSet.ContainsKey($child.Extension.ToLowerInvariant())) {
                $candidateFiles++
                Write-Output $child
            }
        }
    }

    if ($blockingReadErrors.Count -gt 0) {
        $coverageMessage = "Required file coverage under '$Root' is incomplete ($($blockingReadErrors.Count) unreadable director$(if($blockingReadErrors.Count -eq 1){'y'}else{'ies'}): $(@($blockingReadErrors | Select-Object -First 8) -join '; ')$(if($blockingReadErrors.Count -gt 8){'; ...'}))."
        Add-CompuTekCollectorFailure $coverageMessage
        Add-CompuTekCollectorWarning $coverageMessage
    }
    if ($protectedReadErrors.Count -gt 0) {
        Add-CompuTekCollectorWarning ("Known Windows/security-product protected {0} director{1} under '{2}' could not be enumerated and were recorded as a coverage limitation: {3}{4}" -f $protectedReadErrors.Count,$(if($protectedReadErrors.Count -eq 1){'y'}else{'ies'}),$Root,(@($protectedReadErrors | Select-Object -First 8) -join '; '),$(if($protectedReadErrors.Count -gt 8){'; ...'}else{''}))
    }
    Write-CompuTekScanStage -Message ("Finished {0} - inspected {1:N0} files, {2:N0} relevant file types" -f $Root,$filesInspected,$candidateFiles)
}

function ConvertTo-CompuTekArray {
    param($Value)
    if ($null -eq $Value) { return @() }
    return @($Value)
}

function Get-CompuTekPropertyValue {
    param($InputObject, [string]$Name)
    if ($null -eq $InputObject) { return $null }
    $property = $InputObject.PSObject.Properties[$Name]
    if ($property) { return $property.Value }
    return $null
}

function Get-CompuTekCatalog {
    [CmdletBinding()]
    param([string]$Path = $script:DefaultCatalogPath)

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Remote-access catalog not found: $Path"
    }

    try {
        $catalog = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
    } catch {
        throw "Remote-access catalog is invalid JSON: $($_.Exception.Message)"
    }

    if ($catalog.schemaVersion -ne 1 -or -not $catalog.products) {
        throw "Remote-access catalog schema is unsupported or contains no products."
    }

    $ids = @{}
    foreach ($product in @($catalog.products)) {
        if (-not $product.id -or -not $product.name) {
            throw "Every catalog product must have an id and name."
        }
        $id = ([string]$product.id).ToLowerInvariant()
        if ($ids.ContainsKey($id)) { throw "Duplicate catalog product id: $id" }
        $ids[$id] = $true
    }

    $managedProperty = $catalog.PSObject.Properties['managedIdentities']
    if ($managedProperty -and $managedProperty.Value) {
        $syncroProperty = $managedProperty.Value.PSObject.Properties['syncro']
        if ($syncroProperty -and $syncroProperty.Value) {
            $hashProperty = $syncroProperty.Value.PSObject.Properties['shopSubdomainSha256']
            $approvedIdentityHashes = @()
            if ($hashProperty) { $approvedIdentityHashes = @($hashProperty.Value) }
            foreach ($hash in $approvedIdentityHashes) {
                if ([string]$hash -notmatch '^[A-Fa-f0-9]{64}$') {
                    throw 'Every approved Syncro shop identity must be a 64-character SHA-256 value.'
                }
            }
        }
    }

    return $catalog
}

function Get-CompuTekExecutablePath {
    [CmdletBinding()]
    param([AllowNull()][string]$CommandLine)

    if ([string]::IsNullOrWhiteSpace($CommandLine)) { return $null }
    $text = [Environment]::ExpandEnvironmentVariables($CommandLine.Trim())
    $text = $text -replace '^\\\?\\', ''

    if ($text -match '^\s*"([^"]+\.(?:exe|com|dll))"') { return $Matches[1] }
    if ($text -match '^\s*(.+?\.(?:exe|com|dll))(?=\s|$)') { return $Matches[1].Trim('"') }
    if ($text -match '^\s*([^\s]+)') { return $Matches[1].Trim('"') }
    return $null
}

function Get-CompuTekSafeFileName {
    [CmdletBinding()]
    param([AllowNull()][string]$Path)

    if ([string]::IsNullOrWhiteSpace($Path)) { return $null }
    try {
        $expandedPath = [Environment]::ExpandEnvironmentVariables($Path.Trim().Trim('"'))
        if ($expandedPath -match '(?i)^[a-z][a-z0-9+.-]*://') { return $null }
        $fileName = [IO.Path]::GetFileName($expandedPath)
        # .NET's invalid-character behavior differs between Windows PowerShell and
        # newer PowerShell. Apply the Windows filename rule explicitly so a URL or
        # damaged registry value is handled consistently in both runtimes.
        if ($fileName -match '[<>:"/\\|?*]') { return $null }
        return $fileName
    } catch {
        # Startup URLs, damaged registry values, and other malformed command data
        # are evidence to preserve; they must never terminate the entire scan.
        return $null
    }
}

function Test-CompuTekUserWritablePath {
    [CmdletBinding()]
    param([AllowNull()][string]$Path)

    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    $p = [Environment]::ExpandEnvironmentVariables($Path).ToLowerInvariant()
    return (
        $p -match '\\users\\[^\\]+\\appdata\\' -or
        $p -match '\\users\\[^\\]+\\downloads\\' -or
        $p -match '\\users\\[^\\]+\\desktop\\' -or
        $p -match '\\windows\\temp\\' -or
        $p -match '\\temp\\' -or
        $p -match '\\public\\downloads\\'
    )
}

function Test-CompuTekProgramDataPath {
    [CmdletBinding()]
    param([AllowNull()][string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    return ([Environment]::ExpandEnvironmentVariables($Path).ToLowerInvariant() -match '\\programdata\\')
}

function Get-CompuTekFileEvidence {
    [CmdletBinding()]
    param(
        [AllowNull()][string]$Path,
        [switch]$IncludeHash
    )

    $result = [ordered]@{
        FileName          = $null
        Path              = $Path
        ProductName       = $null
        FileDescription   = $null
        CompanyName       = $null
        OriginalFilename  = $null
        FileVersion       = $null
        Signer            = $null
        SignatureStatus   = 'Unknown'
        Length            = $null
        CreationTimeUtc   = $null
        LastWriteTimeUtc  = $null
        SHA256            = $null
        InspectionError   = $null
    }

    if ([string]::IsNullOrWhiteSpace($Path)) { return [pscustomobject]$result }
    $expanded = [Environment]::ExpandEnvironmentVariables($Path.Trim('"'))
    $result.Path = $expanded
    $result.FileName = Get-CompuTekSafeFileName $expanded

    try {
        $isAccessibleFile = Test-Path -LiteralPath $expanded -PathType Leaf -ErrorAction Stop
    } catch {
        $result.InspectionError = "Path could not be inspected: $($_.Exception.Message)"
        return [pscustomobject]$result
    }
    if (-not $isAccessibleFile) {
        $result.InspectionError = 'File not found or not accessible'
        return [pscustomobject]$result
    }

    try {
        $item = Get-Item -LiteralPath $expanded -Force -ErrorAction Stop
        $result.Length = $item.Length
        $result.CreationTimeUtc = $item.CreationTimeUtc
        $result.LastWriteTimeUtc = $item.LastWriteTimeUtc

        if ($item.Extension -match '^\.(exe|dll|com|msi)$') {
            try {
                $version = [Diagnostics.FileVersionInfo]::GetVersionInfo($expanded)
                $result.ProductName = $version.ProductName
                $result.FileDescription = $version.FileDescription
                $result.CompanyName = $version.CompanyName
                $result.OriginalFilename = $version.OriginalFilename
                $result.FileVersion = $version.FileVersion
            } catch {}

            try {
                $signature = Get-AuthenticodeSignature -LiteralPath $expanded -ErrorAction Stop
                $result.SignatureStatus = [string]$signature.Status
                if ($signature.SignerCertificate) {
                    $result.Signer = [string]$signature.SignerCertificate.Subject
                }
            } catch {
                $result.SignatureStatus = 'InspectionFailed'
            }
        }

        if ($IncludeHash -and $item.Length -le 2147483648) {
            try { $result.SHA256 = (Get-FileHash -LiteralPath $expanded -Algorithm SHA256 -ErrorAction Stop).Hash } catch {}
        }
    } catch {
        $result.InspectionError = $_.Exception.Message
    }

    return [pscustomobject]$result
}

function Test-CompuTekTrustedMicrosoftApplication {
    [CmdletBinding()]
    param(
        [AllowNull()][string]$Path,
        [AllowNull()][string]$CompanyName,
        [AllowNull()][string]$Signer,
        [AllowNull()][string]$SignatureStatus,
        [AllowNull()][string]$ArtifactType,
        [AllowNull()][string]$Name,
        [AllowNull()][string]$CommandLine
    )

    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    $expanded = [Environment]::ExpandEnvironmentVariables($Path.Trim().Trim('"'))
    $normalized = $expanded.ToLowerInvariant()
    $isExpectedTeamsStoreAutorun = (
        $ArtifactType -eq 'RunKey' -and
        $Name -ieq 'Teams' -and
        $normalized -match '\\users\\[^\\]+\\appdata\\local\\microsoft\\windowsapps\\msteams_8wekyb3d8bbwe\\ms-teams\.exe$' -and
        [string]$CommandLine -match '(?i)\bmsteams:system-initiated\b'
    )
    if ($isExpectedTeamsStoreAutorun) {
        # The Store execution alias is not an ordinary signed file and can report
        # InspectionFailed while the Microsoft-owned package-family path is valid.
        # Trust only the exact Teams Run value, package family, executable, and URI.
        return $true
    }
    $isExpectedMicrosoftPath = (
        $normalized -match '\\users\\[^\\]+\\appdata\\local\\microsoft\\teams\\(?:current\\teams|update)\.exe$' -or
        $normalized -match '\\users\\[^\\]+\\appdata\\local\\microsoft\\onedrive\\(?:(?:\d+(?:\.\d+)+\\)?(?:onedrive|onedrivelauncher|onedrivestandaloneupdater|filecoauth))\.exe$' -or
        $normalized -match '\\users\\[^\\]+\\appdata\\local\\microsoft\\windowsapps\\ms-teams\.exe$'
    )
    if (-not $isExpectedMicrosoftPath) { return $false }

    if ([string]::IsNullOrWhiteSpace($CompanyName) -and [string]::IsNullOrWhiteSpace($Signer) -and [string]::IsNullOrWhiteSpace($SignatureStatus)) {
        $fileEvidence = Get-CompuTekFileEvidence -Path $expanded
        $CompanyName = [string]$fileEvidence.CompanyName
        $Signer = [string]$fileEvidence.Signer
        $SignatureStatus = [string]$fileEvidence.SignatureStatus
    }

    return (
        $SignatureStatus -eq 'Valid' -and
        ("$CompanyName $Signer" -match '(?i)\bMicrosoft(?: Corporation)?\b')
    )
}

function Get-CompuTekNormalizedDirectoryPath {
    param([AllowNull()][string]$Path)

    if ([string]::IsNullOrWhiteSpace($Path)) { return $null }
    try {
        $expanded = [Environment]::ExpandEnvironmentVariables($Path.Trim().Trim('"'))
        if ($expanded -match '(?i)\.exe(?:\s|$)') { $expanded = Get-CompuTekExecutablePath $expanded }
        if (-not $expanded) { return $null }
        if ([IO.Path]::HasExtension($expanded)) { $expanded = Split-Path -Parent $expanded }
        return ([IO.Path]::GetFullPath($expanded)).TrimEnd('\')
    } catch { return $null }
}

function Test-CompuTekPathWithinRoots {
    param([AllowNull()][string]$Path, [object[]]$Roots)

    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    try { $candidate = ([IO.Path]::GetFullPath([Environment]::ExpandEnvironmentVariables($Path.Trim().Trim('"')))).TrimEnd('\') } catch { return $false }
    foreach ($rootValue in @($Roots)) {
        $root = Get-CompuTekNormalizedDirectoryPath ([string]$rootValue)
        if (-not $root) { continue }
        if ($candidate.Equals($root,[StringComparison]::OrdinalIgnoreCase) -or
            $candidate.StartsWith($root + '\',[StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    return $false
}

function Get-CompuTekManagedIdentityStatus {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Catalog)

    $approvedHashes = @()
    $managedProperty = $Catalog.PSObject.Properties['managedIdentities']
    if ($managedProperty -and $managedProperty.Value) {
        $syncroProperty = $managedProperty.Value.PSObject.Properties['syncro']
        if ($syncroProperty -and $syncroProperty.Value) {
            $hashProperty = $syncroProperty.Value.PSObject.Properties['shopSubdomainSha256']
            if ($hashProperty) {
                $approvedHashes = @($hashProperty.Value | ForEach-Object {([string]$_).Trim().ToUpperInvariant()} | Where-Object {$_ -match '^[A-F0-9]{64}$'})
            }
        }
    }

    $syncroApproved = $false
    $syncroSplashtopEnabled = $false
    $syncroSplashtopRmmCode = $null
    $approvedRegistryPath = $null
    $syncroRoots = New-Object System.Collections.Generic.List[string]
    foreach ($defaultRoot in @(
        $(if ($env:ProgramFiles) { Join-Path $env:ProgramFiles 'RepairTech\Syncro' }),
        $(if ($env:ProgramFiles) { Join-Path $env:ProgramFiles 'RepairTech\LiveAgent' }),
        $(if (${env:ProgramFiles(x86)}) { Join-Path ${env:ProgramFiles(x86)} 'RepairTech\Syncro' }),
        $(if ($env:ProgramData) { Join-Path $env:ProgramData 'Syncro' })
    ) | Where-Object {$_}) { if (-not $syncroRoots.Contains($defaultRoot)) { $syncroRoots.Add($defaultRoot) } }

    foreach ($syncroRegistryPath in @('HKLM:\SOFTWARE\WOW6432Node\RepairTech\Syncro','HKLM:\SOFTWARE\RepairTech\Syncro')) {
        try {
            $syncroValues = Get-ItemProperty -LiteralPath $syncroRegistryPath -ErrorAction Stop
            $subdomain = ([string]$syncroValues.shop_subdomain).Trim().ToLowerInvariant()
            $identityMatches = $false
            if ($subdomain -and $approvedHashes.Count -gt 0) {
                $sha = [Security.Cryptography.SHA256]::Create()
                try { $actualHash = ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($subdomain)))).Replace('-','') } finally { $sha.Dispose() }
                $identityMatches = ($approvedHashes -contains $actualHash)
            }
            if (-not $identityMatches) { continue }

            $syncroApproved = $true
            $approvedRegistryPath = $syncroRegistryPath
            foreach ($propertyName in @('InstallLocation','InstallPath','Path','BasePath','AppPath')) {
                $property = $syncroValues.PSObject.Properties[$propertyName]
                $root = if ($property) { Get-CompuTekNormalizedDirectoryPath ([string]$property.Value) } else { $null }
                if ($root -and -not $syncroRoots.Contains($root)) { $syncroRoots.Add($root) }
            }
            $splashtopStateText = ([string]$syncroValues.SplashtopState).Trim()
            if ($splashtopStateText) {
                try {
                    $splashtopState = $splashtopStateText | ConvertFrom-Json -ErrorAction Stop
                    $enabledProperty = $splashtopState.PSObject.Properties['Enabled']
                    $rmmCodeProperty = $splashtopState.PSObject.Properties['RmmCode']
                    $syncroSplashtopEnabled = ($enabledProperty -and [bool]$enabledProperty.Value)
                    if ($rmmCodeProperty) { $syncroSplashtopRmmCode = ([string]$rmmCodeProperty.Value).Trim() }
                } catch {
                    $syncroSplashtopEnabled = $false
                    $syncroSplashtopRmmCode = $null
                }
            }
            break
        } catch {}
    }

    $deploymentCodeMatches = $false
    $approvedSplashtopRegistryPath = $null
    $splashtopRoots = New-Object System.Collections.Generic.List[string]
    foreach ($splashtopRegistryPath in @('HKLM:\SOFTWARE\WOW6432Node\Splashtop Inc.\Splashtop Remote Server','HKLM:\SOFTWARE\Splashtop Inc.\Splashtop Remote Server')) {
        try {
            $splashtopValues = Get-ItemProperty -LiteralPath $splashtopRegistryPath -ErrorAction Stop
            $registeredRmmCode = ([string]$splashtopValues.RmmCode).Trim()
            if (-not ($syncroSplashtopRmmCode -and $registeredRmmCode -and $syncroSplashtopRmmCode -ceq $registeredRmmCode)) { continue }
            $deploymentCodeMatches = $true
            $approvedSplashtopRegistryPath = $splashtopRegistryPath
            foreach ($propertyName in @('InstallLocation','InstallPath','Path','BasePath','Directory')) {
                $property = $splashtopValues.PSObject.Properties[$propertyName]
                $root = if ($property) { Get-CompuTekNormalizedDirectoryPath ([string]$property.Value) } else { $null }
                if ($root -and -not $splashtopRoots.Contains($root)) { $splashtopRoots.Add($root) }
            }
            break
        } catch {}
    }
    if ($deploymentCodeMatches) {
        foreach ($serviceRegistryPath in @('HKLM:\SYSTEM\CurrentControlSet\Services\SplashtopRemoteService','HKLM:\SYSTEM\CurrentControlSet\Services\SplashtopRemoteServiceOneShot')) {
            try {
                $serviceValues = Get-ItemProperty -LiteralPath $serviceRegistryPath -ErrorAction Stop
                $executablePath = Get-CompuTekExecutablePath ([string]$serviceValues.ImagePath)
                $root = Get-CompuTekNormalizedDirectoryPath $executablePath
                if ($root -and -not $splashtopRoots.Contains($root)) { $splashtopRoots.Add($root) }
            } catch {}
        }
    }

    $splashtopLinked = ($syncroApproved -and $syncroSplashtopEnabled -and $deploymentCodeMatches -and $splashtopRoots.Count -gt 0)
    return [pscustomobject]@{
        SyncroApproved = $syncroApproved
        SyncroApprovedRegistryPath = $approvedRegistryPath
        SyncroInstallRoots = @($syncroRoots.ToArray())
        SplashtopLinked = $splashtopLinked
        SplashtopApprovedRegistryPath = $approvedSplashtopRegistryPath
        SplashtopInstallRoots = @($splashtopRoots.ToArray())
        MatchMethod = if ($splashtopLinked) {
            'Approved Syncro identity plus an exact per-installation Splashtop deployment-code and service-path match'
        } elseif ($syncroApproved) {
            'Approved Syncro identity; no exact per-installation Splashtop deployment-code and service-path match'
        } else {
            'No approved Syncro shop identity match'
        }
    }
}

function Test-CompuTekTrustedApplication {
    [CmdletBinding()]
    param(
        [AllowNull()][string]$Path,
        [AllowNull()][string]$CompanyName,
        [AllowNull()][string]$Signer,
        [AllowNull()][string]$SignatureStatus,
        [AllowNull()][string]$ArtifactType,
        [AllowNull()][string]$Name,
        [AllowNull()][string]$CommandLine
    )

    if (Test-CompuTekTrustedMicrosoftApplication -Path $Path -CompanyName $CompanyName -Signer $Signer -SignatureStatus $SignatureStatus -ArtifactType $ArtifactType -Name $Name -CommandLine $CommandLine) {
        return $true
    }
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }

    $expanded = [Environment]::ExpandEnvironmentVariables($Path.Trim().Trim('"'))
    $normalized = $expanded.ToLowerInvariant()
    $expectedPublisher = $null
    if ($normalized -match '\\users\\[^\\]+\\appdata\\local\\openai\\codex\\[^\r\n"]*\\codex\.exe$') {
        $expectedPublisher = '(?i)\bOpenAI\b'
    } elseif ($normalized -match '\\users\\[^\\]+\\appdata\\local\\(?:microsoft\\)?powertoys\\[^\r\n"]*\.exe$') {
        $expectedPublisher = '(?i)\bMicrosoft(?: Corporation)?\b'
    } elseif ($normalized -match '\\users\\[^\\]+\\appdata\\local\\mozilla firefox\\firefox\.exe$') {
        $expectedPublisher = '(?i)\bMozilla(?: Corporation)?\b'
    }
    if (-not $expectedPublisher) { return $false }

    if ([string]::IsNullOrWhiteSpace($CompanyName) -and [string]::IsNullOrWhiteSpace($Signer) -and [string]::IsNullOrWhiteSpace($SignatureStatus)) {
        $fileEvidence = Get-CompuTekFileEvidence -Path $expanded
        $CompanyName = [string]$fileEvidence.CompanyName
        $Signer = [string]$fileEvidence.Signer
        $SignatureStatus = [string]$fileEvidence.SignatureStatus
    }

    return (
        $SignatureStatus -eq 'Valid' -and
        ("$CompanyName $Signer" -match $expectedPublisher)
    )
}

function Find-CompuTekProductMatch {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Catalog,
        [Parameter(Mandatory)]$Evidence
    )

    $name = ([string]$Evidence.Name).ToLowerInvariant()
    $displayName = ([string]$Evidence.DisplayName).ToLowerInvariant()
    $path = ([string]$Evidence.Path).ToLowerInvariant()
    $commandLine = ([string]$Evidence.CommandLine).ToLowerInvariant()
    $productName = ([string]$Evidence.ProductName).ToLowerInvariant()
    $description = ([string]$Evidence.FileDescription).ToLowerInvariant()
    $original = ([string]$Evidence.OriginalFilename).ToLowerInvariant()
    $packageName = ([string]$Evidence.PackageName).ToLowerInvariant()
    $safeFileName = if ($Evidence.FileName) { [string]$Evidence.FileName } else { Get-CompuTekSafeFileName $path }
    $fileName = if ($safeFileName) { $safeFileName.ToLowerInvariant() } else { '' }
    $artifactType = [string]$Evidence.ArtifactType
    $textFields = @($name, $displayName, $path, $commandLine, $productName, $description, $packageName)
    $searchText = $textFields -join [char]0
    $productMatches = @()

    foreach ($product in @($Catalog.products)) {
        $reasons = New-Object System.Collections.Generic.List[string]

        foreach ($exe in $product.executables) {
            if ($fileName -and $fileName -eq ([string]$exe).ToLowerInvariant()) {
                $reasons.Add("executable:$exe")
            }
        }
        foreach ($orig in $product.originalFilenames) {
            if ($original -and $original -eq ([string]$orig).ToLowerInvariant()) {
                $reasons.Add("original-filename:$orig")
            }
        }
        foreach ($alias in $product.aliases) {
            $needle = ([string]$alias).ToLowerInvariant()
            if (-not $needle -or -not $searchText.Contains($needle)) { continue }
            $aliasPattern = '(?i)(?<![a-z0-9])' + ([regex]::Escape($needle)) + '(?![a-z0-9])'
            foreach ($field in $textFields) {
                if ($field -and $field -match $aliasPattern) {
                    $reasons.Add("product-text:$alias")
                    break
                }
            }
        }
        if ($artifactType -eq 'Service') {
            foreach ($pattern in $product.servicePatterns) {
                if ($Evidence.Name -like $pattern -or $Evidence.DisplayName -like $pattern) {
                    $reasons.Add("service:$pattern")
                }
            }
        }
        if ($artifactType -in @('AppxPackage','StartApp')) {
            foreach ($pattern in $product.packagePatterns) {
                if ($Evidence.PackageName -like $pattern -or $Evidence.DisplayName -like $pattern) {
                    $reasons.Add("package:$pattern")
                }
            }
        }
        foreach ($pattern in $product.pathPatterns) {
            if ($Evidence.Path -and $Evidence.Path -like $pattern) {
                $reasons.Add("path:$pattern")
            }
        }

        if ($reasons.Count -gt 0) {
            [string[]]$uniqueReasons = @($reasons | Sort-Object -Unique)
            $hasStrongReason = @($uniqueReasons | Where-Object {
                $_ -match '^(original-filename|service|package|executable):'
            }).Count -gt 0
            $strength = if ($uniqueReasons.Length -ge 2 -or $hasStrongReason) { 'High' } else { 'Medium' }
            $productMatches += [pscustomobject]@{
                Product = $product
                Reasons = $uniqueReasons
                Strength = $strength
            }
        }
    }

    # Resolve registrations also contain the parent brand. Offer one uninstall only.
    if ($productMatches.Count -gt 1 -and @($productMatches | Where-Object { $_.Product.id -eq 'goto-resolve' }).Count -gt 0) {
        $productMatches = @($productMatches | Where-Object { $_.Product.id -ne 'logmein' })
    }
    $specificMatches = @($productMatches | Where-Object {-not [bool](Get-CompuTekPropertyValue $_.Product 'fallbackOnly')})
    if ($specificMatches.Count -gt 0) { return $specificMatches }
    return @($productMatches)
}

function New-CompuTekArtifact {
    param([hashtable]$Values)
    $defaults = [ordered]@{
        ArtifactType       = $null
        Source             = $null
        Name               = $null
        DisplayName        = $null
        Path               = $null
        CommandLine        = $null
        ProductName        = $null
        FileDescription    = $null
        CompanyName        = $null
        OriginalFilename   = $null
        FileName           = $null
        Signer             = $null
        SignatureStatus    = 'Unknown'
        FileVersion        = $null
        Length             = $null
        CreationTimeUtc    = $null
        LastWriteTimeUtc   = $null
        SHA256             = $null
        Publisher          = $null
        DisplayVersion     = $null
        RegistryPath       = $null
        RegistryValueName  = $null
        UninstallString    = $null
        QuietUninstallString = $null
        InstallLocation    = $null
        PackageName        = $null
        PackageFullName    = $null
        TaskPath           = $null
        SourcePath         = $null
        StartupTarget      = $null
        StartupArguments   = $null
        StartupReinstallRisk = $false
        ProcessId          = $null
        ServiceState       = $null
        ServiceStartMode   = $null
        ServiceStartName   = $null
        ConnectionCount    = 0
        RemoteEndpoints    = @()
        HeuristicReason    = $null
        HeuristicConfidence = $null
        RemediationKind    = 'ReviewOnly'
    }
    foreach ($key in $Values.Keys) { $defaults[$key] = $Values[$key] }
    return [pscustomobject]$defaults
}

function Add-CompuTekFileFields {
    param($Artifact, $FileEvidence)
    foreach ($property in 'Path','ProductName','FileDescription','CompanyName','OriginalFilename','FileName','Signer','SignatureStatus','FileVersion','Length','CreationTimeUtc','LastWriteTimeUtc','SHA256') {
        if ($FileEvidence.$property -ne $null -and $FileEvidence.$property -ne '') {
            $Artifact.$property = $FileEvidence.$property
        }
    }
    return $Artifact
}

function Get-CompuTekRegistryRoots {
    $roots = New-Object System.Collections.Generic.List[string]
    $roots.Add('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall')
    $roots.Add('HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')
    $roots.Add('HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall')
    try {
        foreach ($hive in Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction Stop) {
            $sid = $hive.PSChildName
            if ($sid -match '^S-1-5-21-' -and $sid -notmatch '_Classes$') {
                $roots.Add("Registry::HKEY_USERS\$sid\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall")
                $roots.Add("Registry::HKEY_USERS\$sid\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall")
            }
        }
    } catch { Add-CompuTekCollectorWarning "Loaded user hives could not be enumerated for uninstall entries: $($_.Exception.Message)" }
    return @($roots | Sort-Object -Unique)
}

function Get-CompuTekUninstallArtifacts {
    [CmdletBinding()]
    param()

    $items = @()
    foreach ($root in Get-CompuTekRegistryRoots) {
        try {
            if (-not (Test-Path $root -ErrorAction Stop)) { continue }
            foreach ($key in Get-ChildItem $root -ErrorAction Stop) {
                $p = Get-ItemProperty $key.PSPath -ErrorAction SilentlyContinue
                $displayName = Get-CompuTekPropertyValue $p 'DisplayName'
                $installLocation = Get-CompuTekPropertyValue $p 'InstallLocation'
                $displayIcon = Get-CompuTekPropertyValue $p 'DisplayIcon'
                $publisher = Get-CompuTekPropertyValue $p 'Publisher'
                $displayVersion = Get-CompuTekPropertyValue $p 'DisplayVersion'
                $uninstallString = Get-CompuTekPropertyValue $p 'UninstallString'
                $quietUninstallString = Get-CompuTekPropertyValue $p 'QuietUninstallString'
                if (-not $p -or (-not $displayName -and -not $installLocation)) { continue }
                $candidatePath = $installLocation
                if (-not $candidatePath -and $displayIcon) {
                    $candidatePath = ([string]$displayIcon -replace ',\s*-?\d+$','').Trim('"')
                }
                if (-not $candidatePath) {
                    $candidatePath = Get-CompuTekExecutablePath $uninstallString
                }
                $artifact = New-CompuTekArtifact @{
                    ArtifactType = 'InstalledProgram'; Source = 'UninstallRegistry'; Name = $displayName
                    DisplayName = $displayName; Path = $candidatePath; Publisher = $publisher
                    DisplayVersion = $displayVersion
                    RegistryPath = $key.PSPath; UninstallString = $uninstallString
                    QuietUninstallString = $quietUninstallString; InstallLocation = $installLocation
                    RemediationKind = 'Uninstall'
                }
                if ($candidatePath -and (Test-Path -LiteralPath $candidatePath -PathType Leaf)) {
                    $artifact = Add-CompuTekFileFields $artifact (Get-CompuTekFileEvidence $candidatePath)
                }
                $items += $artifact
            }
        } catch {
            Add-CompuTekCollectorWarning "Uninstall registry root could not be read ($root): $($_.Exception.Message)"
        }
    }
    return @($items)
}

function Get-CompuTekAppxArtifacts {
    [CmdletBinding()]
    param()
    $items = @()
    $packageByIdentity = @{}
    $allUserPackages = @()
    $currentUserPackages = @()
    $appxCommand = Get-Command Get-AppxPackage -ErrorAction SilentlyContinue
    if ($appxCommand) {
        try {
            $allUserPackages = @(Get-AppxPackage -AllUsers -ErrorAction Stop)
        } catch {
            Add-CompuTekCollectorWarning "All-user AppX inventory failed; current-user and Start-app registrations were still checked: $($_.Exception.Message)"
        }
        try {
            # Always query the current user too. Some Store registrations visible to
            # the signed-in user have been absent from otherwise successful -AllUsers
            # results on field systems.
            $currentUserPackages = @(Get-AppxPackage -ErrorAction Stop)
        } catch {
            Add-CompuTekCollectorWarning "Current-user AppX inventory failed; all-user and Start-app registrations were still checked: $($_.Exception.Message)"
        }
        if ($allUserPackages.Count -eq 0 -and $currentUserPackages.Count -eq 0) {
            Add-CompuTekCollectorWarning 'Both all-user and current-user AppX inventories returned no packages; Start-app registrations were still checked.'
        }
    } else {
        Add-CompuTekCollectorWarning 'The AppX PowerShell cmdlets are unavailable; only Start-app registrations could be checked for Store software.'
    }

    foreach ($pkg in @($allUserPackages + $currentUserPackages)) {
        $identity = [string]$pkg.PackageFullName
        if (-not $identity) { $identity = "{0}|{1}|{2}" -f $pkg.Name,$pkg.Version,$pkg.InstallLocation }
        if (-not $packageByIdentity.ContainsKey($identity.ToLowerInvariant())) {
            $packageByIdentity[$identity.ToLowerInvariant()] = $pkg
        }
    }
    $packages = @($packageByIdentity.Values)
    foreach ($pkg in $packages) {
        $items += New-CompuTekArtifact @{
            ArtifactType = 'AppxPackage'; Source = 'Appx'; Name = $pkg.Name; DisplayName = $pkg.Name
            Path = $pkg.InstallLocation; Publisher = $pkg.Publisher; PackageName = $pkg.Name
            PackageFullName = $pkg.PackageFullName; DisplayVersion = [string]$pkg.Version
            RemediationKind = 'RemoveAppx'
        }
    }

    # Get-StartApps is a second, independent current-user view. It catches both
    # packaged Store apps and Store-delivered Win32 apps that can be visible in
    # Start even when AppX/ARP inventory is incomplete.
    $startAppsCommand = Get-Command Get-StartApps -ErrorAction SilentlyContinue
    if ($startAppsCommand) {
        $knownFamilyNames = @{}
        foreach ($pkg in $packages) {
            $familyName = [string]$pkg.PackageFamilyName
            if ($familyName) { $knownFamilyNames[$familyName.ToLowerInvariant()] = $true }
        }
        try {
            foreach ($startApp in @(Get-StartApps -ErrorAction Stop)) {
                $appId = [string]$startApp.AppID
                $displayName = [string]$startApp.Name
                if (-not $appId -and -not $displayName) { continue }
                $familyName = if ($appId -match '^([^!]+)!') { [string]$Matches[1] } else { $null }
                if ($familyName -and $knownFamilyNames.ContainsKey($familyName.ToLowerInvariant())) { continue }
                $items += New-CompuTekArtifact @{
                    ArtifactType = 'StartApp'; Source = 'CurrentUserStartApps'; Name = $displayName; DisplayName = $displayName
                    PackageName = $appId; RemediationKind = 'RemoveStoreApp'
                }
            }
        } catch {
            Add-CompuTekCollectorWarning "Current-user Start-app inventory failed: $($_.Exception.Message)"
        }
    } else {
        Add-CompuTekCollectorWarning 'Get-StartApps is unavailable; the redundant current-user Store-app check could not run.'
    }
    return @($items)
}

function Get-CompuTekTcpProcessMap {
    [CmdletBinding()]
    param([hashtable]$Snapshot)
    $map = @{}
    if (-not (Get-Command Get-NetTCPConnection -ErrorAction SilentlyContinue)) { return $map }
    $established = @(Get-CompuTekEstablishedTcpConnections)
    if ($null -ne $Snapshot) { $Snapshot.Connections = $established }
    foreach ($connection in $established) {
        if (-not $connection.OwningProcess) { continue }
        if ($connection.RemoteAddress -in @('127.0.0.1','::1','0.0.0.0','::')) { continue }
        $key = [string]$connection.OwningProcess
        if (-not $map.ContainsKey($key)) { $map[$key] = New-Object System.Collections.Generic.List[string] }
        $map[$key].Add("$($connection.RemoteAddress):$($connection.RemotePort)")
    }
    return $map
}

function Get-CompuTekEstablishedTcpConnections {
    [CmdletBinding()]
    param()
    if (-not (Get-Command Get-NetTCPConnection -ErrorAction SilentlyContinue)) { return @() }
    try {
        return @(Get-NetTCPConnection -State Established -ErrorAction Stop)
    } catch {
        if ([string]$_.FullyQualifiedErrorId -like 'CmdletizationQuery_NotFound*' -or
            [string]$_.Exception.Message -match '(?i)No MSFT_NetTCPConnection objects found') {
            return @()
        }
        throw
    }
}

function Get-CompuTekProcessArtifacts {
    [CmdletBinding()]
    param([hashtable]$ConnectionMap = @{}, [hashtable]$Snapshot)
    $items = @()
    $processes = Get-CimInstance Win32_Process -ErrorAction Stop
    if ($null -ne $Snapshot) { $Snapshot.Processes = @($processes) }
    foreach ($process in $processes) {
        $path = $process.ExecutablePath
        if (-not $path) { $path = Get-CompuTekExecutablePath $process.CommandLine }
        $pidKey = [string]$process.ProcessId
        [string[]]$endpoints = @()
        if ($ConnectionMap.ContainsKey($pidKey)) {
            $endpoints = @($ConnectionMap[$pidKey] | ForEach-Object {[string]$_})
        }
        $artifact = New-CompuTekArtifact @{
            ArtifactType = 'Process'; Source = 'RunningProcesses'; Name = $process.Name
            DisplayName = $process.Name; Path = $path; CommandLine = $process.CommandLine
            ProcessId = $process.ProcessId; ConnectionCount = $endpoints.Count
            RemoteEndpoints = $endpoints; RemediationKind = 'StopProcess'
        }
        if ($path) { $artifact = Add-CompuTekFileFields $artifact (Get-CompuTekFileEvidence $path) }
        $items += $artifact
    }
    return @($items)
}

function Get-CompuTekServiceArtifacts {
    [CmdletBinding()]
    param()
    $items = @()
    foreach ($service in Get-CimInstance Win32_Service -ErrorAction Stop) {
        $path = Get-CompuTekExecutablePath $service.PathName
        $artifact = New-CompuTekArtifact @{
            ArtifactType = 'Service'; Source = 'WindowsServices'; Name = $service.Name
            DisplayName = $service.DisplayName; Path = $path; CommandLine = $service.PathName
            ServiceState = $service.State; ServiceStartMode = $service.StartMode
            ServiceStartName = $service.StartName; RemediationKind = 'DisableService'
        }
        if ($path) { $artifact = Add-CompuTekFileFields $artifact (Get-CompuTekFileEvidence $path) }
        $items += $artifact
    }
    return @($items)
}

function Get-CompuTekRunKeyRoots {
    $roots = New-Object System.Collections.Generic.List[string]
    foreach ($root in @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'
    )) { $roots.Add($root) }
    try {
        foreach ($hive in Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction Stop) {
            $sid = $hive.PSChildName
            if ($sid -match '^S-1-5-21-' -and $sid -notmatch '_Classes$') {
                $roots.Add("Registry::HKEY_USERS\$sid\SOFTWARE\Microsoft\Windows\CurrentVersion\Run")
                $roots.Add("Registry::HKEY_USERS\$sid\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce")
            }
        }
    } catch { Add-CompuTekCollectorWarning "Loaded user hives could not be enumerated for Run/RunOnce entries: $($_.Exception.Message)" }
    return @($roots | Sort-Object -Unique)
}

function Get-CompuTekStartupCommandInfo {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$File,
        $ShortcutShell
    )

    $target = [string]$File.FullName
    $arguments = ''
    $analysisText = [string]$File.FullName
    $extension = ([string]$File.Extension).ToLowerInvariant()

    if ($extension -eq '.lnk' -and $ShortcutShell) {
        try {
            $shortcut = $ShortcutShell.CreateShortcut($File.FullName)
            if ($shortcut.TargetPath) { $target = [string]$shortcut.TargetPath }
            $arguments = [string]$shortcut.Arguments
            $analysisText = ($target + ' ' + $arguments).Trim()
        } catch {}
    } elseif ($extension -eq '.url') {
        try {
            $urlLine = Get-Content -LiteralPath $File.FullName -ErrorAction Stop | Where-Object {$_ -match '^\s*URL\s*='} | Select-Object -First 1
            if ($urlLine) {
                $target = ([string]$urlLine -replace '^\s*URL\s*=\s*','').Trim()
                $analysisText = $target
            }
        } catch {}
    }

    $scriptExtensions = @('.bat','.cmd','.ps1','.vbs','.js','.wsf','.hta')
    $contentPaths = New-Object System.Collections.Generic.List[string]
    if ($scriptExtensions -contains $extension) { $contentPaths.Add([string]$File.FullName) }
    if ($target -and $scriptExtensions -contains ([IO.Path]::GetExtension($target).ToLowerInvariant()) -and (Test-Path -LiteralPath $target -PathType Leaf -ErrorAction SilentlyContinue)) {
        if (-not $contentPaths.Contains($target)) { $contentPaths.Add($target) }
    }
    foreach ($match in [regex]::Matches(($target + ' ' + $arguments),'(?i)(?:"|'')?([a-z]:\\[^"'']+\.(?:bat|cmd|ps1|vbs|js|wsf|hta))(?:"|'')?')) {
        $referencedPath = [Environment]::ExpandEnvironmentVariables([string]$match.Groups[1].Value)
        if ((Test-Path -LiteralPath $referencedPath -PathType Leaf -ErrorAction SilentlyContinue) -and -not $contentPaths.Contains($referencedPath)) {
            $contentPaths.Add($referencedPath)
        }
    }
    foreach ($contentPath in $contentPaths) {
        try {
            $content = [IO.File]::ReadAllText($contentPath)
            if ($content.Length -gt 16000) { $content = $content.Substring(0,16000) + '...[truncated]' }
            $content = $content -replace '(?i)((?:password|passwd|token|api[_-]?key|authorization|secret)\s*[:=]\s*)[^\s;]+','$1<redacted>'
            $analysisText += "`n$content"
        } catch {}
    }

    $reinstallPattern = '(?i)(\bmsiexec(?:\.exe)?\s+(?:/i|/package)\b|\bwinget(?:\.exe)?\s+install\b|\bchoco(?:\.exe)?\s+install\b|\binvoke-webrequest\b|\bstart-bitstransfer\b|\bbitsadmin(?:\.exe)?.*?/transfer\b|\bcertutil(?:\.exe)?\s+.*?-urlcache\b|\b(?:curl|wget)(?:\.exe)?\s+.*https?://|\bdownloadfile\s*\(|\bpowershell(?:\.exe)?\s+.*?(?:-e|-ec|-encodedcommand)\s+|\bmshta(?:\.exe)?\s+https?://|https?://\S+\.(?:exe|msi|msix|zip)\b|(?:setup|installer|install-agent)[^\\/\s]*\.(?:exe|msi)\b)'
    $reinstallRisk = [bool]($analysisText -match $reinstallPattern)

    return [pscustomobject]@{
        Target = $target
        Arguments = $arguments
        AnalysisText = $analysisText
        ReinstallRisk = $reinstallRisk
    }
}

function Get-CompuTekPersistenceArtifacts {
    [CmdletBinding()]
    param()
    $items = @()

    foreach ($root in Get-CompuTekRunKeyRoots) {
        try {
            if (-not (Test-Path $root -ErrorAction Stop)) { continue }
            $props = Get-ItemProperty $root -ErrorAction Stop
            foreach ($property in $props.PSObject.Properties) {
                if ($property.Name -match '^PS(Path|ParentPath|ChildName|Drive|Provider)$') { continue }
                $command = [string]$property.Value
                $path = Get-CompuTekExecutablePath $command
                $artifact = New-CompuTekArtifact @{
                    ArtifactType = 'RunKey'; Source = 'RegistryAutorun'; Name = $property.Name
                    DisplayName = $property.Name; Path = $path; CommandLine = $command
                    RegistryPath = $root; RegistryValueName = $property.Name; RemediationKind = 'RemoveAutorun'
                }
                if ($path) { $artifact = Add-CompuTekFileFields $artifact (Get-CompuTekFileEvidence $path) }
                $items += $artifact
            }
        } catch {
            Add-CompuTekCollectorWarning "Autorun registry root could not be read ($root): $($_.Exception.Message)"
        }
    }

    if (Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue) {
        try {
            foreach ($task in Get-ScheduledTask -ErrorAction Stop) {
                foreach ($action in @($task.Actions)) {
                    $execute = Get-CompuTekPropertyValue $action 'Execute'
                    $arguments = Get-CompuTekPropertyValue $action 'Arguments'
                    $command = (([string]$execute) + ' ' + ([string]$arguments)).Trim()
                    $path = Get-CompuTekExecutablePath $command
                    $artifact = New-CompuTekArtifact @{
                        ArtifactType = 'ScheduledTask'; Source = 'TaskScheduler'; Name = $task.TaskName
                        DisplayName = ($task.TaskPath + $task.TaskName); Path = $path; CommandLine = $command
                        TaskPath = $task.TaskPath
                        RemediationKind = 'DisableScheduledTask'
                    }
                    if ($path) { $artifact = Add-CompuTekFileFields $artifact (Get-CompuTekFileEvidence $path) }
                    $items += $artifact
                }
            }
        } catch {
            Add-CompuTekCollectorWarning "Scheduled tasks could not be fully enumerated: $($_.Exception.Message)"
        }
    } else {
        Add-CompuTekCollectorWarning 'Scheduled task cmdlets are unavailable.'
    }

    $startupFolders = New-Object System.Collections.Generic.List[string]
    $startupFolders.Add((Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Startup'))
    $profileErrors = @()
    foreach ($profile in Get-ChildItem (Join-Path $env:SystemDrive 'Users') -Directory -Force -ErrorAction SilentlyContinue -ErrorVariable +profileErrors) {
        $startupFolders.Add((Join-Path $profile.FullName 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'))
    }
    if ($profileErrors.Count -gt 0) { Add-CompuTekCollectorWarning "Some user profiles could not be enumerated for Startup folders ($($profileErrors.Count) errors)." }
    $shell = $null
    try { $shell = New-Object -ComObject WScript.Shell } catch {}
    foreach ($folder in @($startupFolders | Sort-Object -Unique)) {
        try {
            if (-not (Test-Path -LiteralPath $folder -ErrorAction Stop)) { continue }
            foreach ($file in Get-ChildItem -LiteralPath $folder -File -Force -ErrorAction Stop) {
                if ($file.Name -ieq 'desktop.ini') { continue }
                if ($file.Extension -notin @('.lnk','.url','.exe','.com','.bat','.cmd','.ps1','.vbs','.js','.wsf','.hta')) { continue }
                $startupInfo = Get-CompuTekStartupCommandInfo -File $file -ShortcutShell $shell
                $target = [string]$startupInfo.Target
                $command = [string]$startupInfo.AnalysisText
                $artifact = New-CompuTekArtifact @{
                    ArtifactType = 'StartupFile'; Source = 'StartupFolder'; Name = $file.Name
                    DisplayName = $file.Name; Path = $target; CommandLine = $command
                    SourcePath = $file.FullName
                    StartupTarget = $target; StartupArguments = [string]$startupInfo.Arguments
                    StartupReinstallRisk = [bool]$startupInfo.ReinstallRisk
                    HeuristicReason = if ($startupInfo.ReinstallRisk) {'Startup folder item can download or reinstall software at sign-in'} else {$null}
                    HeuristicConfidence = if ($startupInfo.ReinstallRisk) {'Medium'} else {$null}
                    LastWriteTimeUtc = $file.LastWriteTimeUtc; RemediationKind = 'QuarantineFile'
                }
                if ($target -and (Test-Path -LiteralPath $target -PathType Leaf)) {
                    $artifact = Add-CompuTekFileFields $artifact (Get-CompuTekFileEvidence $target)
                }
                $items += $artifact
            }
        } catch {
            Add-CompuTekCollectorWarning "Startup folder could not be read ($folder): $($_.Exception.Message)"
        }
    }
    return @($items)
}

function Get-CompuTekTargetedFileArtifacts {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Catalog,
        [int]$LookbackDays = 7,
        [switch]$DeepScan
    )

    $cutoff = (Get-Date).ToUniversalTime().AddDays(-1 * [Math]::Abs($LookbackDays))
    $roots = New-Object System.Collections.Generic.List[string]
    if ($DeepScan) {
        foreach ($volume in Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' -ErrorAction SilentlyContinue) {
            if ($volume.DeviceID) { $roots.Add(($volume.DeviceID + '\')) }
        }
    } else {
        $profileErrors = @()
        foreach ($profile in Get-ChildItem (Join-Path $env:SystemDrive 'Users') -Directory -Force -ErrorAction SilentlyContinue -ErrorVariable +profileErrors) {
            if (($profile.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
            foreach ($relative in @('AppData\Local','AppData\Roaming','Downloads','Desktop')) {
                $candidate = Join-Path $profile.FullName $relative
                if (Test-Path -LiteralPath $candidate -ErrorAction SilentlyContinue) { $roots.Add($candidate) }
            }
        }
        if ($profileErrors.Count -gt 0) { Add-CompuTekCollectorWarning "Some user profiles could not be enumerated for the targeted file scan ($($profileErrors.Count) errors)." }
        foreach ($candidate in @($env:ProgramData, (Join-Path $env:SystemRoot 'Temp'))) {
            if ($candidate -and (Test-Path -LiteralPath $candidate)) { $roots.Add($candidate) }
        }
    }

    $extensions = @('.exe','.com','.dll','.msi','.msix','.appx','.lnk','.bat','.cmd','.ps1','.vbs','.js','.zip','.rar','.7z')
    $portableDataRoot = if ($env:COMPUTEK_SCANNER_PORTABLE_ROOT) {
        Join-Path $env:COMPUTEK_SCANNER_PORTABLE_ROOT 'CompuTekData'
    } else { $null }
    $excludedPrefixes = @(
        (Join-Path $env:ProgramData 'CompuTek\RemoteScanner\Quarantine'),
        (Join-Path $env:ProgramData 'CompuTek\RemoteScanner\Cases'),
        (Join-Path $env:ProgramData 'CompuTek\PostScam\Cases'),
        $portableDataRoot
    ) | Where-Object {$_} | ForEach-Object { ([string]$_).TrimEnd('\').ToLowerInvariant() + '\' }
    $items = @()
    $seen = @{}
    $maxDepth = if ($DeepScan) { -1 } else { 5 }
    foreach ($root in @($roots | Sort-Object -Unique)) {
        Write-CompuTekScanStage -Message ("Inspecting files under {0} ({1})" -f $root,$(if($DeepScan){'full depth'}else{'targeted depth'}))
        $processed = 0
        $candidates = @(Get-CompuTekCandidateFilesSafe -Root $root -Extensions $extensions -MaxDepth $maxDepth)
        foreach ($file in $candidates) {
            Assert-CompuTekNotCancelled
            $processed++
            if ($processed -eq 1 -or $processed % 100 -eq 0 -or $processed -eq $candidates.Count) {
                Write-CompuTekScanStage -Message ("Checking file {0} of {1} under {2}" -f $processed,$candidates.Count,$root)
            }
            $lowerPath = $file.FullName.ToLowerInvariant()
            $excluded = $false
            foreach ($prefix in $excludedPrefixes) {
                if ($lowerPath.StartsWith($prefix)) { $excluded = $true; break }
            }
            if ($excluded) { continue }
            $key = $file.FullName.ToLowerInvariant()
            if ($seen.ContainsKey($key)) { continue }
            $seen[$key] = $true

            $artifact = New-CompuTekArtifact @{
                ArtifactType = 'File'; Source = if ($DeepScan) { 'DeepFileScan' } else { 'TargetedFileScan' }
                Name = $file.Name; DisplayName = $file.Name; FileName = $file.Name; Path = $file.FullName
                Length = $file.Length; CreationTimeUtc = $file.CreationTimeUtc; LastWriteTimeUtc = $file.LastWriteTimeUtc
                RemediationKind = 'QuarantineFile'
            }
            # Recent binaries need metadata regardless of the initial filename match.
            $recentExecutable = ($file.Extension -match '^\.(exe|com|dll|msi)$' -and $file.LastWriteTimeUtc -ge $cutoff)
            $inspectExecutableMetadata = ($file.Extension -match '^\.(exe|com|dll|msi)$' -and ($DeepScan -or $recentExecutable))
            if (-not $inspectExecutableMetadata) {
                $fastMatches = @(Find-CompuTekProductMatch -Catalog $Catalog -Evidence $artifact)
                if ($fastMatches.Count -eq 0) { continue }
            }

            if ($file.Extension -match '^\.(exe|com|dll|msi)$') {
                $artifact = Add-CompuTekFileFields $artifact (Get-CompuTekFileEvidence $file.FullName)
            }
            $matches = @(Find-CompuTekProductMatch -Catalog $Catalog -Evidence $artifact)
            if ($matches.Count -gt 0) {
                $items += $artifact
                continue
            }

            # Recent unsigned files alone are not remote-access findings. They are common in
            # installers, developer tools, application caches, and Temp folders. Renamed known
            # remote tools are still detected above from their embedded file metadata. Unknown
            # services, persistence, and network-connected processes remain covered by the
            # higher-signal collectors below.
        }
    }
    return @($items)
}

function Get-CompuTekNativeFeatureArtifacts {
    [CmdletBinding()]
    param()
    $items = @()

    try {
        $terminal = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -ErrorAction Stop
        if ($terminal.fDenyTSConnections -eq 0) {
            $items += New-CompuTekArtifact @{
                ArtifactType = 'NativeFeature'; Source = 'WindowsConfiguration'; Name = 'Windows Remote Desktop'
                DisplayName = 'Windows Remote Desktop is enabled'; ProductName = 'Windows Remote Desktop (RDP)'
                RegistryPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
                HeuristicReason = 'fDenyTSConnections=0'; RemediationKind = 'DisableNativeFeature'
            }
        }
    } catch {}
    try {
        $assistance = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' -ErrorAction Stop
        if ($assistance.fAllowToGetHelp -eq 1 -or $assistance.fAllowFullControl -eq 1) {
            $items += New-CompuTekArtifact @{
                ArtifactType = 'NativeFeature'; Source = 'WindowsConfiguration'; Name = 'Windows Remote Assistance'
                DisplayName = 'Windows Remote Assistance is enabled'; ProductName = 'Windows Remote Assistance'
                RegistryPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance'
                HeuristicReason = 'Remote Assistance policy permits connections'; RemediationKind = 'DisableNativeFeature'
            }
        }
    } catch {}
    try {
        $winrm = Get-CimInstance Win32_Service -Filter "Name='WinRM'" -ErrorAction Stop
        if ($winrm -and $winrm.State -eq 'Running') {
            $items += New-CompuTekArtifact @{
                ArtifactType = 'NativeFeature'; Source = 'WindowsConfiguration'; Name = 'Windows Remote Management'
                DisplayName = 'Windows Remote Management service is running'; ProductName = 'Windows Remote Management (WinRM)'
                ServiceState = $winrm.State; ServiceStartMode = $winrm.StartMode; RemediationKind = 'DisableNativeFeature'
            }
        }
    } catch {}
    return @($items)
}

function ConvertTo-CompuTekFinding {
    param($Artifact, $Match, [string]$Disposition, [string]$Confidence, [string]$EvidenceText)
    $product = if ($Match) { $Match.Product } else { $null }
    return [pscustomobject][ordered]@{
        ProductId            = if ($product) { $product.id } else { 'unknown' }
        ProductName          = if ($product) { $product.name } else { 'Unknown suspicious remote-capable artifact' }
        Category             = if ($product) { $product.category } else { 'unknown' }
        Confidence           = $Confidence
        Disposition          = $Disposition
        Evidence             = $EvidenceText
        ArtifactType         = $Artifact.ArtifactType
        Source               = $Artifact.Source
        Name                 = $Artifact.Name
        DisplayName          = $Artifact.DisplayName
        Path                 = $Artifact.Path
        CommandLine          = $Artifact.CommandLine
        ProductMetadata      = $Artifact.ProductName
        FileDescription      = $Artifact.FileDescription
        CompanyName          = $Artifact.CompanyName
        OriginalFilename     = $Artifact.OriginalFilename
        Signer               = $Artifact.Signer
        SignatureStatus      = $Artifact.SignatureStatus
        FileVersion          = $Artifact.FileVersion
        SHA256               = $Artifact.SHA256
        Publisher            = $Artifact.Publisher
        DisplayVersion       = $Artifact.DisplayVersion
        RegistryPath         = $Artifact.RegistryPath
        RegistryValueName    = $Artifact.RegistryValueName
        UninstallString      = $Artifact.UninstallString
        QuietUninstallString = $Artifact.QuietUninstallString
        InstallLocation      = $Artifact.InstallLocation
        PackageName          = $Artifact.PackageName
        PackageFullName      = $Artifact.PackageFullName
        StoreProductIds      = if ($product) { @(ConvertTo-CompuTekArray (Get-CompuTekPropertyValue $product 'storeProductIds')) } else { @() }
        TaskPath             = $Artifact.TaskPath
        SourcePath           = $Artifact.SourcePath
        StartupTarget        = $Artifact.StartupTarget
        StartupArguments     = $Artifact.StartupArguments
        StartupReinstallRisk = [bool]$Artifact.StartupReinstallRisk
        HeuristicReason      = $Artifact.HeuristicReason
        ProcessId            = $Artifact.ProcessId
        ServiceState         = $Artifact.ServiceState
        ServiceStartMode     = $Artifact.ServiceStartMode
        ConnectionCount      = $Artifact.ConnectionCount
        RemoteEndpoints      = @($Artifact.RemoteEndpoints)
        CreationTimeUtc      = $Artifact.CreationTimeUtc
        LastWriteTimeUtc     = $Artifact.LastWriteTimeUtc
        RemediationKind      = $Artifact.RemediationKind
    }
}

function Invoke-CompuTekRemoteAccessScan {
    [CmdletBinding()]
    param(
        [string]$CatalogPath = $script:DefaultCatalogPath,
        [int]$LookbackDays = 7,
        [switch]$DeepScan,
        [switch]$IncludeHashes,
        [hashtable]$Snapshot
    )

    Assert-CompuTekNotCancelled
    $started = (Get-Date).ToUniversalTime()
    $script:CollectorWarnings.Clear()
    $script:CollectorFailures.Clear()
    $errors = New-Object System.Collections.Generic.List[string]
    $findings = New-Object System.Collections.Generic.List[object]
    $artifacts = New-Object System.Collections.Generic.List[object]
    Write-CompuTekScanStage -Message 'Step 1 of 10 - validating the remote-software catalog'
    $catalog = Get-CompuTekCatalog -Path $CatalogPath

    $connectionMap = @{}
    Write-CompuTekScanStage -Message 'Step 2 of 10 - mapping active network connections'
    try { $connectionMap = Get-CompuTekTcpProcessMap -Snapshot $Snapshot } catch [OperationCanceledException] { throw } catch { $errors.Add("TCP connection inventory failed: $($_.Exception.Message)") }

    $collectorNumber = 2
    foreach ($collector in @(
        @{Name='uninstall registry'; Run={ Get-CompuTekUninstallArtifacts }},
        @{Name='AppX packages'; Run={ Get-CompuTekAppxArtifacts }},
        @{Name='services'; Run={ Get-CompuTekServiceArtifacts }},
        @{Name='processes'; Run={ Get-CompuTekProcessArtifacts -ConnectionMap $connectionMap -Snapshot $Snapshot }},
        @{Name='persistence'; Run={ Get-CompuTekPersistenceArtifacts }},
        @{Name='native remote features'; Run={ Get-CompuTekNativeFeatureArtifacts }},
        @{Name='targeted files'; Run={ Get-CompuTekTargetedFileArtifacts -Catalog $catalog -LookbackDays $LookbackDays -DeepScan:$DeepScan }}
    )) {
        Assert-CompuTekNotCancelled
        $collectorNumber++
        Write-CompuTekScanStage -Message ("Step {0} of 10 - collecting {1}" -f $collectorNumber,$collector.Name)
        try {
            $batch = @(& $collector.Run)
            if ($null -ne $Snapshot -and $collector.Name -in 'persistence','uninstall registry') {
                $Snapshot[$collector.Name] = $batch
            }
            foreach ($artifact in $batch) { if ($artifact) { $artifacts.Add($artifact) } }
        } catch [OperationCanceledException] {
            throw
        } catch {
            $errors.Add("$($collector.Name) inventory failed: $($_.Exception.Message)")
        }
    }
    foreach ($failure in @($script:CollectorFailures)) {
        if (-not $errors.Contains($failure)) { $errors.Add($failure) }
    }
    Write-CompuTekScanStage -Message ("Step 10 of 10 - analyzing {0} collected artifacts" -f $artifacts.Count)
    $dedupe = @{}
    $processed = 0
    foreach ($artifact in $artifacts) {
        $processed++
        if ($processed % 100 -eq 0 -or $processed -eq $artifacts.Count) {
            Write-CompuTekScanStage -Message ("Analyzed {0} of {1} artifacts" -f $processed,$artifacts.Count)
        }
        Assert-CompuTekNotCancelled
        if ($IncludeHashes -and $artifact.Path -and -not $artifact.SHA256 -and (Test-Path -LiteralPath $artifact.Path -PathType Leaf)) {
            $withHash = Get-CompuTekFileEvidence -Path $artifact.Path -IncludeHash
            if ($withHash.SHA256) { $artifact.SHA256 = $withHash.SHA256 }
        }

        $matches = @(Find-CompuTekProductMatch -Catalog $catalog -Evidence $artifact)
        $actionableMatches = @($matches | Where-Object {$_.Product.category -ne 'native-feature'})
        # A broad family name can match the same artifact as a more specific product
        # (for example, LogMeIn Rescue also contains the word LogMeIn). Cataloged
        # precedence keeps that artifact from becoming two apparent installations.
        $supersededProductIds = @{}
        foreach ($match in $actionableMatches) {
            foreach ($supersededId in @(ConvertTo-CompuTekArray (Get-CompuTekPropertyValue $match.Product 'supersedesProductIds'))) {
                if ($supersededId) { $supersededProductIds[[string]$supersededId] = $true }
            }
        }
        if ($supersededProductIds.Count -gt 0) {
            $actionableMatches = @($actionableMatches | Where-Object {-not $supersededProductIds.ContainsKey([string]$_.Product.id)})
        }
        foreach ($match in $actionableMatches) {
            $disposition = 'KnownRemoteAccessSoftware'
            $evidenceText = (@($match.Reasons) -join '; ')
            $finding = ConvertTo-CompuTekFinding $artifact $match $disposition $match.Strength $evidenceText
            $key = ("{0}|{1}|{2}|{3}" -f $finding.ProductId,$finding.ArtifactType,$finding.Name,$finding.Path).ToLowerInvariant()
            if (-not $dedupe.ContainsKey($key)) { $dedupe[$key] = $true; $findings.Add($finding) }
        }

        if ($actionableMatches.Count -gt 0) { continue }
        if ($matches.Count -gt 0) {
            # Built-in Windows remote features, signed Microsoft tasks, and ordinary
            # configuration are not removal findings. Post-Scam event evidence handles
            # actual RDP/Quick Assist/WinRM use. Only a native-named persistence item in
            # a user-writable location is allowed to fall through to the unknown-artifact
            # safety heuristics below.
            $nativeNamedHighRisk = (
                $artifact.ArtifactType -in @('Service','RunKey','ScheduledTask','StartupFile','Process') -and
                (Test-CompuTekUserWritablePath $artifact.Path)
            )
            if (-not $nativeNamedHighRisk) { continue }
        }
        $reason = $null
        $confidence = $null
        if ($artifact.ArtifactType -eq 'Service' -and (Test-CompuTekUserWritablePath $artifact.Path)) {
            $reason = 'Service executable is in a user-writable AppData, Downloads, Desktop, or Temp location'
            $confidence = 'High'
        } elseif ($artifact.ArtifactType -eq 'Service' -and (Test-CompuTekProgramDataPath $artifact.Path) -and $artifact.SignatureStatus -notin @('Valid','Unknown')) {
            $reason = 'Unsigned or invalidly signed service executable is under ProgramData'
            $confidence = 'Medium'
        } elseif (
            $artifact.ArtifactType -in @('RunKey','ScheduledTask','StartupFile') -and
            (Test-CompuTekUserWritablePath $artifact.Path) -and
            -not (Test-CompuTekTrustedApplication -Path $artifact.Path -CompanyName $artifact.CompanyName -Signer $artifact.Signer -SignatureStatus $artifact.SignatureStatus -ArtifactType $artifact.ArtifactType -Name $artifact.Name -CommandLine $artifact.CommandLine)
        ) {
            $reason = 'Persistence launches an executable from a user-writable location'
            $confidence = if ($artifact.SignatureStatus -eq 'Valid') {'Low'} else {'Medium'}
        } elseif (
            $artifact.ArtifactType -eq 'Process' -and
            (Test-CompuTekUserWritablePath $artifact.Path) -and
            $artifact.ConnectionCount -gt 0 -and
            -not (Test-CompuTekTrustedApplication -Path $artifact.Path -CompanyName $artifact.CompanyName -Signer $artifact.Signer -SignatureStatus $artifact.SignatureStatus -ArtifactType $artifact.ArtifactType -Name $artifact.Name -CommandLine $artifact.CommandLine)
        ) {
            $reason = 'Running executable in a user-writable location has active network connections'
            $confidence = 'Medium'
        } elseif ($artifact.HeuristicReason -and ([string]$artifact.Path -notmatch '(?i)\\AppData\\Local\\Microsoft\\WindowsApps\\')) {
            $reason = $artifact.HeuristicReason
            $confidence = $artifact.HeuristicConfidence
        }

        if ($reason) {
            $finding = ConvertTo-CompuTekFinding $artifact $null 'SuspiciousUnknown' $confidence $reason
            $key = ("unknown|{0}|{1}|{2}" -f $finding.ArtifactType,$finding.Name,$finding.Path).ToLowerInvariant()
            if (-not $dedupe.ContainsKey($key)) { $dedupe[$key] = $true; $findings.Add($finding) }
        }
    }

    $completed = (Get-Date).ToUniversalTime()
    $errorArray = $errors.ToArray()
    $warningArray = $script:CollectorWarnings.ToArray()
    $findingArray = $findings.ToArray()
    $startupInventory = @($artifacts | Where-Object {$_.ArtifactType -eq 'StartupFile'} | Sort-Object SourcePath)
    return [pscustomobject][ordered]@{
        SchemaVersion = 1
        CatalogVersion = $catalog.catalogVersion
        ComputerName = $env:COMPUTERNAME
        StartedAtUtc = $started
        CompletedAtUtc = $completed
        DeepScan = [bool]$DeepScan
        LookbackDays = $LookbackDays
        IsComplete = ($errors.Count -eq 0)
        Errors = $errorArray
        Warnings = $warningArray
        Findings = $findingArray
        StartupInventory = $startupInventory
        Stats = [pscustomobject]@{
            ArtifactsInspected = $artifacts.Count
            Findings = $findings.Count
            KnownProducts = @($findingArray | Where-Object {$_.Disposition -eq 'KnownRemoteAccessSoftware'} | Select-Object -ExpandProperty ProductId -Unique).Count
            NativeFeatures = @($findingArray | Where-Object {$_.Disposition -eq 'RemoteFeatureEnabledOrInstalled'} | Select-Object -ExpandProperty ProductId -Unique).Count
            SuspiciousUnknown = @($findingArray | Where-Object {$_.Disposition -eq 'SuspiciousUnknown'}).Count
            StartupItems = $startupInventory.Count
            StartupReinstallRisks = @($startupInventory | Where-Object {$_.StartupReinstallRisk}).Count
            CollectorErrors = $errors.Count
            CollectorWarnings = $warningArray.Count
        }
    }
}

function Export-CompuTekScanReport {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Scan,
        [Parameter(Mandatory)][string]$Directory,
        [string]$BaseName = 'RemoteAccessScan'
    )

    if (-not (Test-Path -LiteralPath $Directory)) {
        New-Item -Path $Directory -ItemType Directory -Force -ErrorAction Stop | Out-Null
    }
    $jsonPath = Join-Path $Directory ($BaseName + '.json')
    $csvPath = Join-Path $Directory ($BaseName + '.csv')
    $startupJsonPath = Join-Path $Directory ($BaseName + '.StartupItems.json')
    $startupCsvPath = Join-Path $Directory ($BaseName + '.StartupItems.csv')
    $Scan | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $jsonPath -Encoding UTF8
    @($Scan.Findings) | Select-Object ProductId,ProductName,Category,Confidence,Disposition,Evidence,ArtifactType,Source,Name,Path,SourcePath,TaskPath,CommandLine,DisplayVersion,FileVersion,OriginalFilename,CompanyName,Signer,SignatureStatus,RegistryPath,PackageFullName,@{Name='StoreProductIds';Expression={@($_.StoreProductIds) -join ';'}},ServiceState,ServiceStartMode,ConnectionCount,@{Name='RemoteEndpoints';Expression={@($_.RemoteEndpoints) -join ';'}} | Export-Csv -LiteralPath $csvPath -NoTypeInformation -Encoding UTF8
    $startupItems = @($Scan.StartupInventory)
    ConvertTo-Json -InputObject $startupItems -Depth 7 | Set-Content -LiteralPath $startupJsonPath -Encoding UTF8
    $startupColumns = @('Name','SourcePath','StartupTarget','StartupArguments','StartupReinstallRisk','HeuristicReason','CommandLine','LastWriteTimeUtc','OriginalFilename','CompanyName','Signer','SignatureStatus')
    if ($startupItems.Count -gt 0) {
        $startupItems | Select-Object $startupColumns | Export-Csv -LiteralPath $startupCsvPath -NoTypeInformation -Encoding UTF8
    } else {
        ('"' + ($startupColumns -join '","') + '"') | Set-Content -LiteralPath $startupCsvPath -Encoding UTF8
    }
    $summaryPath = Join-Path $Directory ($BaseName + '.Summary.txt')
    $complete = Get-CompuTekPropertyValue $Scan 'IsComplete'
    $summary = @(
        "CompuTek | $BaseName | $(Get-Date -Format s)"
        if ($complete -eq $true) { 'Collection complete' } else { 'INCOMPLETE OR UNKNOWN - Review collection errors before clearing this device.' }
        'Confirm customer authorization and preserve approved management or VPN access before removal.'
        'An installed tool alone does not establish misuse. Compare the verification scan after cleanup.'
        ''
        foreach ($group in @($Scan.Findings | Group-Object ProductName,Disposition | Sort-Object Name)) {
            "$($group.Name) - $($group.Count) observations"
            foreach ($item in $group.Group) {
                $location = Get-CompuTekPropertyValue $item 'Path'
                if ($location) { "  $location" }
            }
        }
        if (@($Scan.Findings).Count -eq 0) { 'No matching observations.' }
        foreach ($key in 'Errors','Warnings') {
            foreach ($note in (Get-CompuTekPropertyValue $Scan $key)) { if ($note) { "$key - $note" } }
        }
    )
    $summary | Set-Content -LiteralPath $summaryPath -Encoding UTF8 -ErrorAction Stop
    return [pscustomobject]@{Json=$jsonPath;Csv=$csvPath;StartupJson=$startupJsonPath;StartupCsv=$startupCsvPath;Summary=$summaryPath}
}

function Split-CompuTekUninstallCommand {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Command)
    $expanded = [Environment]::ExpandEnvironmentVariables($Command.Trim())
    if ($expanded -match '(?i)msiexec(?:\.exe)?\s+.*?({[0-9a-f-]{36}})') {
        return [pscustomobject]@{FilePath='msiexec.exe';Arguments=@('/x',$Matches[1],'/qn','/norestart');Kind='MSI'}
    }
    if ($expanded -match '^\s*"([^"]+\.exe)"\s*(.*)$') {
        return [pscustomobject]@{FilePath=$Matches[1];Arguments=@($Matches[2]);Kind='EXE'}
    }
    if ($expanded -match '^\s*(.+?\.exe)\s*(.*)$') {
        return [pscustomobject]@{FilePath=$Matches[1].Trim();Arguments=@($Matches[2]);Kind='EXE'}
    }
    $parts = $expanded -split '\s+',2
    return [pscustomobject]@{FilePath=$parts[0];Arguments=if($parts.Count -gt 1){@($parts[1])}else{@()};Kind='EXE'}
}

function Invoke-CompuTekUninstallCommand {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Command,
        [ValidateRange(10,900)][int]$TimeoutSeconds = 90
    )
    $parsed = Split-CompuTekUninstallCommand -Command $Command
    $filePath = $parsed.FilePath
    if (-not (Test-Path -LiteralPath $filePath -PathType Leaf)) {
        $resolved = Get-Command $filePath -ErrorAction SilentlyContinue
        if ($resolved) { $filePath = $resolved.Source } else { throw "Uninstaller executable was not found: $($parsed.FilePath)" }
    }
    $arguments = @($parsed.Arguments | Where-Object { $_ -ne $null -and $_ -ne '' })
    if ([IO.Path]::GetFileName($filePath) -match '(?i)^unins\d*\.exe$') {
        $argumentText = $arguments -join ' '
        if ($argumentText -notmatch '(?i)(?:^|\s)/SUPPRESSMSGBOXES(?:\s|$)') { $arguments += '/SUPPRESSMSGBOXES' }
        if ($argumentText -notmatch '(?i)(?:^|\s)/NORESTART(?:\s|$)') { $arguments += '/NORESTART' }
    }

    $startParameters = @{
        FilePath = $filePath
        PassThru = $true
        ErrorAction = 'Stop'
    }
    # Start-Process rejects an empty ArgumentList. Several valid registered
    # uninstallers (including Syncro) intentionally require no arguments.
    if ($arguments.Count -gt 0) { $startParameters.ArgumentList = $arguments }
    $process = Start-Process @startParameters
    $finished = $process.WaitForExit($TimeoutSeconds * 1000)
    if (-not $finished) {
        try { $process.Kill() } catch {}
        try { [void]$process.WaitForExit(5000) } catch {}
        return [pscustomobject]@{
            FilePath = $filePath
            Arguments = $arguments
            ExitCode = $null
            Success = $false
            RebootRequired = $false
            TimedOut = $true
            TimeoutSeconds = $TimeoutSeconds
        }
    }
    return [pscustomobject]@{
        FilePath = $filePath
        Arguments = $arguments
        ExitCode = $process.ExitCode
        Success = ($process.ExitCode -in @(0,1605,1614,1641,3010))
        RebootRequired = ($process.ExitCode -in @(1641,3010))
        TimedOut = $false
        TimeoutSeconds = $TimeoutSeconds
    }
}

function Test-CompuTekMsiRegistration {
    param([string]$QuietUninstallString,[string]$UninstallString)
    $command = if ([string]::IsNullOrWhiteSpace($QuietUninstallString)) { $UninstallString } else { $QuietUninstallString }
    return ($command -match '(?i)^\s*"?(?:[a-z]:\\windows\\(?:system32|syswow64)\\)?msiexec(?:\.exe)?"?\s+/[ix]\s*\{[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\}(?:\s|$)')
}

function Get-CompuTekRemovalStatus {
    param([object[]]$Findings)
    $ids = @($Findings | ForEach-Object { [string](Get-CompuTekPropertyValue $_ 'ProductId') } | Sort-Object -Unique)
    $yellow = 'Confirm ownership and the vendor removal procedure before selecting REMOVE.'
    $status = [pscustomobject]@{Label='VERIFICATION REQUIRED';Color='Yellow';Guidance=$yellow}
    if ($ids -contains 'komari-agent') {
        return [pscustomobject]@{Label='MANUAL REMOVAL';Color='Red';Guidance='Choose KEEP here. Follow the Komari Windows guide, then verify the service and files are gone.'}
    }
    if ($ids.Count -ne 1) { return $status }
    switch ($ids[0]) {
        'gorelo-rmm' { $status.Guidance='Confirm the managing provider and verify removal in Gorelo.' }
        'goto-term' { $status.Guidance='Check the publisher and path. Escalate uncertain identities.' }
        'itarian-rmm' { $status.Guidance='Confirm tenant ownership. Verify both the local agent and enrollment.' }
        'pdq-connect' { $status.Guidance='Confirm with the organization administrator. PDQ Deploy testing does not cover Connect.' }
    }
    if ($ids[0] -notin 'net-monitor-employees','pdq-deploy') { return $status }
    $status.Guidance='No matching tested MSI registration. Check version, publisher and uninstall method.'
    $installed = @($Findings | Where-Object { (Get-CompuTekPropertyValue $_ 'ArtifactType') -eq 'InstalledProgram' })
    if (-not $installed.Count) { return $status }
    foreach ($entry in $installed) {
        $isMsi = Test-CompuTekMsiRegistration (Get-CompuTekPropertyValue $entry 'QuietUninstallString') (Get-CompuTekPropertyValue $entry 'UninstallString')
        if (-not $isMsi -and (Get-CompuTekPropertyValue $entry 'MsiRegistration') -ne $true) { return $status }
        $name = [string](Get-CompuTekPropertyValue $entry 'Name')
        if ($ids[0] -eq 'pdq-deploy') {
            if ($name -notmatch '^PDQ Deploy(?:\s|$)' -or (Get-CompuTekPropertyValue $entry 'DisplayVersion') -notmatch '^20\.2\.32(?:\.0)?$') { return $status }
        } elseif ($name -notmatch '^Net Monitor for Employees\b') { return $status }
    }
    $scope = if ($ids[0] -eq 'pdq-deploy') { 'PDQ Deploy 20.2.32.0' } else { 'Net Monitor Console and Agent' }
    return [pscustomobject]@{Label='VERIFIED';Color='Green';Guidance="$scope MSI uninstall passed in Windows 11 Sandbox. Confirm authorization."}
}

function Write-CompuTekRemovalStatus {
    param([object[]]$Findings,[string]$Prefix='    ',[switch]$Compact)
    $status = Get-CompuTekRemovalStatus -Findings $Findings
    $text = "$Prefix[REMOVAL: $($status.Label)]"
    if (-not $Compact) { $text += " $($status.Guidance)" }
    Write-Host $text -ForegroundColor $status.Color
}

Export-ModuleMember -Function @(
    'Get-CompuTekRemovalStatus',
    'Write-CompuTekRemovalStatus',
    'Test-CompuTekMsiRegistration',
    'Assert-CompuTekNotCancelled',
    'Get-CompuTekCatalog',
    'Get-CompuTekExecutablePath',
    'Get-CompuTekSafeFileName',
    'Test-CompuTekUserWritablePath',
    'Test-CompuTekTrustedMicrosoftApplication',
    'Test-CompuTekTrustedApplication',
    'Test-CompuTekPathWithinRoots',
    'Get-CompuTekManagedIdentityStatus',
    'Get-CompuTekFileEvidence',
    'Get-CompuTekCandidateFilesSafe',
    'Find-CompuTekProductMatch',
    'Get-CompuTekUninstallArtifacts',
    'Get-CompuTekProcessArtifacts',
    'Get-CompuTekServiceArtifacts',
    'Get-CompuTekStartupCommandInfo',
    'Get-CompuTekPersistenceArtifacts',
    'Get-CompuTekTcpProcessMap',
    'Get-CompuTekEstablishedTcpConnections',
    'Invoke-CompuTekRemoteAccessScan',
    'Export-CompuTekScanReport',
    'Split-CompuTekUninstallCommand',
    'Invoke-CompuTekUninstallCommand'
)

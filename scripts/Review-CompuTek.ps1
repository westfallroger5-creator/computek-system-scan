[CmdletBinding()]
param([switch]$Quick,[switch]$NonInteractive,[string]$ReportPath)
$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot 'CompuTek.Scanner.Common.psm1') -Force
$timer=[Diagnostics.Stopwatch]::StartNew()
$root=Split-Path $PSScriptRoot -Parent
$machine=Join-Path $root "CompuTekData\$env:COMPUTERNAME"
function Show-Stage([string]$Text) {
    Write-Host ("[{0:mm\:ss}] {1}" -f $timer.Elapsed,$Text) -ForegroundColor Cyan
}
if ($Quick) {
    Show-Stage 'Quick check | Installed names, services and running processes only'

    $catalog=Get-CompuTekCatalog -Path (Join-Path $PSScriptRoot 'RemoteAccessSignatures.json')
    $records=[Collections.Generic.List[object]]::new()
    $warnings=[Collections.Generic.List[string]]::new()
    $hits=[Collections.Generic.List[object]]::new()
    $tokens=foreach ($p in $catalog.products) {
        foreach ($term in @($p.aliases)+@($p.executables)) { if ($term) { [regex]::Escape($term) } }
    }
    foreach ($product in $catalog.products) {
        foreach ($wildcard in $product.pathPatterns) {
            $literal=($wildcard -split '[*?]' | Sort-Object Length -Descending | Select-Object -First 1)
            if ($literal) { $tokens += [regex]::Escape($literal) }
        }
    }
    $filter=[regex]::new(($tokens -join '|'),[Text.RegularExpressions.RegexOptions]::IgnoreCase)
    Show-Stage '1/3  Reading machine and loaded-user registrations'
    $roots=@('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall','HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall')
    try {
        $me=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        foreach ($user in Get-ChildItem 'Registry::HKEY_USERS') {
            if ($user.PSChildName -match '^S-1-\d+(?:-\d+)+$' -and $user.PSChildName -ne $me) {
                $roots += "Registry::$($user.Name)\Software\Microsoft\Windows\CurrentVersion\Uninstall"
            }
        }
    } catch { $warnings.Add("Loaded-user list incomplete - $($_.Exception.Message)") }
    $roots += @($roots | Where-Object {$_ -notmatch 'WOW6432Node'} | ForEach-Object { $_ -replace '(?i)\\Software\\Microsoft', '\Software\WOW6432Node\Microsoft' })
    foreach ($key in ($roots | Sort-Object -Unique)) {
        try {
            if (-not (Test-Path -LiteralPath $key)) { continue }
            foreach ($entry in Get-ChildItem -LiteralPath $key) {
                $name=[string]$entry.GetValue('DisplayName')
                if ($name) {
                    $location=[string]$entry.GetValue('InstallLocation')
                    if (-not $location) { $location=Get-CompuTekExecutablePath ([string]$entry.GetValue('UninstallString')) }
                    $msi=Test-CompuTekMsiRegistration ($entry.GetValue('QuietUninstallString')) ($entry.GetValue('UninstallString'))
                    $records.Add(@('InstalledProgram',$name,$location,$entry.Name,$name,$entry.GetValue('DisplayVersion'),$msi))
                }
            }
        } catch { $warnings.Add("Registration inventory incomplete at $key - $($_.Exception.Message)") }
    }
    Show-Stage '2/3  Reading Windows services'
    $patterns=@($catalog.products | ForEach-Object {$_.servicePatterns} | Where-Object {$_})
    try {
        foreach ($svc in Get-CimInstance Win32_Service -Property Name,DisplayName,PathName) {
            $include=$filter.IsMatch("$($svc.Name) $($svc.DisplayName) $($svc.PathName)")
            if (-not $include) {
                foreach ($pattern in $patterns) {
                    if ($svc.Name -like $pattern -or $svc.DisplayName -like $pattern) { $include=$true; break }
                }
            }
            if ($include) { $records.Add(@('Service',$svc.Name,(Get-CompuTekExecutablePath $svc.PathName),'',$svc.DisplayName)) }
        }
    } catch { $warnings.Add("Service inventory incomplete - $($_.Exception.Message)") }
    Show-Stage '3/3  Reading running processes and checking the catalog'
    try {
        foreach ($proc in Get-CimInstance Win32_Process -Property Name,ExecutablePath) {
            $records.Add(@('Process',$proc.Name,$proc.ExecutablePath,''))
        }
    } catch { $warnings.Add("Process inventory incomplete - $($_.Exception.Message)") }
    foreach ($r in $records) {
        if ($r[0] -ne 'Service' -and -not $filter.IsMatch("$($r[1]) $($r[2])")) { continue }
        $row=[pscustomobject]@{ArtifactType=$r[0];Name=$r[1];DisplayName=if($r[4]){$r[4]}else{$r[1]};Path=$r[2];RegistryPath=$r[3];FileName=if($r[0] -eq 'Process'){$r[1]}else{''};PackageName='';CommandLine='';FileDescription='';ProductName='';OriginalFilename=''}
        foreach ($hit in Find-CompuTekProductMatch -Catalog $catalog -Evidence $row) {
            if ($hit.Product.category -eq 'native-feature') { continue }
            $hits.Add([pscustomobject]@{ProductName=$hit.Product.name;ProductId=$hit.Product.id;ArtifactType=$row.ArtifactType;Name=$row.Name;Path=$row.Path;RegistryPath=$row.RegistryPath;Evidence=$hit.Reasons;DisplayVersion=$r[5];MsiRegistration=($r[6] -eq $true)})
        }
    }
    $dest=Join-Path $machine 'Quick'
    [void][IO.Directory]::CreateDirectory($dest)
    $ReportPath=Join-Path $dest ("Quick-{0:yyyyMMdd-HHmmss-fff}.json" -f (Get-Date))
    [pscustomobject]@{Mode='Quick';IsComplete=$false;Warnings=$warnings.ToArray();Findings=$hits.ToArray()} | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $ReportPath -Encoding UTF8
    Show-Stage "Saved $ReportPath"
}
if (-not $ReportPath) {
    $reports=@(Get-ChildItem -LiteralPath $machine -File -Recurse -ErrorAction SilentlyContinue | Where-Object { $_.Name -in 'BeforeRemediation.json','AfterRemediation.json','RemoteAccessInventory.json','PostScamReport.html' -or $_.Name -like 'Quick-*.json' } | Sort-Object LastWriteTime -Descending)
    if (-not $reports.Count) { Write-Host 'No reports yet.'; exit 0 }
    for ($i=0;$i -lt $reports.Count;$i++) { Write-Host ("{0,3}   {1:yyyy-MM-dd HH:mm}   {2}" -f ($i+1),$reports[$i].LastWriteTime,$reports[$i].Name) }
    $n=0
    if (-not [int]::TryParse((Read-Host 'Report number or Enter to return'),[ref]$n) -or $n -lt 1 -or $n -gt $reports.Count) { exit 0 }
    $ReportPath=$reports[$n-1].FullName

}
if ($ReportPath -like '*.html') {
    $dir=Split-Path -Parent $ReportPath
    $summary=Join-Path $dir 'ActionableFindings.json'
    $gaps=Join-Path $dir 'CollectionGaps.txt'
    Write-Host 'POST-SCAM REVIEW | High priority first. Verify each item before changing settings.' -ForegroundColor Cyan
    if (Test-Path -LiteralPath $gaps) {
        foreach ($line in Get-Content -LiteralPath $gaps -Encoding UTF8) { if ($line) { Write-Host $line -ForegroundColor Red } }
    }
    if (Test-Path -LiteralPath $summary) {
        $findings=Get-Content -LiteralPath $summary -Raw -Encoding UTF8 | ConvertFrom-Json
        foreach ($item in $findings | Sort-Object @{Expression={if ($_.Severity -eq 'High'){0}else{1}}},Category) {
            $color=if ($item.Severity -eq 'High'){'Red'}else{'Yellow'}
            Write-Host ("[{0}] {1}  |  {2} ({3})" -f $item.Severity,$item.Category,$item.Name,$item.Occurrences) -ForegroundColor $color
        }
    }
    $journal=Join-Path $dir 'FixDecisions.jsonl'
    if (Test-Path -LiteralPath $journal) {
        Write-Host 'Post-scan actions | HTML shows the original evidence' -ForegroundColor Cyan
        try {
            $events=@(Get-Content -LiteralPath $journal -Encoding UTF8 | ForEach-Object { $_ | ConvertFrom-Json -ErrorAction Stop })
            foreach ($group in ($events | Group-Object Number)) {
                $last=$group.Group[-1]
                $color=if ($last.Status -eq 'Verified') {'Green'} elseif ($last.Status -in 'Unverified','Approved') {'Red'} else {'Gray'}
                $label=if ($last.Status -eq 'Approved') {'Approved, outcome unknown'} else {$last.Status}
                Write-Host ("[{0}] {1}" -f $label,$last.Action) -ForegroundColor $color
                if ($color -ne 'Gray') { Write-Host $last.Undo }
            }
        } catch { Write-Host "Incomplete action log. Review $journal manually." -ForegroundColor Yellow }
    }
    if (-not $NonInteractive -and (Read-Host 'Press O for the full HTML report or Enter to return') -eq 'O') { Invoke-Item -LiteralPath $ReportPath }
    exit 0
}
$data=Get-Content -LiteralPath $ReportPath -Raw -Encoding UTF8 | ConvertFrom-Json
if ($data.Mode -eq 'Quick') {
    Write-Host 'LIMITED | Name matches only. No file search, persistence review or signature checks. Run 1 for the full inventory.' -ForegroundColor Yellow
} elseif (-not $data.IsComplete) { Write-Host 'INCOMPLETE | Check collection errors before making decisions.' -ForegroundColor Red }
foreach ($issue in $data.Errors) { Write-Host $issue -ForegroundColor Red }
foreach ($note in $data.Warnings) { Write-Host $note -ForegroundColor Yellow }
$groups=@($data.Findings | Group-Object ProductName | ForEach-Object {
    $level=3
    foreach ($item in $_.Group) {
        if ($item.Disposition -eq 'SuspiciousUnknown' -or $item.SignatureStatus -eq 'HashMismatch' -or $item.StartupReinstallRisk) { $level=0 }
        elseif ($item.ArtifactType -in 'Process','Service','ScheduledTask','RunKey','StartupFile') { $level=[Math]::Min($level,1) }
        elseif ($item.ArtifactType -ne 'File') { $level=[Math]::Min($level,2) }
    }
    [pscustomobject]@{Level=$level;Name=$_.Name;Items=$_.Group}
} | Sort-Object Level,Name)
$labels='PRIORITY','ACTIVE / SERVICE','REGISTERED','FILE ONLY'
$colors='Red','Yellow','Cyan','Gray'
do {
    Write-Host ("{0} observations | {1} groups | Review priority does not establish misuse." -f @($data.Findings).Count,$groups.Count)
    for ($i=0;$i -lt $groups.Count;$i++) {
        $g=$groups[$i]
        Write-Host ("{0,2}  {1,-17} {2} ({3})" -f ($i+1),$labels[$g.Level],$g.Name,$g.Items.Count) -ForegroundColor $colors[$g.Level]
        Write-CompuTekRemovalStatus -Findings $g.Items
    }
    if ($NonInteractive -or $groups.Count -eq 0) { break }
    $pick=Read-Host 'Number for details, A for all, Enter to return'
    if (-not $pick) { break }
    $n=0
    if ($pick -eq 'A') { $selected=$groups }
    elseif ([int]::TryParse($pick,[ref]$n) -and $n -gt 0 -and $n -le $groups.Count) { $selected=@($groups[$n-1]) }
    else { continue }
    foreach ($g in $selected) {
        Write-Host $g.Name -ForegroundColor $colors[$g.Level]
        Write-CompuTekRemovalStatus -Findings $g.Items
        $g.Items | Select-Object ArtifactType,Name,DisplayVersion,Path,RegistryPath,ServiceState,SignatureStatus,Evidence | Format-List
    }
} while ($true)
if ($Quick -and $warnings.Count) { exit 3 }

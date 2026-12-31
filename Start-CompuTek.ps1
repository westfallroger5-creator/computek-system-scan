[CmdletBinding()]
param([switch]$Check)
$ErrorActionPreference = 'Stop'
$ps = Join-Path $PSHOME 'powershell.exe'
# The release builder pins these values in the distributed launcher.
$expectedFiles = @{}
function Assert-ReleaseFiles {
    foreach ($relative in $expectedFiles.Keys) {
        $file = Join-Path $PSScriptRoot $relative
        if (-not (Test-Path -LiteralPath $file -PathType Leaf) -or
            (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -ne $expectedFiles[$relative]) {
            throw "Package check failed for $relative. Stop and extract a verified copy."
        }
    }
}
Assert-ReleaseFiles
$tools = @{
    'F'='Review-CompuTek.ps1'
    'V'='Review-CompuTek.ps1'
    'C'='PostScam_SystemIntegrityScanner.ps1'
    '1'='FinalSystemCheck_CompuTek.ps1'
    '2'='IT_Technician_Toolbox.ps1'
    '3'='PostScam_SystemIntegrityScanner.ps1'
    '4'='PreClone.ps1'
    '5'='RemoteAccessScanAndRemove.ps1'
}
$toolNumbers = @('1','2','3','4','5')
$version = '1.7.7'
$folder = Join-Path $PSScriptRoot 'scripts'
if ($Check) {
    foreach ($name in @($tools.Values) + 'RemoteAccessScanAndRemove.ps1' + 'CompuTek.Scanner.Common.psm1') {
        $path = Join-Path $folder $name
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Missing $name" }
        $tokens=$null
        $errors=$null
        [void][Management.Automation.Language.Parser]::ParseFile($path,[ref]$tokens,[ref]$errors)
        if ($errors) { throw $errors[0].Message }
    }
    Import-Module (Join-Path $folder 'CompuTek.Scanner.Common.psm1') -Force
    $catalog = Get-CompuTekCatalog -Path (Join-Path $folder 'RemoteAccessSignatures.json')
    Write-Host "CompuTek $version | Scripts parsed | $($catalog.products.Count) catalog entries"
    exit 0
}
$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    $arguments = '-NoProfile -ExecutionPolicy Bypass -File "' + $PSCommandPath + '"'
    $child = Start-Process -FilePath $ps -ArgumentList $arguments -Verb RunAs -Wait -PassThru
    exit $child.ExitCode
}
$env:COMPUTEK_SCANNER_PORTABLE_ROOT = $PSScriptRoot
$env:COMPUTEK_SCANNER_APP = $null

function Show-Banner {
    Clear-Host
    Write-Host @'
  #####                                    #######
 #     #  ####  #    # #####  #    #          #    ###### #    #
 #       #    # ##  ## #    # #    #          #    #      #   #
 #       #    # # ## # #    # #    # #####    #    #####  ####
 #       #    # #    # #####  #    #          #    #      #  #
 #     # #    # #    # #      #    #          #    #      #   #
  #####   ####  #    # #       ####           #    ###### #    #
'@ -ForegroundColor Red
    Write-Host ('='*64) -ForegroundColor Blue
    Write-Host '             Compu-TEK | CT-Support Technician Toolbox'
    Write-Host '                        https://ctsupport.net'
    Write-Host "                       Version $version | $env:COMPUTERNAME"
    Write-Host ('='*64) -ForegroundColor Blue
}

function Get-ToolSelection {
    param([string]$Text)
    $value = ([string]$Text).Trim().ToUpperInvariant()
    if ($value -eq 'A') { return $toolNumbers }
    if ($value -in 'F','V','C') { return $value }
    if ($value -notmatch '^\d+(?:\s*[,; ]\s*\d+)*$') { throw 'Enter tool numbers, e.g. 1,3, or A.' }
    $numbers = @($value -split '[,; ]+' | Where-Object {$_})
    if (@($numbers | Where-Object {$_ -notin $toolNumbers}).Count) { throw 'Choose a tool number from 1 through 5.' }
    return @($numbers | Select-Object -Unique)
}

function Start-Tool {
    param([string]$Choice)
    Assert-ReleaseFiles
    $options = @(switch ($Choice) {
        '3' { '-OfferFixes'; '-LookbackDays'; '14' }
        '5' { '-ClassicReview' }
        'C' { '-Comprehensive' }
        'F' { '-Quick' }
    })
    $scriptPath = Join-Path $folder $tools[$Choice]
    if ($Choice -in 'F','V') {
        & $ps -NoProfile -ExecutionPolicy Bypass -File $scriptPath @options
        $code = $LASTEXITCODE
    } else {
        # The classic toolbox launches a separate PowerShell window. Wait so
        # multiple selected maintenance/scanner tools never run concurrently.
        $argLine = '-NoProfile -ExecutionPolicy Bypass -File "' + $scriptPath + '" ' + ($options -join ' ')
        $job = Start-Process -FilePath $ps -ArgumentList $argLine -Wait -PassThru -ErrorAction Stop
        $code = $job.ExitCode
    }
    if ($code -ne 0) { Write-Host "Review tool output (exit $code)." -ForegroundColor Yellow }
}

while ($true) {
    Show-Banner
    Write-Host "`nSelect a tool to run:`n" -ForegroundColor Cyan
    Write-Host '  1. Final System Check'
    Write-Host '  2. IT Technician Toolbox'
    Write-Host '  3. Post-Scam System Integrity Scanner'
    Write-Host '  4. Pre-Clone Preparation'
    Write-Host '  5. Remote Access Scan and Remove'
    Write-Host "`n  A. Run all five tools in order" -ForegroundColor Yellow
    Write-Host '  C. Comprehensive security scan (combined)' -ForegroundColor Cyan
    Write-Host '  F. Fast remote-access check    V. View saved results    R. Open reports'
    Write-Host "  X. Exit`n" -ForegroundColor Yellow
    $choice = (Read-Host 'Enter your choice (e.g. 3,5 or A)').Trim()
    if ($choice -in 'Q','X') { break }
    if ($choice -eq 'R') {
        $reports = Join-Path $PSScriptRoot 'CompuTekData'
        if (Test-Path -LiteralPath $reports) { Invoke-Item -LiteralPath $reports } else { Write-Host 'No reports yet.' }
        continue
    }
    try { $selected = @(Get-ToolSelection $choice) }
    catch { Write-Host $_.Exception.Message -ForegroundColor Yellow; [void](Read-Host 'Press Enter to continue'); continue }
    if ($choice -eq 'A' -and (Read-Host 'Some tools modify the computer. Type RUN ALL to launch one at a time, or Enter to cancel') -ne 'RUN ALL') { continue }
    foreach ($number in $selected) {
        Write-Host "Launching $($tools[$number])..." -ForegroundColor Cyan
        Start-Tool $number
    }
    [void](Read-Host 'Selected tools finished. Press Enter to return to menu')
}

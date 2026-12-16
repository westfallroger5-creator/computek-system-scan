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
    '1'='RemoteAccessScanAndRemove.ps1'
    '2'='PostScam_SystemIntegrityScanner.ps1'
    '3'='RemoteAccessScanAndRemove.ps1'
    '4'='IT_Technician_Toolbox.ps1'
    '5'='FinalSystemCheck_CompuTek.ps1'
    '6'='PreClone.ps1'
}
$folder = Join-Path $PSScriptRoot 'scripts'
if ($Check) {
    foreach ($name in @($tools.Values) + 'CompuTek.Scanner.Common.psm1') {
        $path = Join-Path $folder $name
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Missing $name" }
        $tokens=$null
        $errors=$null
        [void][Management.Automation.Language.Parser]::ParseFile($path,[ref]$tokens,[ref]$errors)
        if ($errors) { throw $errors[0].Message }
    }
    Import-Module (Join-Path $folder 'CompuTek.Scanner.Common.psm1') -Force
    $catalog = Get-CompuTekCatalog -Path (Join-Path $folder 'RemoteAccessSignatures.json')
    Write-Host "CompuTek 1.7.2 | Scripts parsed | $($catalog.products.Count) catalog entries"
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
while ($true) {
    Write-Host "`n  COMPUTEK    /    TECHNICIAN TOOLS    /    1.7.2" -ForegroundColor Cyan
    Write-Host "  $env:COMPUTERNAME    |    Administrator`n"
    Write-Host '  F   Fast check    | registrations, services, processes' -ForegroundColor Green
    Write-Host '  V   View results  | open a saved report without scanning' -ForegroundColor Cyan
    Write-Host '  1   Remote access inventory    (read only)'
    Write-Host '  2   Post-scam integrity review (read only)'
    Write-Host '  3   Scan and review removal    (interactive)' -ForegroundColor Yellow
    Write-Host '  4   Technician toolbox'
    Write-Host '  5   Final system check'
    Write-Host '  6   Pre-clone preparation'
    Write-Host "  R   Open reports folder`n  Q   Quit`n"
    $choice = (Read-Host 'Select a tool').Trim()
    if ($choice -eq 'Q') { break }
    if ($choice -eq 'R') {
        $reports = Join-Path $PSScriptRoot 'CompuTekData'
        if (Test-Path -LiteralPath $reports) { Invoke-Item -LiteralPath $reports } else { Write-Host 'No reports yet.' }
        continue
    }
    if (-not $tools.ContainsKey($choice)) { continue }
    Assert-ReleaseFiles
    $options = @()
    if ($choice -eq '3') {
        Write-Host 'LIVE REMOVAL | Verify authorization and protect the active support connection.' -ForegroundColor Yellow
        if ((Read-Host 'Type LIVE to continue or Enter to return') -ne 'LIVE') { continue }
    }
    if ($choice -eq '1') { $options += '-ReportOnly' }
    if ($choice -eq 'F') { $options += '-Quick' }
    $scriptPath = Join-Path $folder $tools[$choice]
    if ($choice -in '1','2','F') {
        $watch = [Diagnostics.Stopwatch]::StartNew()
        $oldTitle = $Host.UI.RawUI.WindowTitle
        try {
            $argLine = '-NoProfile -ExecutionPolicy Bypass -File "' + $scriptPath + '" ' + ($options -join ' ')
            $job = Start-Process -FilePath $ps -ArgumentList $argLine -NoNewWindow -PassThru
            while (-not $job.WaitForExit(1000)) {
                $Host.UI.RawUI.WindowTitle = "CompuTek | $($tools[$choice]) | $($watch.Elapsed.ToString('hh\:mm\:ss'))"
            }
            $code = $job.ExitCode
        } finally { $Host.UI.RawUI.WindowTitle = $oldTitle }
    } else {
        & $ps -NoProfile -ExecutionPolicy Bypass -File $scriptPath @options
        $code = $LASTEXITCODE
    }
    if ($code -ne 0) { Write-Host "Review tool output (exit $code)." -ForegroundColor Yellow }
}

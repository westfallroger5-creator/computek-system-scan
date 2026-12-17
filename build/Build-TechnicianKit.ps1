[CmdletBinding()]
param([string]$OutputDirectory=(Join-Path (Split-Path $PSScriptRoot -Parent) 'dist'))
$ErrorActionPreference='Stop'
$repo=Split-Path $PSScriptRoot -Parent
$kit=Join-Path $OutputDirectory 'CompuTek-1.7.4'
$zip="$kit.zip"
if ((Test-Path $kit) -or (Test-Path $zip)) {throw 'Use a fresh output directory to avoid shipping case data.'}
[void][IO.Directory]::CreateDirectory((Join-Path $kit 'scripts'))
$files=@('CompuTek.Scanner.Common.psm1','RemoteAccessSignatures.json','RemoteAccessScanAndRemove.ps1','Review-CompuTek.ps1','PostScam_SystemIntegrityScanner.ps1','FinalSystemCheck_CompuTek.ps1','IT_Technician_Toolbox.ps1','PreClone.ps1')
$entries=foreach ($name in $files) {
    $relative="scripts\$name"
    $dest=Join-Path $kit $relative
    Copy-Item -LiteralPath (Join-Path $repo $relative) -Destination $dest
    "    '$relative' = '$((Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash)'"
}
Copy-Item -LiteralPath (Join-Path $repo 'LICENSE'),(Join-Path $repo 'docs\TECHNICIAN.txt') -Destination $kit
$launcher=Join-Path $kit 'Start-CompuTek.ps1'
$source=Get-Content (Join-Path $repo 'Start-CompuTek.ps1') -Raw
if (-not $source.Contains('$expectedFiles = @{}')) {throw 'Missing release hash placeholder'}
$source.Replace('$expectedFiles = @{}',('$expectedFiles = @{' + "`r`n" + ($entries -join "`r`n") + "`r`n}")) | Set-Content $launcher -Encoding UTF8
$hash=(Get-FileHash $launcher).Hash
$bat=Get-Content (Join-Path $repo 'CompuTek.bat') -Raw
$verify=@"
set "CTSTART=%~dp0Start-CompuTek.ps1"
"%ps%" -NoProfile -NonInteractive -Command "if ((Get-FileHash -LiteralPath `$env:CTSTART -Algorithm SHA256 -ErrorAction Stop).Hash -ne '$hash') { exit 3 }"
if errorlevel 1 (
  echo STOP - Launcher verification failed. Use a trusted copy.
  if /i not "%~1"=="check" pause
  exit /b 3
)
"@
$marker='if /i "%~1"=="check" ('
if (-not $bat.Contains($marker)) {throw 'Missing BAT verification marker'}
$entry=Join-Path $kit 'CompuTek.bat'
$bat.Replace($marker,$verify+"`r`n"+$marker) | Set-Content $entry -Encoding ascii
& $entry check
if ($LASTEXITCODE) {throw 'Package validation failed'}
Compress-Archive -LiteralPath $kit -DestinationPath $zip
$sum=(Get-FileHash -LiteralPath $zip).Hash
"$sum  CompuTek-1.7.4.zip" | Set-Content "$zip.sha256" -Encoding ascii
Write-Host "$zip $sum"

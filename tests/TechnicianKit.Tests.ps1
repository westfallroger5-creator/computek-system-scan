[CmdletBinding()]
param([Parameter(Mandatory)][string]$PackageDirectory)
$ErrorActionPreference='Stop'
$path=(Resolve-Path -LiteralPath $PackageDirectory).Path
$root=Split-Path $PSScriptRoot -Parent
function Confirm-Check([bool]$Passed,[string]$Message) {
    if (-not $Passed) { throw "FAILED $Message" }
    Write-Host "PASS $Message"
}
$files=@(Get-ChildItem -LiteralPath $path -Recurse -Force -File)
Confirm-Check ($files.Count -eq 12) 'Expected 12 files in fresh package'
$allowed=@('CompuTek.bat','Start-CompuTek.ps1','LICENSE','TECHNICIAN.txt','scripts\CompuTek.Scanner.Common.psm1','scripts\RemoteAccessSignatures.json','scripts\RemoteAccessScanAndRemove.ps1','scripts\PostScam_SystemIntegrityScanner.ps1','scripts\Review-CompuTek.ps1','scripts\FinalSystemCheck_CompuTek.ps1','scripts\IT_Technician_Toolbox.ps1','scripts\PreClone.ps1')
foreach ($relative in $allowed) {
    $file=Join-Path $path $relative
    Confirm-Check (Test-Path -LiteralPath $file -PathType Leaf) $relative
    if ($relative -like 'scripts\*') {
        Confirm-Check ((Get-FileHash -LiteralPath $file).Hash -eq (Get-FileHash -LiteralPath (Join-Path $root $relative)).Hash) "Exact source $relative"
    }
}
$launcher=Join-Path $path 'Start-CompuTek.ps1'
$bat=Join-Path $path 'CompuTek.bat'
Confirm-Check ((Get-Content $bat -Raw).Contains((Get-FileHash $launcher).Hash)) 'Launcher hash pinned in BAT'
foreach ($item in Get-ChildItem -LiteralPath (Join-Path $path 'scripts') -File) {
    Confirm-Check ((Get-Content $launcher -Raw).Contains((Get-FileHash $item.FullName).Hash)) "Pinned $($item.Name)"
}
& $bat check
Confirm-Check ($LASTEXITCODE -eq 0) 'BAT check'
$scriptPath=Join-Path $path 'scripts\PostScam_SystemIntegrityScanner.ps1'
$ast=[Management.Automation.Language.Parser]::ParseFile($scriptPath,[ref]$null,[ref]$null)
$fn=$ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-CompuTekHistorySeverity'},$true)
. ([scriptblock]::Create($fn.Extent.Text))
$line=Get-Content $scriptPath|Where-Object {$_ -like '$suspiciousCommandRegex =*'}
. ([scriptblock]::Create($line))
Confirm-Check ((Get-CompuTekHistorySeverity 'Compress-Archive -Path C:\work -DestinationPath C:\work.zip') -eq 'Review') 'Plain local archive retained as review'
Confirm-Check ((Get-CompuTekHistorySeverity 'Compress-Archive -Path C:\work -DestinationPath \\share\work.zip') -eq 'High') 'Network archive retains priority'
Confirm-Check ((Get-CompuTekHistorySeverity 'Compress-Archive -Path C:\work -DestinationPath C:\work.zip; Write-Host test') -eq 'High') 'Compound command retains priority'

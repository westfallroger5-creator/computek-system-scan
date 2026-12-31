$ErrorActionPreference='Stop'
$root=Split-Path $PSScriptRoot -Parent
$launcher=Get-Content (Join-Path $root 'Start-CompuTek.ps1') -Raw
if (!$launcher.Contains("'1'='PostScam_SystemIntegrityScanner.ps1'") -or !$launcher.Contains('-Comprehensive') -or $launcher.Contains('-OfferFixes')) {throw 'Menu routes changed'}
$path=Join-Path $root 'scripts\PostScam_SystemIntegrityScanner.ps1'
$tree=[Management.Automation.Language.Parser]::ParseFile($path,[ref]$null,[ref]$null)
$node=$tree.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Show-PostScamFixes'},$true)
. ([scriptblock]::Create($node.Extent.Text))
$script:Gaps=@()
$items=@([pscustomobject]@{Kind='Proxy';Name='Fixture A';Server='localhost'},[pscustomobject]@{Kind='Proxy';Name='Fixture B';Server='localhost'})
function Read-CompuTekInput($Prompt) {return $script:answers.Dequeue()}
function Invoke-ReviewedPostScamFix($Fix) {
    if($script:history[-1].Status -ne 'Approved'){throw 'No recorded approval'}
    $script:changes+=$Fix.Name
    if($script:simulateFailure){throw 'Fixture changed'}
}
function Add-Content {
    param($LiteralPath,$Encoding,[Parameter(ValueFromPipeline)]$InputObject)
    process { $script:history+=($InputObject|ConvertFrom-Json) }
}
function Check-Decisions([string[]]$Replies,[string]$Expected,[string]$Outcomes,[bool]$Failure=$false){
    $script:answers=[Collections.Generic.Queue[string]]::new()
    foreach($reply in $Replies){$script:answers.Enqueue($reply)}
    $script:history=@()
    $script:changes=@()
    $script:fixFailed=$false
    $script:simulateFailure=$Failure
    Show-PostScamFixes -Items $items -Directory $PSScriptRoot
    if(($script:changes -join ',') -ne $Expected -or ($script:history.Status -join ',') -ne $Outcomes -or $script:fixFailed -ne $Failure){throw "Unexpected changes or outcomes for $Replies"}
    Write-Host "PASS decisions [$Replies]"
}
Check-Decisions @('') '' ''
Check-Decisions @('REVIEW','FIX ALL','FIX 1') '' 'Skipped,Skipped'
Check-Decisions @('REVIEW','','FIX 2') 'Fixture B' 'Skipped,Approved,Verified'
Check-Decisions @('REVIEW','FIX 1','Q') 'Fixture A' 'Approved,Verified,Stopped'
Check-Decisions @('REVIEW','FIX 1','FIX 2') 'Fixture A,Fixture B' 'Approved,Verified,Approved,Verified'
Check-Decisions @('REVIEW','FIX 1','') 'Fixture A' 'Approved,Unverified,Skipped' $true

# Revisiting the same case may offer skipped fixes, never replay approvals.
$script:handledFixes=@{}
Check-Decisions @('REVIEW','FIX 1','') 'Fixture A' 'Approved,Verified,Skipped'
Check-Decisions @('REVIEW','FIX 2') 'Fixture B' 'Approved,Verified'
Check-Decisions @() '' ''

$verify=$tree.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Show-RepairVerification'},$true)
. ([scriptblock]::Create($verify.Extent.Text))
$session=@{}
$script:fixFailed=$false
$script:handledFixes=@{1=[pscustomobject]@{Kind='Proxy';Name=[Security.Principal.WindowsIdentity]::GetCurrent().Name;Server='localhost';Pac=$null}}
function Get-ItemProperty {
    param($LiteralPath)
    if ($LiteralPath -cne 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings') {throw 'Unexpected proxy key'}
    [pscustomobject]@{ProxyEnable=$script:enabled;ProxyServer='localhost';AutoConfigURL=$null}
}
$script:enabled=0
Show-RepairVerification
if ($script:fixFailed) {throw 'Disabled proxy not verified'}
Write-Host 'PASS proxy recheck reads the correct key'
$script:enabled=1
Show-RepairVerification
if (!$script:fixFailed) {throw 'Re-enabled proxy not flagged'}
Write-Host 'PASS proxy recheck flags drift'

# Exercise review actions without making any changes to the test machine.
foreach ($name in 'Get-ScreenConnectServiceTargets','Get-CurrentScreenConnectService','Show-ScreenConnectServiceReview','Open-LiveHostsFile') {
    $fn=$tree.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name},$true)
    if (!$fn) { throw "Missing $name" }
    . ([scriptblock]::Create($fn.Extent.Text))
}
$script:services=@(
    [pscustomobject]@{Name='ScreenConnect Client (a)';DisplayName='ScreenConnect Client (a)';PathName='C:\Program Files\ScreenConnect Client (a)\ScreenConnect.ClientService.exe';State='Running';StartMode='Auto'},
    [pscustomobject]@{Name='ScreenConnect Client (b)';DisplayName='ScreenConnect Client (b)';PathName='C:\Missing\ScreenConnect.ClientService.exe';State='Stopped';StartMode='Disabled'},
    [pscustomobject]@{Name='ScreenConnect Client (c)';DisplayName='ScreenConnect Client (c)';PathName='C:\Other\ScreenConnect.ClientService.exe';State='Running';StartMode='Auto'},
    [pscustomobject]@{Name='SplashtopRemoteService';DisplayName='ScreenConnect Client';PathName='C:\Splashtop\service.exe';State='Running';StartMode='Auto'},
    [pscustomobject]@{Name='Syncro';DisplayName='Syncro';PathName='C:\Syncro\service.exe';State='Running';StartMode='Auto'}
)
function Get-CimInstance { param($ClassName,$ErrorAction) if ($ClassName -ne 'Win32_Service'){throw 'Unexpected query'}; $script:services }
$targets=@(Get-ScreenConnectServiceTargets)
if ($targets.Count -ne 3) { throw 'Service selector included unrelated software or missed a ScreenConnect instance' }
if ((Get-CurrentScreenConnectService $targets[1]).Name -ne $targets[1].Name) { throw 'Exact service lookup failed' }
$changed=$targets[1].PSObject.Copy(); $changed.PathName='C:\Different.exe'
$rejected=$false
try { Get-CurrentScreenConnectService $changed | Out-Null } catch { $rejected=$true }
if (!$rejected) { throw 'Changed service configuration was accepted' }
Write-Host 'PASS exact service identity, three separate ScreenConnect services, unrelated services excluded'
function Remove-ReviewedScreenConnectService ($Target,$BackupPath) {
    if ($script:history[-1].Status -ne 'Approved' -or $script:history[-1].Name -ne $Target.Name) { throw 'Missing exact approval' }
    $script:changes += $Target.Name
    if ($script:simulateFailure) { throw 'Service remains pending deletion' }
}
function Check-ServiceDecisions($Replies,$Expected,$Outcome,[bool]$Failure=$false) {
    $script:answers=[Collections.Generic.Queue[string]]::new()
    foreach($reply in $Replies){$script:answers.Enqueue($reply)}
    $script:history=@(); $script:changes=@(); $script:fixFailed=$false; $script:simulateFailure=$Failure
    Show-ScreenConnectServiceReview -Directory $PSScriptRoot
    if (($script:changes -join ',') -ne $Expected -or ($script:history.Status -join ',') -ne $Outcome -or $script:fixFailed -ne $Failure) { throw 'Unexpected exact service decision or verification result' }
}
Check-ServiceDecisions @('REMOVE ALL','','Q') '' ''
Check-ServiceDecisions @('REMOVE 1','','REMOVE 3') 'ScreenConnect Client (a),ScreenConnect Client (c)' 'Approved,ServiceRemovalVerified,Approved,ServiceRemovalVerified'
Check-ServiceDecisions @('','REMOVE 2','Q') 'ScreenConnect Client (b)' 'Approved,Unverified' $true
Write-Host 'PASS individual service approvals, no bulk deletion, verified and unverified outcomes'

function Test-Path {param($LiteralPath,$PathType,$ErrorAction) return $true}
function Copy-Item {param($LiteralPath,$Destination,$ErrorAction) $script:backedUp=$LiteralPath; $script:backupDestination=$Destination}
function Start-Process {param($FilePath,$ArgumentList,$Verb,$ErrorAction) $script:editor=$FilePath; $script:editorArgs=$ArgumentList; $script:editorVerb=$Verb}
Open-LiveHostsFile -Directory $PSScriptRoot
$expectedHosts=Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
if ($script:backedUp -ne $expectedHosts -or $script:editor -ne (Join-Path $env:SystemRoot 'System32\notepad.exe') -or $script:editorArgs -ne ('"{0}"' -f $expectedHosts) -or $script:editorVerb -ne 'RunAs') { throw 'The hosts action did not back up and open the exact live Windows hosts file with elevation' }
Write-Host 'PASS live hosts file backed up and opened with elevated Notepad; no automated edit'

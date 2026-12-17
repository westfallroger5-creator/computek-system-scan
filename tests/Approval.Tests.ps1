$ErrorActionPreference='Stop'
$root=Split-Path $PSScriptRoot -Parent
$launcher=Get-Content (Join-Path $root 'Start-CompuTek.ps1') -Raw
if ($launcher.Contains("'3'=") -or !$launcher.Contains('-ReviewFirst') -or !$launcher.Contains('-OfferFixes')) {throw 'Menu routes changed'}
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

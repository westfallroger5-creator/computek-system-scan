$ErrorActionPreference='Stop'
$root=Split-Path $PSScriptRoot -Parent
Import-Module (Join-Path $root 'scripts\CompuTek.Scanner.Common.psm1') -Force
function Check-Status($row,$color,$label) {
    $result=Get-CompuTekRemovalStatus -Findings @($row)
    $line=Write-CompuTekRemovalStatus -Findings @($row) 6>&1
    if ($result.Label -ne $label -or $result.Color -ne $color -or $line.MessageData.ForegroundColor -ne $color -or $line.MessageData.Message -notlike "*$label*") {throw "Unexpected status for $($row.ProductId)"}
    Write-Host "PASS $($row.ProductId) $color $label"
}
$msi='MsiExec.exe /X{11111111-2222-3333-4444-555555555555}'
$rows=@()
foreach($id in 'komari-agent','net-monitor-employees','pdq-deploy','pdq-connect','gorelo-rmm','goto-term','itarian-rmm','unknown'){
    $product=(Get-CompuTekCatalog).products | Where-Object id -eq $id
    $row=[pscustomobject]@{ProductId=$id;Name=$product.name;ArtifactType='InstalledProgram';DisplayVersion='20.2.32.0';UninstallString=$msi}
    if($id -eq 'komari-agent'){Check-Status $row Red 'MANUAL REMOVAL'}
    elseif($id -in 'net-monitor-employees','pdq-deploy'){Check-Status $row Green VERIFIED}
    else{Check-Status $row Yellow 'VERIFICATION REQUIRED'}
    $rows+=$row
}
$other=$rows[2].PSObject.Copy()
$other.DisplayVersion='21.0'
Check-Status $other Yellow 'VERIFICATION REQUIRED'
Check-Status @($rows[2],$other) Yellow 'VERIFICATION REQUIRED'
$other=$rows[1].PSObject.Copy()
$other.ArtifactType='File'
Check-Status $other Yellow 'VERIFICATION REQUIRED'
$other=$rows[2].PSObject.Copy()
$other|Add-Member QuietUninstallString 'C:\Vendor\Other.exe'
Check-Status $other Yellow 'VERIFICATION REQUIRED'
Check-Status ([pscustomobject]@{ProductId='pdq-deploy';ArtifactType='InstalledProgram';Name='PDQ Deploy';DisplayVersion='20.2.32';MsiRegistration=$true}) Green VERIFIED
$source=Get-Content (Join-Path $root 'scripts\RemoteAccessScanAndRemove.ps1') -Raw
$ast=[Management.Automation.Language.Parser]::ParseInput($source,[ref]$null,[ref]$null)
$fn=$ast.Find({param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'ConvertTo-CompuTekCandidateSelection'},$true)
. ([scriptblock]::Create($fn.Extent.Text))
# Execute only the decision loop. No scanner or remediation functions are loaded.
$loop=$ast.Find({param($node) $node -is [Management.Automation.Language.WhileStatementAst] -and $node.Extent.Text.Contains('$decisionConfirmation = Read-CompuTekInput')},$true)
if(!$loop -or $loop.Extent.Text -match 'Invoke-FullCandidateRemoval|Start-Process|Remove-Item'){throw 'Unexpected loop'}
$candidates=foreach($n in 1..3){[pscustomobject]@{Index=$n;Name=$rows[$n-1].Name;Findings=@($rows[$n-1]);DetectedVersion='20.2.32.0'}}
$protectedCandidates=@()
$script:answers=[Collections.Generic.Queue[string]]::new()
foreach($answer in 'KEEP NONE','REMOVE ALL','R','KEEP 1','REMOVE 2-3','YES'){$script:answers.Enqueue($answer)}
function Read-CompuTekInput($Prompt){
    if (!$script:answers.Count) {exit 2}
    Write-Host $Prompt
    return $script:answers.Dequeue()
}
$transcript=(& ([scriptblock]::Create($loop.Extent.Text)) 6>&1 | Out-String)
if($script:answers.Count -or $transcript -notmatch '(?s)MANUAL REMOVAL.*VERIFIED.*Which agent numbers should be removed.*Manual item selected.*Type YES' -or $transcript -notmatch '(?s)Manual item selected.*\[KEEP\s*\].*\[REMOVE\].*REMOVAL: VERIFIED'){throw $transcript}
Write-Host 'PASS pre-REMOVE status, confirmation, manual warning and re-entry'

# The classic menu defaults every unselected item to keep. Exercise the same
# decision loop, without loading any executable scanner or removal routines.
$ClassicReview=$true
$script:answers=[Collections.Generic.Queue[string]]::new()
foreach($answer in '2,3','R','3','YES'){$script:answers.Enqueue($answer)}
$transcript=(& ([scriptblock]::Create($loop.Extent.Text)) 6>&1 | Out-String)
if($script:answers.Count -or $transcript -notmatch '(?s)Enter number\(s\) to remove.*\[KEEP\s*\].*\[REMOVE\].*Type YES.*Enter number\(s\).*\[KEEP\s*\].*\[KEEP\s*\].*\[REMOVE\]'){throw $transcript}
if($transcript -match 'Which agent numbers should be kept'){throw 'Classic prompts required an unnecessary KEEP selection'}
Write-Host 'PASS classic numbered removal, unselected items kept, revision and final YES'

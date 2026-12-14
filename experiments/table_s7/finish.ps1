param([string]$Python='python')
$work=$PSScriptRoot
$py=$Python
if ((Get-Location).Path -ne $work) { throw 'Run from the new working directory' }
$ErrorActionPreference='Stop'
function Invoke-S7Step([string]$Step,[scriptblock]$Action) {
 $LogPath=Join-Path $work ($Step+'.log')
 & $Action *> $LogPath
 if ($LASTEXITCODE -ne 0){Get-Content -LiteralPath $LogPath -Tail 18;throw "Step failed $Step ($LASTEXITCODE)"}
 Get-Content -LiteralPath $LogPath -Tail 2
}
if (@(Get-ChildItem -Path 'build/*/ready.json' -File).Count -ne 16) {
 throw 'Expected sixteen completed test setups'
}
Invoke-S7Step 'run_final' {node --no-addons packages.cjs}
Invoke-S7Step 'pairing' {& ./verify.exe proofs}
Invoke-S7Step 'all_fields' {& ./verify_fields.exe proofs}
Invoke-S7Step 'audit' {& $py -B audit_packages.py}
Invoke-S7Step 'replay' {node --no-addons packages.cjs --check}
Start-Sleep -Seconds 2
if (!(Test-Path -LiteralPath 'signed_baseline.json')){Invoke-S7Step 'signed_times' {node --no-addons timing.cjs}}
Invoke-S7Step 'table' {& $py -B summary.py}

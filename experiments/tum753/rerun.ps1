param([Parameter(Mandatory)][string]$Repo,[Parameter(Mandatory)][string]$Compiler,
      [Parameter(Mandatory)][string]$Destination,[string]$Python='python',[Parameter(Mandatory)][string]$Evidence)
$ErrorActionPreference='Stop'
function Assert-TrialSuccess([string]$Stage) {if ($LASTEXITCODE -ne 0) {throw "Failed $Stage ($LASTEXITCODE)"}}
$root=(Resolve-Path -LiteralPath $Repo).Path
$env:ZKFW_SOURCE=(Resolve-Path -LiteralPath "$root/circom").Path
$env:ZKFW_NODE_MODULES=(Resolve-Path -LiteralPath "$root/node_modules").Path
$env:CIRCOM_NATIVE=(Resolve-Path -LiteralPath $Compiler).Path
$env:COMPILE_ONLY='1'
$env:GOMAXPROCS='16'
$env:GOMEMLIMIT='12GiB'
$env:RAYON_NUM_THREADS='4'
$env:PYTHONUTF8='1'
if ((& $env:CIRCOM_NATIVE --version|Out-String) -notmatch '2\.2\.3'){throw 'Use Circom 2.2.3'}
if ((Get-Content "$env:ZKFW_NODE_MODULES/snarkjs/package.json" -Raw | ConvertFrom-Json).version -ne '0.7.5'){throw 'Use snarkjs 0.7.5'}
if (Test-Path -LiteralPath $Destination){throw 'Use a fresh output folder'}
New-Item -ItemType Directory -Path $Destination | Out-Null
$dst=(Resolve-Path -LiteralPath $Destination).Path
$env:ACL_CAP=$dst
$env:ACL_CKPT=$dst
$env:ACL_PROVE="$dst/prove.exe"
foreach ($name in 'plan.cjs','run.cjs','check.cjs','search.cjs','make.cjs','threads.cjs','setups.ps1','semantics.py','summarize.py'){
 Copy-Item -LiteralPath "$PSScriptRoot/$name" -Destination $dst
}
foreach ($name in 'circuits','circomlib'){Copy-Item -LiteralPath "$env:ZKFW_SOURCE/$name" -Destination $dst -Recurse}
Copy-Item -LiteralPath "$env:ZKFW_SOURCE/shared/fw_replace1_N128_Q2_k4.circom" -Destination "$dst/circuits"
Copy-Item -LiteralPath "$root/experiments/histories/srs" -Destination $dst -Recurse
$archive=(Resolve-Path -LiteralPath $Evidence).Path
Push-Location -LiteralPath $dst
try {
 & $Python -B $PSScriptRoot/prepare.py $archive
 Assert-TrialSuccess 'fixed case from the normalized TUM source'
 Push-Location -LiteralPath "$dst/srs"
 try {
  go build -o ../benchkey.exe .
  Assert-TrialSuccess 'local test keys'
  go build -o ../prove.exe ./native
  Assert-TrialSuccess 'Go prover'
  go build -o ../verify.exe ./verify
  Assert-TrialSuccess 'Go verifier'
 }finally{Pop-Location}
 & ./setups.ps1 -Jobs @('pure_1024','ckpt_1024','freeze_1024_28','lock_1024_28','fc_1024','lc_1024','replace_1024')
 node plan.cjs *> plan.log
 Assert-TrialSuccess 'build paired inputs'
 & $Python -B semantics.py $root
 Assert-TrialSuccess 'exact semantics'
 node --expose-gc --max-old-space-size=6144 run.cjs *> trials.log
 Assert-TrialSuccess 'timing'
 & ./verify.exe proofs *> pairings.log
 Assert-TrialSuccess 'pairings'
 node check.cjs *> verify.log
 Assert-TrialSuccess 'signed transitions'
 node search.cjs *> search.log
 Assert-TrialSuccess 'search benchmark'
 & $Python -B summarize.py --write
 Assert-TrialSuccess 'summaries'
} finally {Pop-Location}

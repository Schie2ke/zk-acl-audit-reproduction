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
$env:ACL_CERT256=$dst
$env:ACL_CERT1024=$dst
$env:ACL_CKPT=$dst
$env:ACL_PROVE="$dst/prove.exe"
foreach ($name in 'audit.py','profiles.py','signed.cjs','offline.cjs','plan.cjs','run.cjs','check.cjs','make.cjs','threads.cjs','setups.ps1','semantics.py','summarize.py'){
 Copy-Item -LiteralPath "$PSScriptRoot/$name" -Destination $dst
}
foreach ($name in 'circuits','circomlib'){Copy-Item -LiteralPath "$env:ZKFW_SOURCE/$name" -Destination $dst -Recurse}
Copy-Item -LiteralPath "$env:ZKFW_SOURCE/shared/fw_replace1_N128_Q2_k4.circom" -Destination "$dst/circuits"
Copy-Item -LiteralPath "$root/experiments/histories/srs" -Destination $dst -Recurse
$archive=(Resolve-Path -LiteralPath $Evidence).Path
Push-Location -LiteralPath $dst
try {
 & $Python -B "$PSScriptRoot/prepare.py" $archive
 Assert-TrialSuccess 'fixed cases from the normalized TUM source'
 Push-Location -LiteralPath "$dst/srs"
 try {
  go build -o ../benchkey.exe .
  Assert-TrialSuccess 'local test keys'
  go build -o ../prove.exe ./native
  Assert-TrialSuccess 'Go prover'
  go build -o ../verify.exe ./verify
  Assert-TrialSuccess 'Go verifier'
 }finally{Pop-Location}
 foreach ($n in '256','1024'){
  & ./setups.ps1 -Jobs @("pure_$n","ckpt_$n","freeze_${n}_28","lock_${n}_28","fc_$n","lc_$n","replace_$n")
  $env:N=$n
  node --no-addons --require ./offline.cjs ./plan.cjs *> "plan_$n.log"
  Assert-TrialSuccess 'build paired inputs'
 }
 & $Python -B profiles.py --write
 Assert-TrialSuccess 'R1CS sizes'
 & $Python -B semantics.py $root
 Assert-TrialSuccess 'exact semantics'
 foreach ($n in '256','1024'){
  $env:N=$n
  node --no-addons --require ./offline.cjs ./signed.cjs
  Assert-TrialSuccess 'signed inputs'
  node --no-addons --require ./offline.cjs ./run.cjs > "run_$n.log"
  Assert-TrialSuccess 'timing'
 }
 & ./verify.exe proofs *> pairings.log
 Assert-TrialSuccess 'pairings'
 foreach ($n in '256','1024'){
  $env:N=$n
  node --no-addons --require ./offline.cjs ./check.cjs > "verify_$n.log"
  Assert-TrialSuccess 'signed transitions'
 }
 & $Python -B summarize.py --write
 Assert-TrialSuccess 'summaries'
 & $Python -B audit.py
 Assert-TrialSuccess 'paired table checks'
} finally {Pop-Location}

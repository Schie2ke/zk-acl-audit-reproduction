# PowerShell 7. Run in a fresh workspace. The input evidence remains read-only.
param(
 [Parameter(Mandatory)][string]$Repo,
 [Parameter(Mandatory)][string]$Destination,
 [string]$InputJson="$PSScriptRoot/../bench_cases.json",
 [string]$Compiler,[string]$CapacityAssets,[string]$CheckpointAssets,
 [string]$Python='python'
)
$ErrorActionPreference='Stop'
function Confirm-AclProcess([string]$Operation){if($LASTEXITCODE -ne 0){throw "$Operation failed with $LASTEXITCODE"}}
$repoPath=(Resolve-Path -LiteralPath $Repo).Path
$inputPath=(Resolve-Path -LiteralPath $InputJson).Path
$env:ZKFW_SOURCE="$repoPath/circom"
$env:ZKFW_NODE_MODULES="$repoPath/node_modules"
$env:PYTHONDONTWRITEBYTECODE='1'
$env:PYTHONUTF8='1'
$env:GOMAXPROCS='16'
$env:GOMEMLIMIT='12GiB'
$env:RAYON_NUM_THREADS='4'
if((Get-Content -LiteralPath "$env:ZKFW_NODE_MODULES/snarkjs/package.json" -Raw|ConvertFrom-Json).version -ne '0.7.5'){throw 'Requires snarkjs 0.7.5'}
if(Test-Path -LiteralPath $Destination){throw 'Choose a fresh output directory'}
if($CapacityAssets -and $CheckpointAssets){
 $env:ACL_CAP=(Resolve-Path -LiteralPath $CapacityAssets).Path
 $env:ACL_CKPT=(Resolve-Path -LiteralPath $CheckpointAssets).Path
}else{
 if(!$Compiler){throw 'Supply Circom 2.2.3 or both asset folders'}
 $env:CIRCOM_NATIVE=(Resolve-Path -LiteralPath $Compiler).Path
 if((& $env:CIRCOM_NATIVE --version|Out-String) -notmatch '2\.2\.3'){throw 'Requires Circom 2.2.3'}
}
New-Item -ItemType Directory -Path $Destination|Out-Null
$ds=(Resolve-Path -LiteralPath $Destination).Path
$source="$repoPath/experiments/histories"
foreach($file in 'plan.cjs','run.cjs','check.cjs','summarize.py','effect.py','citations.py'){Copy-Item -LiteralPath "$PSScriptRoot/$file" -Destination $ds}
New-Item -ItemType Directory -Path "$ds/static" | Out-Null
foreach($file in 'run.cjs','check.cjs','summarize.py'){Copy-Item -LiteralPath "$PSScriptRoot/static/$file" -Destination "$ds/static"}
Copy-Item -LiteralPath "$source/srs" -Destination $ds -Recurse
Copy-Item -LiteralPath $inputPath -Destination "$ds/bench_cases.json"
Push-Location -LiteralPath $ds
try{
 Push-Location -LiteralPath 'srs'
 try{
  go build -o ../prove.exe ./native
  Confirm-AclProcess 'native prover'
  go build -o ../verify.exe ./verify
  Confirm-AclProcess 'independent verifier'
  if(!$CapacityAssets -or !$CheckpointAssets){
   go build -o ../benchkey.exe .
   Confirm-AclProcess 'test key generator'
  }
 }finally{Pop-Location}
 $env:ACL_PROVE="$ds/prove.exe"
 node plan.cjs bench_cases.json *> plan.log
 Confirm-AclProcess 'construct inputs'
 $sizes=(Get-Content -LiteralPath plan.json -Raw|ConvertFrom-Json).N | Sort-Object -Descending -Unique
 if(!$CapacityAssets -or !$CheckpointAssets){
  $env:ACL_CAP=$ds
  $env:ACL_CKPT=$ds
  $env:COMPILE_ONLY='1'
  foreach($file in 'make.cjs','threads.cjs','setups.ps1'){Copy-Item -LiteralPath "$source/$file" -Destination $ds}
  foreach($folder in 'circuits','circomlib'){Copy-Item -LiteralPath "$env:ZKFW_SOURCE/$folder" -Destination $ds -Recurse}
  $jobs=@()
  foreach($n in $sizes){
   $jobs+=@("pure_$n","freeze_$($n)_28","lock_$($n)_28","ckpt_$n")
  }
  & ./setups.ps1 -Jobs $jobs *> setup.log
 }
 foreach($n in $sizes){
  node --expose-gc --max-old-space-size=6144 run.cjs $n *> "run_$n.log"
  Confirm-AclProcess "proofs $n"
 }
 & ./verify.exe proofs *> pairings.log
 Confirm-AclProcess 'independent verification'
 node check.cjs bench_cases.json *> check.log
 Confirm-AclProcess 'signature and input rechecks'
 & $Python -B summarize.py
 Confirm-AclProcess 'summary'
 & $Python -B effect.py bench_cases.json
 Confirm-AclProcess 'decision checks'
 & $Python -B citations.py
 Confirm-AclProcess 'coverage citation checks'
 Push-Location -LiteralPath "$ds/static"
 try{
  foreach($n in $sizes){
   node --expose-gc --max-old-space-size=6144 run.cjs $n *> "run_$n.log"
   Confirm-AclProcess "static proofs $n"
  }
  & ../verify.exe proofs *> pairings.log
  Confirm-AclProcess 'independent static verification'
  node check.cjs ../bench_cases.json *> check.log
  Confirm-AclProcess 'static signature and input rechecks'
  & $Python -B summarize.py
  Confirm-AclProcess 'static summary'
 }finally{Pop-Location}
}finally{Pop-Location}

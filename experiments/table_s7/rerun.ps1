param(
    [Parameter(Mandatory)][string]$Cases,
    [Parameter(Mandatory)][string]$Destination,
    [string]$Compiler = 'circom',
    [string]$Python = 'python'
)
$ErrorActionPreference='Stop'
$root = (Resolve-Path -LiteralPath "$PSScriptRoot/../..").Path
$casesPath = (Resolve-Path -LiteralPath $Cases).Path
$work = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Destination)
if ((Test-Path -LiteralPath $work) -or
    $work.StartsWith($root + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Choose a new directory outside the repository.'
}
foreach ($name in 'tables.json','bench_cases.json') {
    if (!(Test-Path -LiteralPath "$casesPath/$name" -PathType Leaf)) { throw "Missing $name in $casesPath" }
}
$py = (Get-Command $Python -CommandType Application | Select-Object -First 1).Source
$cc = (Get-Command $Compiler -CommandType Application | Select-Object -First 1).Source
function Assert-S7Success([string]$Step) {
    if ($LASTEXITCODE -ne 0) { throw "$Step failed ($LASTEXITCODE)" }
}
$previous = @{}
$settings = @{
    ROOT=$root
    ZKFW_SOURCE="$root/circom"
    ZKFW_NODE_MODULES="$root/node_modules"
    CIRCOM_NATIVE=$cc
    GOMAXPROCS='12'
    RAYON_NUM_THREADS='4'
    PYTHONUTF8='1'
}
New-Item -ItemType Directory -Path $work | Out-Null
try {
    foreach ($name in $settings.Keys) {
        $previous[$name] = [Environment]::GetEnvironmentVariable($name)
        [Environment]::SetEnvironmentVariable($name,$settings[$name])
    }
    foreach ($name in 'setup.py','fixtures.py','inputs.cjs','packages.cjs','audit_packages.py',
             'threads.cjs','timing.cjs','summary.py','verify_fields.go','finish.ps1') {
        Copy-Item -LiteralPath "$PSScriptRoot/$name" -Destination $work
    }
    Push-Location -LiteralPath $work
    try {
        & $py -B fixtures.py $casesPath
        Assert-S7Success 'Prepare TUM cases'
        Push-Location -LiteralPath "$root/experiments/histories/srs"
        try {
            go build -mod=readonly -o "$work/benchkey.exe" .
            Assert-S7Success 'Build setup utility'
            go build -mod=readonly -o "$work/prove.exe" ./native
            Assert-S7Success 'Build prover'
            go build -mod=readonly -o "$work/verify.exe" ./verify
            Assert-S7Success 'Build verifier'
            go build -mod=readonly -o "$work/verify_fields.exe" "$work/verify_fields.go"
            Assert-S7Success 'Build independent verifier'
        } finally { Pop-Location }
        & $py -B setup.py
        Assert-S7Success 'Circuit setup'
        & ./finish.ps1 -Python $py
    } finally { Pop-Location }
} finally {
    foreach ($name in $previous.Keys) { [Environment]::SetEnvironmentVariable($name,$previous[$name]) }
}

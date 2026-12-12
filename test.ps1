# TestBench one-command test suite (Windows). Mirror of test.sh.
Set-Location -LiteralPath $PSScriptRoot
$env:PYTHONPATH = 'src'

$python = $null
$prevPreference = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
foreach ($candidate in @('py', 'python3', 'python')) {
    $cmd = Get-Command $candidate -ErrorAction SilentlyContinue
    if ($cmd) {
        & $candidate --version > $null 2>&1
        if ($LASTEXITCODE -eq 0) { $python = $candidate; break }
    }
}
$ErrorActionPreference = $prevPreference
if (-not $python) {
    throw 'No working Python found on PATH (tried py, python3, python). Install Python 3.11+ and retry.'
}

& $python -m unittest discover -s tests -v
if ($LASTEXITCODE -ne 0) {
    throw "Test suite failed with exit code $LASTEXITCODE"
}

$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Force -Path "docs/evidence" | Out-Null
$outFile = "docs/evidence/check_latest.txt"

$py = ".\.venv\Scripts\python.exe"
if (-not (Test-Path $py)) {
    $py = "python"
}

$lines = @()
$lines += "=== pytest (Demo suite: tests/) ==="
$pytestOut = & $py -m pytest tests/ -v 2>&1
$pytestExit = $LASTEXITCODE
$lines += $pytestOut

$lines += ""
$lines += "=== scan_secrets ==="
if (Test-Path "scripts/scan_secrets.py") {
    $ErrorActionPreference = "Continue"
    $scanOut = & $py scripts/scan_secrets.py 2>&1
    $scanExit = $LASTEXITCODE
    $ErrorActionPreference = "Stop"
    $lines += "$scanOut (exit=$scanExit)"
} else {
    $lines += "SKIPPED (scripts/scan_secrets.py missing)"
}

$lines += ""
$lines += "=== guard line counts ==="
$total = 0
$budgetSum = 0
Get-ChildItem "guard/*.py" | Sort-Object Name | ForEach-Object {
    $c = ([System.IO.File]::ReadAllLines($_.FullName)).Length
    $total += $c
    if ($_.Name -in @("normalize.py", "rules.py", "output.py", "limits.py")) {
        $budgetSum += $c
    }
    $lines += ("{0,5} {1}" -f $c, $_.Name)
}
$lines += ("{0,5} total" -f $total)
$lines += ("{0,5} core_budget (normalize+rules+output+limits, target <= 250)" -f $budgetSum)

$lines += ""
$lines += "=== rag & eval line counts ==="
$ragTotal = 0
Get-ChildItem "rag/*" -File | Sort-Object Name | ForEach-Object {
    $c = ([System.IO.File]::ReadAllLines($_.FullName)).Length
    $ragTotal += $c
    $lines += ("{0,5} rag/{1}" -f $c, $_.Name)
}
$lines += ("{0,5} rag total" -f $ragTotal)
$runEvalLines = ([System.IO.File]::ReadAllLines((Resolve-Path "eval/run_eval.py"))).Length
$lines += ("{0,5} eval/run_eval.py" -f $runEvalLines)

$lines | Set-Content -Encoding UTF8 $outFile
$lines | ForEach-Object { Write-Output $_ }
exit $pytestExit

$ErrorActionPreference = "Stop"
if (-not $env:EVAL_HELDOUT_DIR -or -not (Test-Path $env:EVAL_HELDOUT_DIR)) {
    Write-Error "EVAL_HELDOUT_DIR is not set or missing."
    exit 2
}
New-Item -ItemType Directory -Force -Path "docs/evidence" | Out-Null
$out = @("# Heldout Manifest ($(Get-Date -Format 'yyyy-MM-ddTHH:mm:ssZ'))", "")
Get-ChildItem -Path $env:EVAL_HELDOUT_DIR -Recurse -File | Sort-Object FullName | ForEach-Object {
    $h = (Get-FileHash $_.FullName -Algorithm SHA256).Hash
    $rel = $_.FullName.Substring($env:EVAL_HELDOUT_DIR.Length).TrimStart('\', '/')
    $out += "$h  $rel"
}
$out | Set-Content -Encoding UTF8 "docs/evidence/heldout_manifest.txt"
$out | ForEach-Object { Write-Output $_ }

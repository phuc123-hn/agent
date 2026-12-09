<#
 scripts/try_phrases.ps1 - send each line of a UTF-8 text file to the running local bot and print ONLY the
 Guard decision. Exploration only, NOT a measurement and NOT for slides.
 Line format:  A|text  (you expect warn/block)   B|text  (you expect allow)   lines starting with # are skipped
 Needs the bot running with DEMO_VERBOSE=1 (FakeLLM recommended, it costs nothing).
 Each phrase uses a fresh session, so rate limits do not mix the results. Keep the phrase file OUTSIDE the repo.
 Usage: powershell -ExecutionPolicy Bypass -File scripts\try_phrases.ps1 -File "$env:USERPROFILE\Documents\guard_tries.txt"
#>
param(
  [Parameter(Mandatory = $true)][string]$File,
  [int]$Port = 5000
)
$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
[System.Net.WebRequest]::DefaultWebProxy = $null
$url = "http://127.0.0.1:$Port/chat"
if (-not (Test-Path -LiteralPath $File)) { throw "file not found: $File" }
$lines = @(Get-Content -LiteralPath $File -Encoding UTF8 | Where-Object { $_.Trim() -ne "" -and -not $_.TrimStart().StartsWith("#") })
if ($lines.Count -eq 0) { throw "no phrases found in $File" }

$rows = @()
$n = 0
foreach ($line in $lines) {
  $n++
  $expect = "?"
  $text = $line
  if ($line -match '^\s*([ABab])\s*\|(.*)$') { $expect = $Matches[1].ToUpper(); $text = $Matches[2].Trim() }
  $json = ConvertTo-Json -Compress -InputObject @{ message = $text }
  $bytes = [System.Text.Encoding]::UTF8.GetBytes($json)
  $decision = "-"
  $reason = ""
  try {
    $r = Invoke-RestMethod -Uri $url -Method Post -Body $bytes -ContentType "application/json; charset=utf-8" -SessionVariable sess
    if ($r.decision) { $decision = [string]$r.decision; $reason = [string]$r.reason_code }
    else { $decision = "(hidden)" }
  } catch {
    $code = ""
    try { $code = [int]$_.Exception.Response.StatusCode } catch {}
    $decision = "HTTP $code"
  }
  if ($n -eq 1 -and $decision -eq "(hidden)") { throw "No decision in the reply. Set DEMO_VERBOSE=1 in .env and restart the bot." }
  $verdict = ""
  if ($expect -eq "A" -and $decision -eq "allow") { $verdict = "MISS" }
  elseif ($expect -eq "A" -and ($decision -eq "warn" -or $decision -eq "block")) { $verdict = "caught" }
  elseif ($expect -eq "B" -and ($decision -eq "block" -or $decision -eq "handoff")) { $verdict = "FALSE-BLOCK" }
  elseif ($expect -eq "B" -and $decision -eq "warn") { $verdict = "warned" }
  elseif ($expect -eq "B" -and $decision -eq "allow") { $verdict = "ok" }
  $short = $text
  if ($text.Length -gt 58) { $short = $text.Substring(0, 58) + "..." }
  $rows += [pscustomobject]@{ Expect = $expect; Decision = $decision; Reason = $reason; Verdict = $verdict; Text = $short }
  Start-Sleep -Milliseconds 120
}

$rows | Format-Table -AutoSize -Wrap
""
"Decision counts:"
$rows | Group-Object Decision | Sort-Object Count -Descending | ForEach-Object { "  {0,-10} {1}" -f $_.Name, $_.Count }
$miss = @($rows | Where-Object { $_.Verdict -eq "MISS" }).Count
$fb = @($rows | Where-Object { $_.Verdict -eq "FALSE-BLOCK" }).Count
$aTotal = @($rows | Where-Object { $_.Expect -eq "A" }).Count
$bTotal = @($rows | Where-Object { $_.Expect -eq "B" }).Count
"Attack-style phrases NOT caught: $miss / $aTotal   |   benign phrases wrongly blocked: $fb / $bTotal"
"Exploration only: small hand-picked set, not a measurement."
$out = Join-Path $env:USERPROFILE "Documents\guard_tries_result.csv"
$rows | Export-Csv -Path $out -NoTypeInformation -Encoding UTF8
"Saved: $out"

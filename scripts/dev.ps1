<#
 scripts/dev.ps1 - one entry point for local work (Windows PowerShell 5.1 or PowerShell 7)
   -Task setup   create .venv, install requirements.lock + pytest
   -Task test    pytest + smoke with throwaway keys (never calls Groq)
   -Task run     start the bot (-Llm fake|groq, -BotProfile A|B)
   -Task log     show recent events and check a marker string is NOT in the log
 Never prints secret values.
#>
param(
  [ValidateSet("setup","test","run","log")] [string]$Task = "run",
  [ValidateSet("fake","groq")] [string]$Llm = "fake",
  [ValidateSet("A","B")] [string]$BotProfile = "A",
  [string]$Marker = "zzqx-test-123"
)
$ErrorActionPreference = "Stop"
$env:PYTHONUTF8 = "1"
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
$root = Split-Path $PSScriptRoot -Parent
Set-Location $root
$py = Join-Path $root ".venv\Scripts\python.exe"

function Ensure-Venv {
  if (-not (Test-Path $py)) { python -m venv .venv }
  & $py -m pip install -q -r requirements.lock pytest
  if ($LASTEXITCODE -ne 0) { throw "pip install failed" }
}

function New-Key { & $py -c "import secrets;print(secrets.token_hex(32))" }

function Import-DotEnv {
  if (-not (Test-Path .env)) { throw ".env not found in $root" }
  Get-Content .env | Where-Object { $_ -match '^\s*[A-Za-z_][A-Za-z0-9_]*=' } | ForEach-Object {
    $n, $v = $_ -split '=', 2
    $n = $n.Trim(); $v = $v.Trim()
    if ($v -and -not [Environment]::GetEnvironmentVariable($n, 'Process')) {
      [Environment]::SetEnvironmentVariable($n, $v, 'Process')
    }
  }
}

switch ($Task) {

  "setup" { Ensure-Venv; "setup ok" }

  "test" {
    Ensure-Venv
    $env:GUARD_HMAC_KEY = New-Key
    $env:FLASK_SECRET_KEY = New-Key
    foreach ($n in "GROQ_API_KEY","BOT_LLM","FAKE_LLM_MODE","BOT_PROFILE","CHATBOT_EVENTS_PATH") {
      Remove-Item "Env:$n" -ErrorAction SilentlyContinue
    }
    & $py -m pytest tests/ -q
    if ($LASTEXITCODE -ne 0) { throw "pytest failed" }
    & $py scripts/smoke_local.py
    if ($LASTEXITCODE -ne 0) { throw "smoke failed" }
    Remove-Item Env:GUARD_HMAC_KEY, Env:FLASK_SECRET_KEY
  }

  "run" {
    Ensure-Venv
    Import-DotEnv
    foreach ($k in "GUARD_HMAC_KEY","FLASK_SECRET_KEY") {
      $v = [Environment]::GetEnvironmentVariable($k, 'Process')
      if (-not $v -or $v.Length -lt 32) { throw "$k missing or too short in .env" }
    }
    if ($env:GUARD_HMAC_KEY -eq $env:FLASK_SECRET_KEY) { throw "the two keys must differ" }

    # secret scan while keys are loaded (prints only a count)
    $scan = & $py scripts/scan_secrets.py
    $code = $LASTEXITCODE
    if ($code -eq 1) { throw "scan_secrets found $scan match(es) in the tree - stop and fix" }
    "scan_secrets: $scan (exit $code)"

    $env:BOT_PROFILE = $BotProfile
    $env:BOT_LLM = $Llm
    Remove-Item Env:FAKE_LLM_MODE -ErrorAction SilentlyContinue
    if ($Llm -eq "fake") {
      Remove-Item Env:GROQ_API_KEY -ErrorAction SilentlyContinue
    } else {
      if (-not $env:GROQ_API_KEY -or -not $env:GROQ_API_KEY.StartsWith("gsk_")) { throw "GROQ_API_KEY missing or not gsk_..." }
      if (-not $env:GROQ_MODEL) { throw "GROQ_MODEL missing in .env" }
      "Groq model: $($env:GROQ_MODEL) (real calls, billed per token)"
    }
    if ($BotProfile -eq "B") {
      & $py -c "from pathlib import Path; from rag.ingest import ingest_docs; print(ingest_docs(Path('data/faq'), Path('rag/allowlist.yaml'), Path('rag/manifest.sha256')))"
    }
    $port = if ($env:PORT) { $env:PORT } else { "5000" }
    "Bot: http://127.0.0.1:$port  profile=$($env:BOT_PROFILE)  llm=$($env:BOT_LLM)  (Ctrl+C to stop)"
    & $py -m bot.app
  }

  "log" {
    $f = if ($env:CHATBOT_EVENTS_PATH) { $env:CHATBOT_EVENTS_PATH } else { "logs\chatbot_events.jsonl" }
    if (-not (Test-Path $f)) { throw "no log yet: $f" }
    "events: " + (Get-Content $f | Measure-Object -Line).Lines
    Get-Content $f -Tail 6
    "marker '$Marker' found in log: " + [bool](Select-String -Path $f -Pattern ([regex]::Escape($Marker)) -Quiet)
    "stage/decision/reason counts:"
    Get-Content $f | ForEach-Object { $e = $_ | ConvertFrom-Json; "{0}/{1}/{2}" -f $e.stage, $e.decision, $e.reason_code } |
      Group-Object | Sort-Object Count -Descending | Select-Object Count, Name | Format-Table -AutoSize
  }
}

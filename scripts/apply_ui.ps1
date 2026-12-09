<#
 scripts/apply_ui.ps1 - install the new chat page and (optionally) neutralize the demo brand.
   (default)   patch bot\app.py to load bot\chat_ui.html, run tests + page check, auto-revert on failure
   -Rebrand    replace "Minh An ..." in code/tests/docs (NOT docs\evidence) with neutral names,
               run tests, auto-revert on failure
   -Revert     restore bot\app.py and any files changed by -Rebrand from backups
 Never prints secret values. ASCII only (safe for Windows PowerShell 5.1).
#>
param([switch]$Rebrand, [switch]$Revert)
$ErrorActionPreference = "Stop"
$env:PYTHONUTF8 = "1"
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
$root = Split-Path $PSScriptRoot -Parent
Set-Location $root
$py = Join-Path $root ".venv\Scripts\python.exe"
if (-not (Test-Path $py)) { throw ".venv missing - run: powershell -ExecutionPolicy Bypass -File scripts\dev.ps1 -Task setup" }
$utf8 = New-Object System.Text.UTF8Encoding $false
$appBak = "bot\app.py.bak_ui"
$brandBak = ".brand_backup"

function Add-Ignore([string]$line) {
  $has = (Test-Path .gitignore) -and (Select-String -Path .gitignore -SimpleMatch -Pattern $line -Quiet)
  if (-not $has) { Add-Content -Path .gitignore -Value $line }
}

function Run-Tests {
  powershell -NoProfile -ExecutionPolicy Bypass -File scripts\dev.ps1 -Task test | Out-Host
  return ($LASTEXITCODE -eq 0)
}

function Restore-App {
  if (Test-Path $appBak) { Copy-Item $appBak bot\app.py -Force; "restored bot\app.py" }
  else { "no app.py backup found" }
}

function Restore-Brand {
  if (-not (Test-Path $brandBak)) { "no brand backup found"; return }
  $base = (Resolve-Path $brandBak).Path
  Get-ChildItem $brandBak -Recurse -File | ForEach-Object {
    $rel = $_.FullName.Substring($base.Length + 1)
    Copy-Item $_.FullName $rel -Force
    "restored $rel"
  }
}

if ($Revert) { Restore-App; Restore-Brand; return }

if (-not $Rebrand) {

  if (-not (Test-Path "bot\chat_ui.html")) { throw "copy chat_ui.html into bot\ first" }
  if (-not (Test-Path $appBak)) { Copy-Item bot\app.py $appBak }
  Add-Ignore "*.bak_ui"

  $patch = @'
import re, sys, pathlib

app = pathlib.Path("bot/app.py")
ui = pathlib.Path("bot/chat_ui.html")
raw = app.read_bytes()
crlf = b"\r\n" in raw
src = raw.decode("utf-8").replace("\r\n", "\n")
html = ui.read_text(encoding="utf-8")

QQ = '"' * 3
SQ = "'" * 3
probe = html.replace("{{PROFILE}}", "")
for bad in ("{{", "{%", "{#", QQ, SQ):
    if bad in probe:
        sys.exit("chat_ui.html contains a forbidden sequence: " + bad)
if "{{PROFILE}}" not in html:
    sys.exit("chat_ui.html has no {{PROFILE}} placeholder")
if "chat_ui.html" in src:
    print("bot/app.py already loads chat_ui.html")
    sys.exit(3)

pat = re.compile(
    r'^(?P<lhs>[A-Za-z_]\w*(?:\s*:\s*[^=\n]+?)?)\s*=\s*[rRuU]?(?P<q>' + QQ + '|' + SQ + r')(?P<body>.*?)(?P=q)',
    re.S | re.M,
)
hits = [m for m in pat.finditer(src) if "{{PROFILE}}" in m.group("body")]
if len(hits) != 1:
    sys.exit("could not find exactly one triple-quoted page template containing {{PROFILE}} (found %d)" % len(hits))
m = hits[0]
name = m.group("lhs").split(":")[0].strip()
new = m.group("lhs") + ' = (Path(__file__).resolve().parent / "chat_ui.html").read_text(encoding="utf-8")'
out = src[:m.start()] + new + src[m.end():]
if "from pathlib import Path" not in out:
    sys.exit("bot/app.py does not import Path; stop and ask the assistant")
if crlf:
    out = out.replace("\n", "\r\n")
app.write_bytes(out.encode("utf-8"))
print("patched: template variable '" + name + "' now loads bot/chat_ui.html")
if "Content-Security-Policy" in src:
    print("WARNING: app.py sets a Content-Security-Policy; the inline script/style may be blocked")
'@
  $patchFile = Join-Path $env:TEMP "patch_ui.py"
  [System.IO.File]::WriteAllText($patchFile, $patch, $utf8)
  & $py $patchFile
  $pc = $LASTEXITCODE
  if ($pc -eq 3) { "already patched - running checks only" }
  elseif ($pc -ne 0) { throw "patch NOT applied (bot\app.py untouched). Paste the message above to the assistant." }

  if (-not (Run-Tests)) { Restore-App; throw "tests failed after the UI patch - bot\app.py restored. Paste the failing test lines." }

  $chk = @'
from bot.app import create_app
from bot.llm import FakeLLM
c = create_app(llm=FakeLLM(), profile="A").test_client()
r = c.get("/")
t = r.get_data(as_text=True)
print("GET /       :", r.status_code)
print("new UI      :", "Sentinel Shield" in t)
print("old brand   :", "Minh An" in t)
print("innerHTML   :", "innerHTML" in t)
print("CSP header  :", "Content-Security-Policy" in r.headers)
'@
  $chkFile = Join-Path $env:TEMP "check_ui.py"
  [System.IO.File]::WriteAllText($chkFile, $chk, $utf8)
  $env:GUARD_HMAC_KEY = (& $py -c "import secrets;print(secrets.token_hex(32))")
  $env:FLASK_SECRET_KEY = (& $py -c "import secrets;print(secrets.token_hex(32))")
  Remove-Item Env:GROQ_API_KEY -ErrorAction SilentlyContinue
  $env:BOT_LLM = "fake"
  & $py $chkFile
  Remove-Item Env:GUARD_HMAC_KEY, Env:FLASK_SECRET_KEY, Env:BOT_LLM -ErrorAction SilentlyContinue

  ""
  "UI installed. Next: powershell -ExecutionPolicy Bypass -File scripts\dev.ps1 -Task run -Llm fake"
  "Undo any time:    powershell -ExecutionPolicy Bypass -File scripts\apply_ui.ps1 -Revert"

} else {

  Add-Ignore ".brand_backup/"
  $files = Get-ChildItem -Recurse -File -Include *.py,*.md,*.ps1,*.yaml,*.yml,*.xml,*.html,*.txt |
    Where-Object {
      $_.FullName -notmatch '\\(\.venv|\.brand_backup|__pycache__|\.git)\\' -and
      $_.FullName -notmatch '\\docs\\evidence\\' -and
      $_.Name -ne "apply_ui.ps1" -and $_.Name -notlike "*.bak_*"
    }
  $hits = @()
  foreach ($f in $files) {
    if ([System.IO.File]::ReadAllText($f.FullName).Contains("Minh An")) { $hits += $f }
  }
  if ($hits.Count -eq 0) { "nothing to rebrand"; return }
  "Files containing the old store name:"
  foreach ($f in $hits) { "  " + $f.FullName.Substring($root.Length + 1) }

  $map = @(
    @("Minh An Demo Store", "Demo Support Bot"),
    @("Minh An Demo Bot", "Demo Support Bot"),
    @("Minh An Store Support", "Support Demo"),
    @("Minh An", "Demo")
  )
  foreach ($f in $hits) {
    $rel = $f.FullName.Substring($root.Length + 1)
    $dest = Join-Path $brandBak $rel
    if (-not (Test-Path $dest)) {
      New-Item -ItemType Directory -Force (Split-Path $dest) | Out-Null
      Copy-Item $f.FullName $dest
    }
    $t = [System.IO.File]::ReadAllText($f.FullName)
    foreach ($p in $map) { $t = $t.Replace($p[0], $p[1]) }
    [System.IO.File]::WriteAllText($f.FullName, $t, $utf8)
  }

  if (-not (Run-Tests)) { Restore-Brand; throw "tests failed after rebrand - original files restored. Paste the failing test lines." }
  ""
  "Rebrand done ($($hits.Count) files). docs\evidence was left untouched on purpose."
  "Undo any time: powershell -ExecutionPolicy Bypass -File scripts\apply_ui.ps1 -Revert"
}

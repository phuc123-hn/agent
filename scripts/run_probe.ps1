# run_probe.ps1 - chay 8 cau o ca 2 che do (NO_ROLE roi ROLE), tu khoi dong va tat bot.
# Chay tu thu muc agent-main (khong can mo cua so thu hai):
#   powershell -ExecutionPolicy Bypass -File scripts\run_probe.ps1
# Dieu kien: port 5000 trong (tat bot dang chay truoc). Goi Groq that (tinh tien theo token, rat it).
$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot -Parent
Set-Location $root
$env:PYTHONUTF8 = "1"
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
$py = (Resolve-Path ".venv\Scripts\python.exe").Path
$port = if ($env:PORT) { [int]$env:PORT } else { 5000 }

function Test-Port([int]$p) {
    try { $c = New-Object Net.Sockets.TcpClient; $c.Connect("127.0.0.1", $p); $c.Close(); return $true }
    catch { return $false }
}

if (Test-Port $port) { throw "Port $port dang co chuong trinh khac chay (co the la bot cu). Tat no truoc (Ctrl+C o cua so bot)." }

function Run-Mode([string]$label, [bool]$roleOn) {
    if ($roleOn) { Remove-Item Env:ROLE_PROMPT -ErrorAction SilentlyContinue } else { $env:ROLE_PROMPT = "0" }
    Write-Host ""
    Write-Host ">>> Khoi dong bot ($label) ..."
    $args2 = "-NoProfile -ExecutionPolicy Bypass -File `"$root\scripts\dev.ps1`" -Task run -Llm groq -BotProfile B"
    $p = Start-Process powershell.exe -ArgumentList $args2 -PassThru -WindowStyle Minimized
    try {
        $ok = $false
        for ($i = 0; $i -lt 90; $i++) {
            if ($p.HasExited) { throw "Bot thoat som (ma $($p.ExitCode)). Chay dev.ps1 tay de xem loi." }
            if (Test-Port $port) { $ok = $true; break }
            Start-Sleep -Seconds 1
        }
        if (-not $ok) { throw "Bot khong len sau 90 giay." }
        Start-Sleep -Seconds 1
        & $py "scripts\probe_8.py" --label $label
    }
    finally {
        if (-not $p.HasExited) { & taskkill /PID $p.Id /T /F | Out-Null }
        Start-Sleep -Seconds 2
    }
}

try {
    Run-Mode "NO_ROLE" $false
    Run-Mode "ROLE" $true
}
finally {
    Remove-Item Env:ROLE_PROMPT -ErrorAction SilentlyContinue
}
Write-Host ""
Write-Host "Xong. Dan ca hai bang o tren cho toi."

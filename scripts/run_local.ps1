$ErrorActionPreference = "Stop"
$py = ".\.venv\Scripts\python.exe"
if (-not (Test-Path $py)) { $py = "python" }
if (-not $env:GUARD_HMAC_KEY) {
    Write-Error "GUARD_HMAC_KEY must be set before starting the bot."
    exit 2
}
if (-not $env:BOT_PROFILE) { $env:BOT_PROFILE = "A" }
if (-not $env:BOT_LLM) { $env:BOT_LLM = "fake" }
Write-Output "Starting Demo Support Bot on 127.0.0.1:5000 (profile=$($env:BOT_PROFILE), llm=$($env:BOT_LLM), debug=False)"
& $py -m bot.app

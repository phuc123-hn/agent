@echo off
setlocal
cd /d "%~dp0"
title Sentinel Shield - setup

echo === Sentinel Shield: one-time setup ===
python --version >nul 2>nul || (echo Python was not found. Install Python 3.10 or newer and tick "Add python.exe to PATH". & pause & exit /b 1)

echo [1/3] Creating .venv and installing dependencies (first run takes 1-2 minutes)...
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\dev.ps1" -Task setup || (echo Setup failed, see the error above. & pause & exit /b 1)

if exist ".env" echo [2/3] .env already exists, keeping it.
if not exist ".env" echo [2/3] Creating .env with random keys...
if not exist ".env" ".venv\Scripts\python.exe" -c "import secrets,pathlib,re;ex=pathlib.Path('.env.example');t=ex.read_text(encoding='utf-8-sig') if ex.exists() else '';L=[l for l in t.splitlines() if not re.match(r'\s*(GUARD_HMAC_KEY|FLASK_SECRET_KEY)\s*=',l)];L+=['GUARD_HMAC_KEY='+secrets.token_hex(32),'FLASK_SECRET_KEY='+secrets.token_hex(32)];L+=['DEMO_VERBOSE=1'] if not any(l.lstrip().startswith('DEMO_VERBOSE') for l in L) else [];pathlib.Path('.env').write_text('\n'.join(L)+'\n',encoding='utf-8')"

echo [3/3] Running tests (they never call Groq)...
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\dev.ps1" -Task test || (echo Tests failed, see the error above. & pause & exit /b 1)

echo.
echo Done. Start the bot with one of:
echo     run_fake.bat     without Groq: FakeLLM, no API key, no cost
echo     run_groq.bat     with Groq: real model calls, needs GROQ_API_KEY and GROQ_MODEL in .env
echo.
if /i not "%~1"=="nopause" pause

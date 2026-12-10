@echo off
setlocal
cd /d "%~dp0"
title Sentinel Shield - bot (Groq)

rem Usage: run_groq.bat      configuration B (RAG, default)
rem        run_groq.bat A    configuration A (no RAG)
set "PROFILE=B"
if /i "%~1"=="A" set "PROFILE=A"
set "P=5000"
if defined PORT set "P=%PORT%"

if not exist ".venv\Scripts\python.exe" call "%~dp0setup.bat" nopause
if errorlevel 1 exit /b 1
if not exist ".env" call "%~dp0setup.bat" nopause
if errorlevel 1 exit /b 1

findstr /b /c:"GROQ_API_KEY=gsk_" ".env" >nul 2>nul || (
  echo.
  echo GROQ_API_KEY is missing in .env, or it does not start with gsk_
  echo Add these two lines to .env, save, then run this file again:
  echo     GROQ_API_KEY=gsk_your_key_here
  echo     GROQ_MODEL=name_of_a_current_Groq_model
  echo Get a key and the model names at https://console.groq.com
  echo Never commit .env or share the key.
  start "" notepad ".env"
  pause
  exit /b 1
)
findstr /b /r /c:"GROQ_MODEL=." ".env" >nul 2>nul || (
  echo.
  echo GROQ_MODEL is missing or empty in .env. Add a line like:
  echo     GROQ_MODEL=name_of_a_current_Groq_model
  echo Model names are listed at https://console.groq.com
  start "" notepad ".env"
  pause
  exit /b 1
)

echo Mode: Groq (real model calls, billed per token)   profile=%PROFILE%
echo Bot: http://127.0.0.1:%P%   Stop with Ctrl+C (answer Y if asked to terminate the batch job).
start "" powershell -NoProfile -WindowStyle Hidden -Command "Start-Sleep 7; Start-Process http://127.0.0.1:%P%"

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\dev.ps1" -Task run -Llm groq -BotProfile %PROFILE%
if errorlevel 1 (echo. & echo The bot stopped with an error, see the message above. & pause)

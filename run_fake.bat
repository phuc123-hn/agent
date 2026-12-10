@echo off
setlocal
cd /d "%~dp0"
title Sentinel Shield - bot (FakeLLM, no Groq)

rem Usage: run_fake.bat      configuration B (RAG, default)
rem        run_fake.bat A    configuration A (no RAG)
set "PROFILE=B"
if /i "%~1"=="A" set "PROFILE=A"
set "P=5000"
if defined PORT set "P=%PORT%"

if not exist ".venv\Scripts\python.exe" call "%~dp0setup.bat" nopause
if errorlevel 1 exit /b 1
if not exist ".env" call "%~dp0setup.bat" nopause
if errorlevel 1 exit /b 1

echo Mode: FakeLLM (no Groq, no API key, no cost)   profile=%PROFILE%
echo Bot: http://127.0.0.1:%P%   Stop with Ctrl+C (answer Y if asked to terminate the batch job).
start "" powershell -NoProfile -WindowStyle Hidden -Command "Start-Sleep 7; Start-Process http://127.0.0.1:%P%"

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\dev.ps1" -Task run -Llm fake -BotProfile %PROFILE%
if errorlevel 1 (echo. & echo The bot stopped with an error, see the message above. & pause)

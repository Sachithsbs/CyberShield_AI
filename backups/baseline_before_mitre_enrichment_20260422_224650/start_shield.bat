@echo off
setlocal EnableExtensions
set "ROOT_DIR=%~dp0"
cd /d "%ROOT_DIR%"

echo ==========================================
echo    CYBERSECURITY SHIELD AI - LAUNCHER
echo ==========================================

set "PYTHON_EXE="
if exist "%ROOT_DIR%venv\Scripts\python.exe" set "PYTHON_EXE=%ROOT_DIR%venv\Scripts\python.exe"
if not defined PYTHON_EXE if exist "%ROOT_DIR%.venv\Scripts\python.exe" set "PYTHON_EXE=%ROOT_DIR%.venv\Scripts\python.exe"
if not defined PYTHON_EXE set "PYTHON_EXE=python"

echo Using Python: %PYTHON_EXE%

:: Start Backend in a new window
echo Starting Backend Engine on Port 8888...
start "Backend" /D "%ROOT_DIR%backend" cmd /k ""%PYTHON_EXE%" -m uvicorn main:app --reload --host 127.0.0.1 --port 8888"

:: Wait a moment for backend to initialize
timeout /t 5 /nobreak > nul

:: Start Frontend in a new window
echo Starting Frontend Dashboard on Port 5173...
start "Frontend" /D "%ROOT_DIR%frontend" cmd /k "npm run dev"

echo.
echo ------------------------------------------
echo SUCCESS: Shield is deploying!
echo.
echo 1. Open Browser to: http://localhost:5173
echo 2. Upload 'legit_threat_test.xml' from the root folder.
echo 3. Watch the AI detect the threat legitimately!
echo ------------------------------------------
pause
endlocal

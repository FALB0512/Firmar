@echo off
cd /d "%~dp0"
where py >nul 2>&1
if errorlevel 1 (set "PY=python") else (set "PY=py")
if not exist .venv\Scripts\python.exe %PY% -m venv .venv
if errorlevel 1 goto fail
.venv\Scripts\python.exe -m pip install -r requirements.txt
if errorlevel 1 goto fail
echo Abra http://127.0.0.1:5000 en su navegador.
.venv\Scripts\python.exe -m waitress --listen=127.0.0.1:5000 app:app
:fail
pause

@echo off
setlocal
cd /d "%~dp0"
set PYTHONUTF8=1
set "PY_EXE=%~dp0.venv-build\Scripts\python.exe"
if not exist "%PY_EXE%" set "PY_EXE=python"
"%PY_EXE%" -X utf8 packaging\build_windows.py
if errorlevel 1 (
  echo BUILD FAILED
  exit /b 1
)
echo BUILD COMPLETED SUCCESSFULLY
endlocal

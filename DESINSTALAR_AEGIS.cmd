@echo off
setlocal
cd /d "%~dp0"
set PYTHONUTF8=1
set "PYTHON_EXE="
if exist "%~dp0.venv\Scripts\python.exe" set "PYTHON_EXE=%~dp0.venv\Scripts\python.exe"
for %%P in (
  "%LOCALAPPDATA%\Programs\Python\Python311\python.exe"
  "%LOCALAPPDATA%\Programs\Python\Python312\python.exe"
  "%ProgramFiles%\Python311\python.exe"
  "%ProgramFiles%\Python312\python.exe"
) do if not defined PYTHON_EXE if exist "%%~P" set "PYTHON_EXE=%%~P"
if not defined PYTHON_EXE exit /b 1
"%PYTHON_EXE%" -X utf8 -m app.control stop
"%PYTHON_EXE%" -X utf8 -m app.uninstall %*
if exist "%~dp0.venv" rmdir /s /q "%~dp0.venv"
endlocal
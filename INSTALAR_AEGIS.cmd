@echo off
setlocal
cd /d "%~dp0"
set PYTHONUTF8=1
set "PYTHON_EXE="
for %%P in (
  "%LOCALAPPDATA%\Programs\Python\Python311\python.exe"
  "%LOCALAPPDATA%\Programs\Python\Python312\python.exe"
  "%ProgramFiles%\Python311\python.exe"
  "%ProgramFiles%\Python312\python.exe"
) do if not defined PYTHON_EXE if exist "%%~P" set "PYTHON_EXE=%%~P"
if not defined PYTHON_EXE (
  for /f "delims=" %%P in ('where python 2^>nul') do if not defined PYTHON_EXE set "PYTHON_EXE=%%P"
)
if not defined PYTHON_EXE (
  echo No se ha encontrado Python 3.11 o 3.12.
  exit /b 1
)
if not exist "%~dp0.venv\Scripts\python.exe" (
  echo Creando entorno virtual independiente...
  "%PYTHON_EXE%" -m venv --system-site-packages "%~dp0.venv"
  if errorlevel 1 (
    echo No se pudo crear el entorno virtual.
    exit /b 1
  )
)
set "VENV_PY=%~dp0.venv\Scripts\python.exe"
"%VENV_PY%" -X utf8 -c "import fastapi,reportlab,xlsxwriter,pydantic,PIL,playwright,pytest; print('Dependencias disponibles: OK')"
if errorlevel 1 (
  echo Faltan dependencias. Intentando instalacion con pip...
  "%VENV_PY%" -m pip install -r requirements-lock.txt
  if errorlevel 1 (
    echo No se pudieron instalar las dependencias. Revise conexion o requirements-lock.txt.
    exit /b 1
  )
)
"%VENV_PY%" -X utf8 -m app.seed
if errorlevel 1 exit /b 1
echo Instalacion verificada en entorno virtual independiente. Ejecute INICIAR_AEGIS.cmd.
endlocal

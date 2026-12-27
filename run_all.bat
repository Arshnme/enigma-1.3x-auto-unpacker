@echo off
setlocal
cd /d "%~dp0"

if "%~1"=="" if "%ENIGMA_TARGET%"=="" (
  echo Usage: run_all.bat "C:\path\to\protected.exe"
  echo    or: set ENIGMA_TARGET=... ^&^& run_all.bat
  pause
  exit /b 2
)

set "TARGET=%~1"
if "%TARGET%"=="" set "TARGET=%ENIGMA_TARGET%"

echo ============================================================
echo  Enigma 1.31 unpack pipeline
echo ============================================================
python scripts\env_check.py "%TARGET%"
if errorlevel 1 goto :fail

python scripts\s1_identify.py "%TARGET%"
if errorlevel 1 goto :fail

python scripts\auto_unpack.py "%TARGET%"
if errorlevel 1 goto :fail

python scripts\verify_output.py "%TARGET%"
if errorlevel 1 goto :fail

python scripts\emulate_verify.py "%TARGET%"
if errorlevel 1 goto :fail

echo.
echo ALL STEPS PASSED.
goto :done

:fail
echo.
echo PIPELINE FAILED - see the message above.

:done
echo.
pause
endlocal

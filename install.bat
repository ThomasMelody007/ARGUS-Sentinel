@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  py -3 -m venv .venv
  if errorlevel 1 goto fail
)
".venv\Scripts\python.exe" -c "import sys; sys.exit(sys.version_info < (3, 12))"
if errorlevel 1 goto fail
".venv\Scripts\python.exe" -m pip install -r requirements.txt
if errorlevel 1 goto fail
echo Preparing offline vendor database...
".venv\Scripts\python.exe" -m sentinel.vendor_update --if-missing
if errorlevel 1 echo Vendor download incomplete. You can retry inside ARGUS Sentinel.
echo Installation complete. Double-click run.bat.
pause
exit /b 0
:fail
echo Installation failed. Check that Python 3.12 or newer is installed.
pause
exit /b 1

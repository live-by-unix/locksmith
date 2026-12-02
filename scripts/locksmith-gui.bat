@echo off
rem Locksmith GUI launcher — starts locksmith-core and opens the web dashboard.
setlocal

set "DIR=%~dp0"
set "BIN=%DIR%locksmith-core.exe"
if not exist "%BIN%" set "BIN=%DIR%..\target\release\locksmith-core.exe"
if not exist "%BIN%" (
    echo locksmith-core.exe not found next to this script 1>&2
    exit /b 1
)

set "PORT=%LOCKSMITH_GUI_PORT%"
if "%PORT%"=="" set "PORT=7845"
set "ADDR=127.0.0.1:%PORT%"

for /f %%i in ('powershell -NoProfile -Command "[guid]::NewGuid().ToString('N')"') do set "TOKEN=%%i"
set "URL=http://%ADDR%/?token=%TOKEN%"

echo Locksmith GUI: %URL%
echo (keep this window open; close it to stop the server)

rem Open the browser shortly after the server binds.
start "" powershell -NoProfile -WindowStyle Hidden -Command "Start-Sleep -Seconds 2; Start-Process '%URL%'"

"%BIN%" --api-addr %ADDR% --api-token %TOKEN% %*
endlocal

@echo off
setlocal
set "ps=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if /i "%~1"=="check" (
  "%ps%" -NoProfile -ExecutionPolicy Bypass -File "%~dp0Start-CompuTek.ps1" -Check
) else (
  "%ps%" -NoProfile -ExecutionPolicy Bypass -File "%~dp0Start-CompuTek.ps1"
)
set "rc=%errorlevel%"
if not "%rc%"=="0" if /i not "%~1"=="check" pause
exit /b %rc%

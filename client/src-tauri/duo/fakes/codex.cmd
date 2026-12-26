@echo off
setlocal
set "DUO_FAKE_ARGUMENTS=%*"
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dpn0.ps1"

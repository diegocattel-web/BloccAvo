@echo off
rem ============================================================
rem  BLOCCAVO - avvio
rem  Doppio clic: chiede da solo la password di un amministratore.
rem  (Se PowerShell e' bloccato agli studenti: tasto destro ->
rem   "Esegui come amministratore")
rem ============================================================
set "PS=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if exist "%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe" set "PS=%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe"

rem Se non siamo amministratori, rilancia questo file chiedendo la password
set "GL_SELF=%~f0"
net session >nul 2>&1
if %errorlevel% neq 0 (
    "%PS%" -NoProfile -Command "Start-Process -FilePath $env:GL_SELF -Verb RunAs" 2>nul
    if errorlevel 1 (
        echo.
        echo  Password non inserita, oppure non riesco a chiederla.
        echo  Riprova, oppure fai tasto destro su AVVIA_BloccAvo.cmd
        echo  e scegli "Esegui come amministratore".
        echo.
        pause
    )
    exit /b
)

start "" "%PS%" -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "%~dp0Programma\BloccAvo.ps1"

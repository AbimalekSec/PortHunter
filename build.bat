@echo off
cd /d "%~dp0"
go build -trimpath -o PortHunter.exe . && go build -trimpath -o Simulador.exe ./simulador
if errorlevel 1 (echo Falhou) else (echo OK: PortHunter.exe e Simulador.exe)
pause

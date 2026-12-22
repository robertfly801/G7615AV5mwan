@echo off
rem ---------------------------------------------------------------------------
rem  Keep this file PURE ASCII with CRLF line endings (enforced by .gitattributes).
rem  Installs ZTE-BootWeb recovery console (mtd6 middle @ 0x01100000) after backup
rem  and opens http://192.168.1.1/ in your browser for manual Web UI flashing.
rem ---------------------------------------------------------------------------
setlocal
chcp 65001 >nul
title ZTE ZXHN G7615AV5 ZTE-BootWeb Installer

rem Locate Python 3: "python" (may be the Microsoft Store stub) or the "py" launcher
set "PY=python"
%PY% --version >nul 2>&1
if errorlevel 1 set "PY=py -3"
%PY% --version >nul 2>&1
if errorlevel 1 goto :nopython

%PY% -u "%~dp0scripts\flash_g7615av5.py" --bootweb-only --menu --bind-ip 192.168.1.100 %*
set "RC=%errorlevel%"
echo.
pause
exit /b %RC%

:nopython
echo [ERROR] Python 3 not found. Please install it from https://www.python.org/downloads/
echo         and tick "Add python.exe to PATH" in the installer, then run this again.
pause
exit /b 1

@echo off
setlocal EnableExtensions DisableDelayedExpansion
pushd "%~dp0" || exit /b 2
set "action=apply"
set "pauseAtEnd=0"
if "%~1"=="" set "pauseAtEnd=1"
if /i "%~1"=="status" set "action=status"
if /i "%~1"=="check" set "action=check"
if /i "%~1"=="remove" set "action=remove"
if /i "%~1"=="verify" set "action=verify"
if not "%~1"=="" if /i not "%~1"=="%action%" goto invalid
set "batch=no"
if /i "%~2"=="--batch" set "batch=yes"
if not "%~2"=="" if /i not "%~2"=="--batch" goto invalid
if not exist "%SystemRoot%\System32\OpenSSH\ssh.exe" goto invalid
if not exist "local\known_hosts" goto invalid
if not exist "local\policy.sh" goto invalid
if not exist "local\ssh_config" goto invalid
echo [%date% %time%] ASUS TX-AX6000 - %action% - batch=%batch%
"%SystemRoot%\System32\OpenSSH\ssh.exe" -T -F local/ssh_config -o "UserKnownHostsFile=local/known_hosts" -o StrictHostKeyChecking=yes -o UpdateHostKeys=no -o ForwardAgent=no -o ClearAllForwardings=yes -o PermitLocalCommand=no -o BatchMode=%batch% -o ConnectTimeout=10 -o ServerAliveInterval=10 -o ServerAliveCountMax=3 -p 22 192.168.50.1 "tr -d '\015' | sh -s -- %action%" < "local\policy.sh"
set "result=%errorlevel%"
goto done
:invalid
echo Check arguments, local files and Windows OpenSSH Client.
echo Usage: FullCone.bat [apply/check/status/remove/verify] [--batch]
set "result=2"
:done
echo Exit %result%
popd
if "%pauseAtEnd%"=="1" pause
exit /b %result%

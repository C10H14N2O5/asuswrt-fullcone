@echo off
setlocal EnableExtensions DisableDelayedExpansion
pushd "%~dp0" || exit /b 2
if not exist "local\" exit /b 2
call FullCone.bat apply --batch > "local\last-refresh.log" 2>&1
set "result=%errorlevel%"
popd
exit /b %result%

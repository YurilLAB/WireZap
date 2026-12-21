@echo off
setlocal
set "jvmopts=-Xmx512m"
if exist "%USERPROFILE%\ZAP\.ZAP_JVM.properties" set /p jvmopts=< "%USERPROFILE%\ZAP\.ZAP_JVM.properties"
set "wirezapJava=java"
if exist "%~dp0WireZap.cfg" if not exist "%~dp0..\runtime\bin\java.exe" goto missingRuntime
if exist "%~dp0WireZap.cfg" set "wirezapJava=%~dp0..\runtime\bin\java.exe"
"%wirezapJava%" %jvmopts% -jar "%~dp0@zapJar@" %*
exit /b %errorlevel%

:missingRuntime
echo WireZap's Java runtime is missing. Repair or reinstall WireZap. 1>&2
exit /b 1

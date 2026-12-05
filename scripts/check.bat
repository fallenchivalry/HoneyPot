@echo off
rem Configure, build (warnings as errors) and run every test. Run before every merge.
rem   scripts\check.bat
rem   scripts\check.bat -DHP_BUILD_B=OFF -DHP_BUILD_C=OFF     (only Split A + common)
setlocal
cd /d "%~dp0.."
if "%BUILD_DIR%"=="" set BUILD_DIR=build
cmake -S . -B %BUILD_DIR% -DHP_WERROR=ON %*
if errorlevel 1 exit /b 1
cmake --build %BUILD_DIR% --config Release
if errorlevel 1 exit /b 1
cd %BUILD_DIR%
ctest -C Release --output-on-failure
if errorlevel 1 exit /b 1
echo CHECK OK
exit /b 0

@echo off
setlocal
for /f "usebackq tokens=*" %%i in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VSROOT=%%i"
if not defined VSROOT exit /b 1
call "%VSROOT%\Common7\Tools\VsDevCmd.bat" -arch=x64 -host_arch=x64 || exit /b 1
pushd sqlite-src || exit /b 1
echo #define SQLITE_RESOURCE_VERSION 3,55,0,0 >sqlite3rc.h
rc /d RC_VERONLY sqlite3.rc || exit /b 1
cl /nologo /O2 /MD /LD /guard:cf /GS "/DSQLITE_API=__declspec(dllexport)" /DSQLITE_ENABLE_FTS5 /DSQLITE_ENABLE_RTREE /DSQLITE_ENABLE_COLUMN_METADATA /DSQLITE_ENABLE_MATH_FUNCTIONS /DSQLITE_ENABLE_DBSTAT_VTAB /DSQLITE_SECURE_DELETE /DSQLITE_THREADSAFE=1 sqlite3.c sqlite3.res /link /guard:cf /DYNAMICBASE /NXCOMPAT /CETCOMPAT || exit /b 1
popd

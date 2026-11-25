@echo off
rem Build the self-test stub static library with MSVC /MD (match Rust CRT).
rem Usage: from a Developer PowerShell / cmd with vcvars64.bat already applied,
rem        or simply run this file which calls vcvars64.bat itself.
setlocal
call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" || exit /b 1
cd /d "%~dp0"
cl /nologo /EHsc /O2 /MD /c stub.cc /Fo:stub.obj || exit /b 1
lib /nologo /OUT:ghidra_decomp_ffi.lib stub.obj || exit /b 1
echo STUB_LIB_OK
endlocal

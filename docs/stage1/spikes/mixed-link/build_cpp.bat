@echo off
call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" >nul 2>&1
cd /d "D:\prog\github\ghidra\docs\stage1\spikes\mixed-link"
cl /nologo /EHsc /O2 /c add.cc /Fo:add.obj
if errorlevel 1 exit /b 1
lib /nologo /OUT:add.lib add.obj
if errorlevel 1 exit /b 1
echo CXX_LIB_OK

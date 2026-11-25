@echo off
call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" >nul 2>&1
cd /d "D:\prog\github\ghidra\Ghidra\Features\Decompiler\src\decompile\cpp"
cl /nologo /c /EHsc /W3 /O2 /Oy /GL /D_SECURE_SCL=0 /D_HAS_ITERATOR_DEBUGGING=0 /DWINDOWS /D_WINDOWS /DWIN32 /D_WIN32 /DWIN64 /D_WIN64 /I"D:\prog\github\ghidra\Ghidra\Features\Decompiler\src\decompile\cpp" marshal.cc /Fo"D:\prog\github\ghidra\docs\stage1\spikes\mixed-link\marshal.obj"
if errorlevel 1 exit /b 1
echo MARSHAL_OK

@echo off
setlocal EnableExtensions EnableDelayedExpansion
rem ============================================================================
rem Reproducible build of ghidra_disasm.dll (Wave 3 C++ disassembly shim)
rem Run from any directory. MSVC cl.exe / link.exe come from vcvars64.bat.
rem Compiles the 80 decompiler sources, +9 SLEIGH sources, +7 local zlib
rem sources, plus ghidra_disasm_shim.cc into a single DLL exposing the
rem 5-function extern "C" ABI from ghidra_disasm.h.
rem ============================================================================

set "VCVARS=C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"
call "%VCVARS%"
if errorlevel 1 (
  echo [ERROR] vcvars64.bat failed
  exit /b 1
)

set "HERE=%~dp0"
set "CPP=D:\prog\github\ghidra\Ghidra\Features\Decompiler\src\decompile\cpp"
set "ZLIB=D:\prog\github\ghidra\Ghidra\Features\Decompiler\src\decompile\zlib"
set "OBJ=%HERE%obj"
set "OUT=%HERE%out"
if not exist "%OBJ%" mkdir "%OBJ%"
if not exist "%OUT%" mkdir "%OUT%"

rem MSVC flags from stage-1, plus LOCAL_ZLIB / NO_GZIP / GHIDRA_DISASM_EXPORTS.
set "CFLAGS=/nologo /EHsc /W3 /O2 /Oy /GL /MD /D_SECURE_SCL=0 /D_HAS_ITERATOR_DEBUGGING=0 /DWINDOWS /D_WINDOWS /DWIN32 /D_WIN32 /D_WIN64 /D_WIN64 /Dmain=ghidra_original_main /DLOCAL_ZLIB /DNO_GZIP /DGHIDRA_DISASM_EXPORTS /I"%CPP%" /I"%ZLIB%" /c"
set "LFLAGS=/nologo /LD /Fe:"%OUT%\ghidra_disasm.dll""

rem Exact 80-source inventory from stage-1 build.bat (toolchain-spike.md §3).
set "BASE_SRCS=marshal.cc space.cc float.cc address.cc pcoderaw.cc translate.cc opcodes.cc metatype.cc globalcontext.cc capability.cc architecture.cc options.cc graph.cc cover.cc block.cc cast.cc typeop.cc database.cc cpool.cc comment.cc stringmanage.cc modelrules.cc fspec.cc action.cc loadimage.cc varnode.cc op.cc type.cc variable.cc varmap.cc jumptable.cc emulate.cc emulateutil.cc flow.cc userop.cc expression.cc multiprecision.cc funcdata.cc funcdata_block.cc funcdata_varnode.cc unionresolve.cc funcdata_op.cc pcodeinject.cc heritage.cc prefersplit.cc rangeutil.cc ruleaction.cc subflow.cc transform.cc blockaction.cc merge.cc double.cc constseq.cc bitfield.cc coreaction.cc condexe.cc override.cc dynamic.cc crc32.cc prettyprint.cc printlanguage.cc printc.cc printjava.cc memstate.cc opbehavior.cc paramid.cc ghidra_arch.cc inject_ghidra.cc ghidra_translate.cc loadimage_ghidra.cc typegrp_ghidra.cc database_ghidra.cc ghidra_context.cc cpool_ghidra.cc ghidra_process.cc comment_ghidra.cc string_ghidra.cc signature.cc signature_ghidra.cc xml.cc"

rem SLEIGH engine sources (beyond the stage-1 decompiler source list).
set "SLEIGH_SRCS=sleigh.cc sleighbase.cc slghsymbol.cc slghpattern.cc slghpatexpress.cc semantics.cc context.cc slaformat.cc compression.cc filemanage.cc"

rem 7 local zlib C sources (compiled as C, with /DLOCAL_ZLIB).
set "ZLIB_SRCS=adler32.c deflate.c inffast.c inflate.c inftrees.c trees.c zutil.c"

set /a N=0
for %%f in (%BASE_SRCS%) do (
  if not exist "%CPP%\%%f" (
    echo [ERROR] missing source: %%f
    exit /b 1
  )
  echo [compile] %%f
  cl %CFLAGS% "%CPP%\%%f" /Fo:"%OBJ%\%%~nf.obj"
  if errorlevel 1 (
    echo [ERROR] compile failed: %%f
    exit /b 1
  )
  set /a N+=1
)

for %%f in (%SLEIGH_SRCS%) do (
  if not exist "%CPP%\%%f" (
    echo [ERROR] missing source: %%f
    exit /b 1
  )
  echo [compile] %%f
  cl %CFLAGS% "%CPP%\%%f" /Fo:"%OBJ%\%%~nf.obj"
  if errorlevel 1 (
    echo [ERROR] compile failed: %%f
    exit /b 1
  )
  set /a N+=1
)

for %%f in (%ZLIB_SRCS%) do (
  if not exist "%ZLIB%\%%f" (
    echo [ERROR] missing source: %%f
    exit /b 1
  )
  echo [compile] %%f
  cl %CFLAGS% "%ZLIB%\%%f" /Fo:"%OBJ%\%%~nf.obj"
  if errorlevel 1 (
    echo [ERROR] compile failed: %%f
    exit /b 1
  )
  set /a N+=1
)

echo [compile] ghidra_disasm_shim.cc
cl %CFLAGS% "%HERE%ghidra_disasm_shim.cc" /Fo:"%OBJ%\ghidra_disasm_shim.obj"
if errorlevel 1 (
  echo [ERROR] compile failed: ghidra_disasm_shim.cc
  exit /b 1
)
set /a N+=1

echo [link] ghidra_disasm.dll from !N! objects
cl %LFLAGS% "%OBJ%\*.obj"
if errorlevel 1 (
  echo [ERROR] link failed
  exit /b 1
)

echo [verify] exports:
dumpbin /exports "%OUT%\ghidra_disasm.dll" | findstr /C:"ghidra_disasm_init" /C:"ghidra_disasm_batch_decode" /C:"ghidra_disasm_batch_free" /C:"ghidra_disasm_shutdown" /C:"ghidra_disasm_last_error"

echo [OK] built %OUT%\ghidra_disasm.dll
endlocal

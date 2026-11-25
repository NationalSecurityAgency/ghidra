@echo off
setlocal EnableExtensions EnableDelayedExpansion
rem ============================================================================
rem Reproducible build of ghidra_decomp_ffi.lib (Stage 1 C++ FFI shim)
rem Run from any directory. MSVC cl.exe/lib.exe come from vcvars64.bat.
rem Compiles all 80 decompiler sources (79 explicit + generated xml.cc) plus
rem the FFI shim into a single static library with the frozen extern "C" ABI.
rem ============================================================================

set "VCVARS=C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"
call "%VCVARS%"
if errorlevel 1 (
  echo [ERROR] vcvars64.bat failed
  exit /b 1
)

set "HERE=%~dp0"
set "CPP=D:\prog\github\ghidra\Ghidra\Features\Decompiler\src\decompile\cpp"
set "OBJ=%HERE%obj"
set "OUT=%HERE%out"
if not exist "%OBJ%" mkdir "%OBJ%"
if not exist "%OUT%" mkdir "%OUT%"

rem Gradle-derived flags for decompile win_x86_64, plus /MD (CRT parity with
rem Rust) and /Dmain=ghidra_original_main (neutralize engine's original main).
set "CFLAGS=/nologo /EHsc /W3 /O2 /Oy /GL /MD /D_SECURE_SCL=0 /D_HAS_ITERATOR_DEBUGGING=0 /DWINDOWS /D_WINDOWS /DWIN32 /D_WIN32 /DWIN64 /D_WIN64 /Dmain=ghidra_original_main /I"%CPP%" /c"

rem Exact 80-source inventory from toolchain-spike.md section 3 (Gradle order).
set "SRCS=marshal.cc space.cc float.cc address.cc pcoderaw.cc translate.cc opcodes.cc metatype.cc globalcontext.cc capability.cc architecture.cc options.cc graph.cc cover.cc block.cc cast.cc typeop.cc database.cc cpool.cc comment.cc stringmanage.cc modelrules.cc fspec.cc action.cc loadimage.cc varnode.cc op.cc type.cc variable.cc varmap.cc jumptable.cc emulate.cc emulateutil.cc flow.cc userop.cc expression.cc multiprecision.cc funcdata.cc funcdata_block.cc funcdata_varnode.cc unionresolve.cc funcdata_op.cc pcodeinject.cc heritage.cc prefersplit.cc rangeutil.cc ruleaction.cc subflow.cc transform.cc blockaction.cc merge.cc double.cc constseq.cc bitfield.cc coreaction.cc condexe.cc override.cc dynamic.cc crc32.cc prettyprint.cc printlanguage.cc printc.cc printjava.cc memstate.cc opbehavior.cc paramid.cc ghidra_arch.cc inject_ghidra.cc ghidra_translate.cc loadimage_ghidra.cc typegrp_ghidra.cc database_ghidra.cc ghidra_context.cc cpool_ghidra.cc ghidra_process.cc comment_ghidra.cc string_ghidra.cc signature.cc signature_ghidra.cc xml.cc"

set /a N=0
for %%f in (%SRCS%) do (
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

echo [compile] ffi_shim.cc
cl %CFLAGS% "%HERE%ffi_shim.cc" /Fo:"%OBJ%\ffi_shim.obj"
if errorlevel 1 (
  echo [ERROR] compile failed: ffi_shim.cc
  exit /b 1
)

echo [lib] ghidra_decomp_ffi.lib from !N! engine objects + shim
lib /nologo /OUT:"%OUT%\ghidra_decomp_ffi.lib" "%OBJ%\*.obj"
if errorlevel 1 (
  echo [ERROR] lib failed
  exit /b 1
)

echo [verify] symbols in ghidra_decomp_ffi.lib:
dumpbin /linkermember "%OUT%\ghidra_decomp_ffi.lib" | findstr /C:"ghidra_decomp_init" /C:"ghidra_decomp_run" /C:"ghidra_decomp_shutdown" /C:"ghidra_decomp_last_error"

echo [OK] built %OUT%\ghidra_decomp_ffi.lib
endlocal

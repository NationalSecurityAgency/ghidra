# PERF-ATTRIBUTION - STATUS (incremental work log)

Task: explain why the natives-ON DB storage backend is ~1.85x slower than pure Java on the
same import+analysis of `GhidraDocs\GhidraClass\ExerciseFiles\WinhelloCPP\WinHelloCPP.exe`,
and split the +~28 s into (a) FFM per-call marshalling, (b) Rust-side work that is slower than
the Java equivalent, (c) JVM/JIT/GC side effects, (d) measurement artifact.
No product code is changed by this task (forensic + micro-benchmark only).

Deliverables: `docs/programdb/PERF-ATTRIBUTION.md`, the L1 "what would have to change" list
inside it, and a commit `docs(programdb): perf attribution ...`.
This file is written incrementally as evidence lands.

## Environment (verified, do not re-derive)

- repo `D:\prog\github\ghidra`, git master, HEAD `8ce79d0ae1`.
- JDK 25.0.5+8 Temurin at `C:\Program Files\Eclipse Adoptium\jdk-25.0.5.8-hotspot`
  (`jfr`, `jfr view`, `javac`, `java` all present).
- AMD Ryzen 7 7745HX, 8 cores / 16 logical.
- DLL measured: `Ghidra\Framework\DB\build\os\win_x86_64\ghidra_native.dll`
  (367616 B, mtime 2026-11-27 00:45:37).
- `Ghidra\Framework\DB\build\libs\DB.jar` 359129 B (mtime 2026-11-27 00:42).
  Build-id guard is satisfied: ON logs show `L0 native buffers ACTIVE` and a non-zero
  `[L0] nativeBufferMgr downcalls=` line (see results table below). Nothing was rebuilt.
- Recipe identical to the STEP5-G5-EVIDENCE.md §9 smoke run: fresh import, full analysis,
  `-processor "x86:LE:32:default"`, `-scriptPath <pinned tools>` +
  `-postScript ExportStateScript.java`, project under `%TEMP%\l0-perf\proj\<label>`,
  JVM options via `$env:GHIDRA_HEADLESS_JAVA_OPTIONS`:
  ON  = `-Dghidra.db.nativeBuffers.enabled=true -Dghidra.db.nativeBufferMgr.enabled=true --enable-native-access=ALL-UNNAMED`
  OFF = `--enable-native-access=ALL-UNNAMED`
- Downcall counters print only on the JVM shutdown hook, to stdout **and** stderr; both
  streams are redirected to files by the runner (`%TEMP%\l0-perf\run-one.ps1`).

## Source-level cost inventory (read only, no edits) - feeds hypothesis (a)/(b)

Per buffer get+release pair on the native path, from the product sources:

1. `BufferMgr.getBuffer` (Ghidra\Framework\DB\src\main\java\db\buffers\BufferMgr.java:641-665):
   `plane()`, `nativeMgr.getBuffer(...)`, then `new DataBuffer(plane.clone())` - one 4 KB
   allocation + copy that `JavaBufferMgr.getBuffer` does not need (it returns the cached
   `node.buffer` `DataBuffer` directly, JavaBufferMgr.java).
2. `NativeBufferMgrBackend.getBuffer` (NativeBufferMgrBackend.java:648-662) calls
   `getBufferSize(bm)` first - an extra downcall + `Arena.ofConfined()` + out-param alloc.
3. `getBufferPass` (NativeBufferMgrBackend.java:1003-1034): `Arena.ofConfined()`,
   `a.allocate(4096)`, a 4 KB `MemorySegment.copy(data -> block)` that the native side then
   overwrites, GN_BUF fill, three out-param allocations, the downcall, and a 4 KB
   `MemorySegment.copy(block -> data)` back.
4. `BufferMgr.releaseBuffer` (BufferMgr.java:702-732): `planeOf(buf)` copies the `DataBuffer`
   into the plane (4 KB).
5. `NativeBufferMgrBackend.releaseBuffer` (NativeBufferMgrBackend.java:713-738):
   `getBufferSize` downcall again, `Arena.ofConfined()`, `a.allocate(4096)`, 4 KB copy into
   the segment, GN_BUF fill, downcall.
6. Rust `gn_bmgr_release_buffer` (native\ghidra-native\src\db\ffi_bmgr.rs:481-509) does
   `slice::from_raw_parts(...).to_vec()` (a 4 KB `Vec` allocation + copy) and
   `Bm::release_clean_buffer`/`release_dirty_buffer` then does `data.to_vec()` again
   (native\ghidra-native\src\db\bmgr.rs:1095-1104).
7. Every Rust export is wrapped in `catch_unwind` (`ffi_body!`, ffi_bmgr.rs:35-45) and takes
   the global `HANDLES` `Mutex` twice (`take_bm`/`put_bm`, ffi_bmgr.rs:146-195).
8. Every Java-side call goes through `i32(MethodHandle, Object... args)` ->
   `h.invokeWithArguments(args)` (NativeBufferMgrBackend.java:1076-1084), i.e. varargs
   `Object[]` + boxing + `asType` adaptation, *not* `invokeExact`.

Downcall count per operation (from the code, matches the measured totals):
`getBuffer` = 2 (`get_buffer_size` + `get_buffer`), `releaseBuffer` = 2,
`createBuffer(null)` = 2, `createBuffer(data)` = 4. So 11.45 M downcalls is ~2.9 M
get/release pairs, i.e. ~2.9 M buffer accesses during the import.

## Measurement log

(filled in as runs land - see runs/*.json)
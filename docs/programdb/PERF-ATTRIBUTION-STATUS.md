# PERF-ATTRIBUTION - STATUS (incremental work log)

> ## ⚠️ 历史工作日志：数字作废，见 DA36 / DA37 / DA42
>
> 本文件是归因期（HEAD `8ce79d0ae1`、DLL 367616 B）的**增量工作日志**，按原样保留以供追溯。**其中所有性能数字与"L1 六项建议"均已作废**，不得再作为 L1 决策依据：
>
> - **DA36**：干净基线 ON 71.5 s / OFF 40.6 s = **+30.9 s（+76%）**；两轮 D2-b 优化后 **+16.2 s（+38.5%）**。本文件里的 `~1.85x` / `+~28 s` 口径对应的是带 `-XX:StartFlightRecording` 的一跑，**作废**；旧 `+89%（80.8 s）` 同样作废。
> - **DA37**：`.gbf` 缓存 I/O **不是**原因（native 每次运行只读 27 次 vs Java 3,975 次），"缓存 I/O 缓冲"方案**否决**。
> - **DA42**：增量 **98.9% 归因**（残差 0.21 s）；`get` 4,124 ns 分解：Rust 997 / FFI 187 / Java 胶水 912 / `new DataBuffer(plane.clone())` 4 KB **1805** / 其它 122 / 残差 51（ns）。下方 §"Source-level cost inventory" 的定性清单仍成立，但"各项权重"以 DA42 分解为准。
> - **DA43/DA44/DA45**：DA42 的"逐条不可行"只是**上限结论**（DA43）；实验 1 固定成本 0.65 µs < 0.78 µs 硬预算（DA44，硬预算 = 2.1 s）；实验 2 记录级含编解码 **124–135 ns/次** ⇒ **L1 定案：逐条记录级 + 迭代器创建时带回第一页；不做批量 ABI；不上移 manager/adapter**（DA45）。
> - **DA46**：L0 的 G6 记 FAIL、已知不再修；生产 native 开关默认关闭；L0 按功能达标收口；L1 的 G6 原样迁来作硬门禁（同配方端到端墙钟 ≤+5%，基线 42.7 s ⇒ ≤+2.1 s，导入与打开两周期都测）。
>
> 权威结论：`docs/programdb/MVP-ACCEPTANCE.md`；过程归档：`docs/programdb/archive/L0-PERF-ARCHIVE.md`。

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
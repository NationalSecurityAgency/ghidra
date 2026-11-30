# Task 14 phase A: native BufferMgr plane reuse report

## Status

- Implementation and regression tests: complete.
- Functional verification: green on the final release DLL.
- G6 performance gate: **RED**; the gate script and thresholds were not modified.
- Start state verified: branch `l1/btree`, HEAD `b056483c601741cac8b772ec8d2def9da8d98770`, clean worktree.
- Source/test commit: `38131c8140 perf(db): reuse native buffer planes after release`.

## Implementation

Changed `Ghidra/Framework/DB/src/main/java/db/buffers/BufferMgr.java`:

- Added an instance-local `ArrayDeque<byte[]>` protected only by the existing `BufferMgr` monitor.
- Bounded the pool to 256 full-size planes. At `DataBuffer.MAX_BUFFER_SIZE` (65,536 bytes), this retains at most 16 MiB per `BufferMgr`; additional releases are left for GC.
- Native `getBuffer` and `createBuffer` now take a pooled/new plane and copy from the shared native I/O plane with `System.arraycopy` instead of cloning on every call.
- Native release recycles `buf.getData()` only after `nativeMgr.releaseBuffer` returns successfully. Before pooling, `buf.setData(EMPTY_DATA)` detaches the released `DataBuffer` from the reusable array.
- Failed releases do not recycle or detach the buffer. Existing second-release/error behavior remains intact.
- `dispose()` clears the pool.
- Java mode, native ABI, and disk format were not changed.

Added `Ghidra/Framework/DB/src/test/java/db/buffers/BufferMgrPlaneReuseTest.java` with two native-only regression tests. The tests skip when the native backend is unavailable and otherwise assert that the manager is native.

## TDD evidence

| Phase | Tests | Result | Evidence |
|---|---:|---|---|
| RED | 2 | 2 failed | `task-14-plane-red.log`: both tests failed at the `assertSame` plane-reuse assertions, proving the pre-change implementation did not reuse released planes. |
| GREEN | 2 | 2 passed | `task-14-plane-green.log`; final-DLL rerun `task-14-plane-green-final.log` also passed 2/2. |

The regression tests verify:

1. `getBuffer` reuses the plane from the last successful release.
2. `createBuffer` reuses the plane from the last successful release.
3. Two simultaneously held buffers have distinct arrays, and writing one does not alter the other.
4. A released `DataBuffer` has `length() == 0`, so it no longer exposes the pooled array.

Gradle 9.9.1 was used for all Java runs. The DB test task emitted `BUILD SUCCESSFUL` even for the RED run while reporting `2 tests completed, 2 failed`; RED/GREEN counts above come from the test output and JUnit results, not only the Gradle exit text.

## Functional verification

| Suite | Mode | Result | Evidence |
|---|---|---:|---|
| `db.buffers.BufferMgrPlaneReuseTest` | native, final DLL | 2/2 passed | `task-14-plane-green-final.log` |
| `db.buffers.BufferMgrTest` | native, final DLL | 9/9 passed | `task-14-plane-native-buffer-tests-final.log` |
| `db.buffers.ChangeMapFileNativeTest` | native gate, final DLL | 20/20 passed | `task-14-plane-native-buffer-tests-final.log` |
| `db.buffers.BufferMgrTest` | default Java | 9/9 passed | `task-14-plane-final-java-test.log` |
| `db.NativeTablePersistenceTest` | real mode, final DLL | 5/5 passed | `task-14-plane-native-table-real-final.log` |
| `cargo test --lib` | Rust | 336/336 passed | `task-14-plane-cargo-lib.log` |

The first real-mode persistence run used the pre-commit release DLL (`sha256=afce75e4...`) and failed 5/5. The unchanged G6 script then ran its required `cargo build --release --target-dir target-l1table`, producing the final DLL (`sha256=4cdf8a3c...`). Rerunning the same persistence suite on that final DLL passed 5/5. The earlier failed log is retained as `task-14-plane-native-table-real.log`; the final result is the last log named in the table.

Final DLL used by the last functional runs:

- `native/ghidra-native/target-l1table/release/ghidra_native.dll`
- SHA-256: `4cdf8a3cadf78e650a856971bc2ed06b774a678253c913cf4e9cb7935c3da9f1`

## G6 raw metrics and threshold result

Command run without modifying the gate:

```text
powershell.exe -NoProfile -ExecutionPolicy Bypass -File \
  docs/programdb/tools/run-l1-btree-g6.ps1 \
  -Worktree D:/prog/github/ghidra-l1btree \
  -Evidence D:/prog/github/ghidra-l1btree/.superpowers/sdd/2026-11-29-l1-bplus-tree/task-14-plane-g6 \
  -Rounds 2
```

Raw observations (`task-14-plane-g6-run.log` and per-round `metrics.json`):

| Round | Mode | Import wall seconds | Open wall seconds |
|---:|---|---:|---:|
| 1 | Java / OFF | 32.255 | 17.169 |
| 1 | Native / ON | 52.423 | 18.173 |
| 2 | Java / OFF | 33.229 | 17.171 |
| 2 | Native / ON | 54.433 | 18.176 |

Means computed from all four raw observations:

| Cycle | OFF mean | ON mean | Delta | Delta % | Absolute limit | Relative limit | Result |
|---|---:|---:|---:|---:|---:|---:|---|
| import | 32.7420 s | 53.4280 s | 20.6860 s | 63.178792% | 2.1 s: FAIL | 5%: FAIL | **RED** |
| open | 17.1700 s | 18.1745 s | 1.0045 s | 5.850320% | 2.1 s: PASS | 5%: FAIL | **RED** |

Per-round checks also fail: import fails both limits in both rounds; open is under 2.1 seconds but exceeds 5% in both rounds. The script stopped at the first failing check (round 1 import), so it did not write a passing `summary.json`; the means above are calculated directly from the recorded raw round metrics.

All four G6 runs passed their functional/semantic checks before the performance failure: native identity and traffic were present, 8/8 comparison sections passed, decompiled count was 86, truncated sections were 0, known-ND was 0, and fallback warnings were 0.

## Changed files

- `Ghidra/Framework/DB/src/main/java/db/buffers/BufferMgr.java`
- `Ghidra/Framework/DB/src/test/java/db/buffers/BufferMgrPlaneReuseTest.java`
- `.superpowers/sdd/2026-11-29-l1-bplus-tree/task-14-plane-report.md`
- Selected text/JSON evidence under `.superpowers/sdd/2026-11-29-l1-bplus-tree/` (no build artifacts).

## Risks and concerns

- **G6 remains performance RED.** Native import is still much slower than OFF, and native open still exceeds the 5% relative limit. The plane pool did not move this gate to PASS.
- No post-change JFR allocation measurement was taken, so the reduction in `plane.clone()` allocation is not directly quantified here; the unchanged G6 wall-clock result is the performance evidence.
- The pool intentionally retains up to 16 MiB per manager at the maximum buffer size. The 256-entry bound limits this, but many long-lived managers can still retain substantial aggregate memory.
- Released native `DataBuffer` objects now report `length() == 0`. This is intentional alias isolation and is covered by the new tests; Java-mode behavior is unchanged.
- The initial persistence failure was tied to the stale pre-commit DLL artifact and disappeared after the required release rebuild. Final verification uses only the rebuilt DLL hash recorded above.

# Import-time attribution (npp, full analysis) — non-gate evidence

Purpose: decide *what to migrate next* by measuring where import time actually goes on the
Java path, instead of guessing from slice ownership. This is **attribution evidence, not a
gate**: the gate口径 stays `verify-native-headless.ps1` + `verify-mem-l1.ps1` (both off/on
rounds, same bytes).

## Method

| item | value |
| --- | --- |
| corpus | `docs/programdb/evidence/l2-mem/corpus/notepad++.exe`, sha256 `c52c9ed2…9464b3cf` |
| switches | **native path** — `ghidra.db.nativeBufferMgr.enabled`, `nativeManaged.enabled`, `nativeMem.enabled` all `true` with the module DLL; the log confirms `L0 native buffer manager ACTIVE`, `L1 native chained buffer ACTIVE`, `L1 native memory view ACTIVE` |
| analysis | `analyzeHeadless.bat … -import … -overwrite` **with** analysis (not `-noanalysis`) |
| sampler | `-XX:StartFlightRecording=settings=profile,filename=build/attrib/import-npp.jfr,dumponexit=true` |
| project | `build/l2-baseline/attrib-npp` (fresh per run) |
| wall | 302.3 s, exit 0 |
| samples | 7,833 `jdk.ExecutionSample` stacks (stack depth 96) |

Bucketing walks each stack from the leaf toward the root and credits the **first** frame that
matches a domain prefix; frames with no match fall into `other`. Leaf-only view is in
`hot-leaves.csv`, and `callers.txt` groups each hot leaf by its first non-JDK caller.

## Where the 302 s went

| bucket | share | est. seconds |
| --- | --- | --- |
| `kh: buffer/table engine` | 32.3% | 97.5 |
| `listing/code` | 14.8% | 44.8 |
| `gc/jvm` | 14.7% | 44.4 |
| `loader/import` | 12.9% | 39.1 |
| `storage/native` | 6.1% | 18.3 |
| `datatype` | 3.7% | 11.2 |
| `decompile` | 3.2% | 9.8 |
| `other` | 3.0% | 9.1 |
| `memory/filebytes` | 2.8% | 8.5 |
| `symbol` | 2.4% | 7.2 |
| `data` | 2.2% | 6.7 |
| `function` | 1.7% | 5.2 |
| `save/pack` | 0.1% | 0.4 |
| `reference` | 0.0% | 0.1 |

`kh:` is the generic key/value engine (Table/BufferMgr/ChainedBuffer/NodeMgr) — it is the
shared substrate every domain rides on, not one domain. This run is the **shipped path**: the
native buffer manager, native chained buffer and native memory view were all active (log lines
11/59/60/62), so `storage/native` 6.1% is FFI plus the native-backend bookkeeping around it,
and the log counts **92.3 M** data-path handle calls across 88 managers (largest single
manager 58.5 M) — one boxed `Long` and one map lookup each, on the pre-fix build.

## Three concrete findings

1. **`ConcurrentHashMap.get` 2.8% is entirely `db/buffers/NativeBufferMgrBackend.countHandleCall`.**
   The evidence counter (`HANDLE_CALLS = ConcurrentHashMap<Long, AtomicLong>`, one map lookup
   per native call, 12 call sites) is charged to the hot path even when nobody reads it. On
   the native path this is pure overhead introduced by our own accounting.
2. **FFM access validation 3.3%** (`MemorySessionImpl.checkValidStateRaw`, callers
   `DataBuffer.getLong` 1.6%, `getInt` 0.6%, `putInt` 0.4%): every field read/write validates
   the `MemorySegment` session.
3. **Java-side node churn ~3.4%**: `db/NodeMgr.releaseNodes` 2.4% (`Table.getRecord` 0.8%,
   `getRecordAtOrAfter` 0.3%, `ShortDurationFieldKeyIterator.initialize` 0.3%) plus
   `db/ChainedBuffer.countAllocatedDataNodes` 1.0% (`DBBuffer.countAllocatedDataNodes`), and
   `BufferMgr.getBuffer`'s `HashMap.putVal` 0.9%. GC is 14.7% on top of that — allocation
   pressure from the same node objects.

Sleigh interpretation (`VarnodeContext.getMemoryValue` 1.1%, `SleighParserContext` 0.8–0.9%,
`RegisterManager.getRegister` 0.5%) is ~3% and belongs to analysis proper, not to storage.

## What this implies for the next slice

Business-domain slices are individually small on this corpus: `memory/filebytes` 2.8%,
`symbol` 2.4%, `function` 1.7%, `reference` 0.0%. That is consistent with the M1 timing
result (DA103): migrating one domain's storage moves ~1% of wall time, inside noise.

The larger, cheaper levers are substrate and allocation:

- counter fast path (finding 1) — a field-cached counter, semantics unchanged, ~2.8% on the
  native path;
- allocation attribution (finding 3) — one more JFR round on `ObjectAllocationSample` to see
  whether a single allocation site dominates the 14.7% GC.

Caveat: single corpus, single run, sampling (~10 ms period) — treat differences under ~3%
as noise.

## Fix applied and re-measured (2026-12-10)

Finding 1 was fixed first (owner decision: `1`). `NativeBufferMgrBackend` now keeps a
`HandleCounter { long bm; AtomicLong calls; }` per handle in a per-loader array, so the data
path compares a `long` instead of calling `ConcurrentHashMap.get(Long)` — which also removed a
`Long` allocation per native call. The static `HANDLE_CALLS` map stays as the fallback, so
`handleCalls(bm)` and its per-handle semantics are unchanged.

| stage | wall | `ConcurrentHashMap.get` | of which `countHandleCall` |
| --- | --- | --- | --- |
| before | 302.3 s | 2.8% | 2.8% |
| first attempt (hot handle only) | 334.4 s | 1.4% | 1.4% |
| final (array scan) | 247.6 s | **0.1%** | 0 (rest is log4j/Felix start-up) |

Same corpus, same switches (native path), same sampler. On-CPU share 2.8% → 0.1%; the wall
column is kept for completeness only — three runs spread ±15%, so no wall-time claim is made.
Aggregates for the final run are in `../import-npp-after2/buckets.csv`.

Gate re-check after the change (`verify-index-stream.ps1`, npp, process mode): `RESULT: PASS`,
`TOTAL tables=63 columns=55 served=124,503 unsupported=10 fallback=0 mismatch=0`,
`TOTALADDR rows=92,191` — evidence in `evidence/ls4-m1/20261210-index-stream/npp-counter-fix/`.
`db.NativeIndexRowStreamTest` and the two counter-asserting buffer tests pass.

# E2 evidence contract — LS-2 #17/#18 code events Java shell wiring

## 1. Scope

Implements only the **E2** unit of `docs/programdb/design/t1-ls2-code-events-design.md` §4 and §7 (DA182):
the six `CodeManager` `CODE_*` producer sites submit operation-level facts to the E1 kernel event face
(types 18/19/20) and re-deliver the located event as the same `ProgramChangeRecord` in the same write
lock, with the old/new object references carried by a thread-local side channel. When the native route is
unavailable or an address cannot be packed, the Java `program.setChanged(...)` path is taken unchanged.

Out of scope: E0 (`NativeEventDispatcher` unification, already committed as `c3c89bd5d4`), E1 (kernel event
face, already committed as `6d1f14cf6a`; ABI minor bump and DLL rebuild in `4d4007063a`), E3 oracle
differential and closure, Rust/header/ABI/schema/`.gbf`, product switch defaults.

## 2. Landing points

- `Ghidra/Framework/DB/src/main/java/db/NativeMemoryView.java`: ABI minor 3 already consumed; new constants
  `GN_EV_CODE_BLOCK_ADDED=18`, `GN_EV_CODE_RANGE_REMOVED=19`, `GN_EV_CODE_ROW_REPLACED=20`; `CodeEventDetail`
  record (seq, addr1, addr2, tableNum, rowKey, flags); bindings `gn_code_commit_block_added` /
  `gn_code_commit_range_removed` / `gn_code_commit_row_replaced` (`JAVA_INT + 6×JAVA_LONG + ADDRESS`) and
  `gn_code_event_detail` (`JAVA_INT + 2×JAVA_LONG + ADDRESS`); wrappers
  `commitCodeBlockAdded/RangeRemoved/RowReplaced(manager, tableNum, key, addr1, addr2, flags, outErr)` and
  `codeEventDetail(manager, seq, outErr)`.
- `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/ProgramDB.java`:
  `NATIVE_CODE_EVENTS_PROPERTY = "ghidra.db.nativeCodeEvents.enabled"`, `SEQUENCE_UNAVAILABLE = Long.MIN_VALUE`,
  `CodeEventValue` record, `ThreadLocal<ArrayDeque<CodeEventValue>>` side channel (`pushCodeEventValue`,
  `discardCodeEventValue`, package-private `pollCodeEventValue`), `isNativeCodeEventsEnabled()` (property
  unset → follows `MemoryMapDB.isNativeMemEnabled()`), `commitCodeFact(kind, tableNum, key, addr1, addr2, flags)`
  and `dispatchCodeEventNow(seq, event, start, end)`.
- `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/NativeEventDispatcher.java`:
  `locatedCodeEvents` thread-local; `locateCommittedCodeEvent(memory, view, manager, kind, tableNum, key)`
  polls single events (cap 8×64), routes non-matching ones through the normal `route`, matches
  kind+table+key, loads `codeEventDetail`; `dispatchCodeEventNow` validates the side-channel entry and
  kind↔event mapping (`CODE_ADDED`↔18, `CODE_REMOVED`↔19, `CODE_REPLACED`↔20), consumes invisible events as
  `suppressedCount++`, else calls `program.setChanged(event, start, end, old, new)`.
- `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/code/CodeManager.java`: helper
  `fireCodeEvent(kind, tableName, key, addr1, addr2, flags, event, start, end, oldValue, newValue)` and
  `codeTableNum`/`packEventAddress`; the six sites follow the design table: block listing `:629`
  (block_added Instructions NO_KEY flags 0); single instruction `:685` (block_added
  `addrMap.getKey(address,true)` flags 0); single data `:1975` (block_added `record.getKey()` flags 0);
  `clearComments` `:2133` (range_removed Comments NO_KEY flags 2, only when records were deleted);
  `clearCodeUnits` `:2248` (range_removed Instructions NO_KEY flags 1, old `cu`); `replaceDataTypes`
  `:3445` (row_replaced per replaced row `rec.getKey()` flags 0). `DataType.DEFAULT` early return and the
  empty-comment no-event rule stay in Java.

## 3. Test inventory

`Ghidra/Framework/SoftwareModeling/src/test/java/ghidra/program/database/mem/NativeCodeEventWiringTest.java`
(new, `AbstractGenericTest`, 5 tests, real `DomainObjectListener` + `program.flushEvents()`):

1. `testCreateDataFiresCodeAddedWithNewValueIdentity` — CODE_ADDED range + `newValue` same instance.
2. `testClearCodeUnitsFiresCodeRemovedWithOldValueIdentity` — CODE_REMOVED with pre-clear `cu` identity.
3. `testClearCommentsFiresOnlyWhenCommentRemoved` — comment hit emits one CODE_REMOVED; miss emits none.
4. `testReplaceDataTypesFiresCodeReplacedPerHitRow` — one CODE_REPLACED per replaced row, start=end=row addr.
5. `testKernelGateClosedCodeWritesAreConsumedWithoutProductEvents` — kernel gate closed: code write emits no
   CODE_ADDED product event, suppressed counter grows, queue drained; reopen emits exactly one RESTORED before
   the next CODE_ADDED.

## 4. Evidence and XML quadruples

Quadruples are read from `Ghidra/Framework/SoftwareModeling/build/test-results/test/TEST-*.xml`; Gradle's
exit code is not the pass criterion (`ignoreFailures=true`).

| Run | Log | XML suite | tests | failures | errors | skipped |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| Red (production files stashed, HEAD baseline) | `docs/programdb/evidence/rust-core/e2/logs/e2-red.log` | `TEST-ghidra.program.database.mem.NativeCodeEventWiringTest.xml` | 5 | 1 | 0 | 0 |
| Green (final E2) | `docs/programdb/evidence/rust-core/e2/logs/e2-green.log` | `TEST-ghidra.program.database.mem.NativeCodeEventWiringTest.xml` | 5 | 0 | 0 | 0 |
| Regression | `docs/programdb/evidence/rust-core/e2/logs/e2-regression.log` | `NativeEventDispatcherTest` 4/0/0/0, `MemoryEventDispatchNativeTest` 3/0/0/0, `MemoryBlockNativeReadTest` 13/0/0/0, `MemoryBlockNativeOutcomeTest` 5/0/0/0, `MemoryMapAddressIndexNativeTest` 3/0/0/0, `MemoryMapStructureNativeTest` 4/0/0/0, `MemoryBlockNativeDifferentialTest` 3/**1**/0/0, `NativeCodeAdapterFailureTest` 4/0/0/0 | | | | |

`e2-green-attempt1.log` is an earlier run with temporary diagnostics and is superseded by `e2-green.log`.

## 5. Deviations and decisions

1. **FunctionDescriptor arity fix**: the three `gn_code_commit_*` handles were first bound with 7 `JAVA_LONG`
   parameters instead of 6, causing `WrongMethodTypeException` on every code write and a silent fallback to
   `setChanged`; corrected to `(JAVA_INT, JAVA_LONG ×6, ADDRESS)` matching `ffi_events.rs:215-280` and
   `ghidra_native_db.h:2484-2492`.
2. **Gate-closed ordering test scope**: the first `createData` also resolves the builtin type, which fires
   `SOURCE_ARCHIVE_CHANGED` and `DATA_TYPE_ADDED` (ordinary Java DataTypeManager events, not code events).
   The test clears the listener list after asserting suppression and before reopening the kernel gate, so
   RESTORED-vs-CODE_ADDED ordering is observed from a clean list. Production code is unchanged.
3. **Single-consumer check**: kept as a static grep assertion in review (`pollEvents(` call sites only in
   `NativeEventDispatcher.java`), not as a test method.
4. **replaceDataTypes ids**: the test resolves `IntegerDataType`/`LongDataType` through
   `DataTypeManager.resolve` then `getID` because builtin datatype `getID()` returns `NULL_DATATYPE_ID`.
5. **Pre-existing regression failure (not from E2)**: `MemoryBlockNativeDifferentialTest
   .testRandomReadsAgreeWithTheJavaPath` fails identically with and without the E2 working-tree changes
   (verified by stashing the four modified production files: same `tests=3 failures=1 errors=0 skipped=0`,
   same assertion at `MemoryBlockNativeDifferentialTest.java:320`).
6. **ABI/DLL unchanged by E2**: E2 only consumes E1 symbols; the rebuilt DLL from `4d4007063a` (minor 3)
   is already in `Ghidra/Framework/DB/build/os/win_x86_64/`.

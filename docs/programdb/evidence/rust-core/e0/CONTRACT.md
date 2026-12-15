# E0 evidence contract — unified native event dispatcher

## 1. Scope

Implements only the **E0** unit of `docs/programdb/design/t1-ls2-code-events-design.md` §5 and §6, plus the two #16 residuals folded in by DA182:

1. A single native-event consumer (`NativeEventDispatcher`) polls the native manager, dispatches visible events via the existing product-event handlers, and consumes suppressed events as invalidate-only work.
2. Gate/RESTORED dedup follows §6.2: the Java-side `setEventsEnabled(true)` call is authoritative; the kernel RESTORED event is suppressed if Java already emitted one, and otherwise delivered once.
3. Residual ①: `visible=0` BYTES events invalidate `CodeManager` through `MemoryMapDB.memoryChanged(addr,end)` without emitting `ProgramEvent.MEMORY_BYTES_CHANGED`.
4. Residual ②: a BYTES event with `GN_EVENT_NO_KEY`/no detail degrades to a full invalidate (`memoryChanged(null,null)`) and increments a dropped-event counter; neither drop path is silent.

Out of scope (unchanged by design): E1/E2 kernel work, the six CODE_* producer changes, `DomainObjectAdapter.setEventsEnabled`/`gn_events_set_enabled` bodies (no gate mirror, O-A), Rust/header/ABI/schema/`.gbf`, and product switch defaults.

## 2. Landing points

- `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/NativeEventDispatcher.java` (new): package-private, holds the `NativeMemoryView` binding, the kind→handler registry, `dispatchAll()` (single `pollEvents(manager, 64, false)` loop until empty), RESTORED dedup, suppressed BYTES split, degrade counters, and unhandled-kind counter. Single consumer confirmed by static grep (§5).
- `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/ProgramDB.java`: owns the sole dispatcher instance, exposes it to `MemoryMapDB`, and records the Java-side RESTORED marker in `setEventsEnabled` without changing `super` behavior.
- `Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/mem/MemoryMapDB.java`: `dispatchNativeEvents()` is a one-line delegate; native-event handling is performed through package-private helpers calling the existing `fireBlock*`/`fireBytesChanged`/`decodeNativeEventAddress`/`getBlockById`. `MemoryBlockDB.java:467,493` call sites are untouched.
- `Ghidra/Framework/SoftwareModeling/src/test/java/ghidra/program/database/mem/NativeEventDispatcherTest.java` (new): four E0 regression tests.
- `Ghidra/Framework/SoftwareModeling/src/test/java/ghidra/program/database/mem/MemoryEventDispatchNativeTest.java`: LS-1 test preserved; only the queue-residue assertion changed (§6).

## 3. Test inventory

- `NativeEventDispatcherTest.testNormalNativeWriteInvalidatesCachedInstruction`: a real native `MemoryBlockDB.putBytes` invalidates a parsed instruction in `CodeUnitCache` (two fetches are not the same object) and emits exactly one `MEMORY_BYTES_CHANGED`.
- `NativeEventDispatcherTest.testSuppressedNativeWriteInvalidatesCacheWithoutProductEvent` (#16 residual ①): with the kernel gate closed, a native write produces zero product events but still invalidates the cached instruction; reopening the gate emits exactly one RESTORED and the next write one BYTES event, RESTORED first.
- `NativeEventDispatcherTest.testNoKeyBytesEventDegradesToFullInvalidate` (#16 residual ②): a BYTES event with `GN_EVENT_NO_KEY` and no detail goes through the package-private handler seam; cached instruction is invalidated and the degraded counter increments twice with zero product events.
- `NativeEventDispatcherTest.testJavaGateReopenRestoredIsNotDuplicatedByKernel`: Java `setEventsEnabled(true)` followed by kernel gate reopen does not double-fire RESTORED.
- `MemoryEventDispatchNativeTest` (3 LS-1 tests): bytes-changed decode, split/join product-event parity, and suppressed-event behavior remain green.

Commands (offline, product switches unchanged; test init only opens the native-memory gate):

```
.\gradlew.bat --offline --console=plain -I docs/programdb/tools/native-mem.init.gradle :SoftwareModeling:test --tests ghidra.program.database.mem.NativeEventDispatcherTest
.\gradlew.bat --offline --console=plain -I docs/programdb/tools/native-mem.init.gradle :SoftwareModeling:test --tests ghidra.program.database.mem.MemoryEventDispatchNativeTest
```

## 4. Evidence and JAXB XML quadruples

Quadruples are read from the JUnit XML files `Ghidra/Framework/SoftwareModeling/build/test-results/test/TEST-*.xml`; the Gradle exit code is not used as the pass criterion.

| Run | Log | XML suite | tests | failures | errors | skipped |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| Red (pre-fix E0 tests, before dispatcher/gate/cache fixes) | `docs/programdb/evidence/rust-core/e0/logs/e0-red.log` | `NativeEventDispatcherTest` (historical: 3 tests) | 3 | 3 | 0 | 0 |
| Green (final E0 tests) | `docs/programdb/evidence/rust-core/e0/logs/e0-green.log` | `TEST-ghidra.program.database.mem.NativeEventDispatcherTest.xml` | 4 | 0 | 0 | 0 |
| Regression (LS-1) | `docs/programdb/evidence/rust-core/e0/logs/e0-regression.log` | `TEST-ghidra.program.database.mem.MemoryEventDispatchNativeTest.xml` | 3 | 0 | 0 | 0 |

Red-log key evidence: `3 tests completed, 3 failed`; three `AssertionError` failures in the pre-fix tests (`testNormalNativeWriteInvalidatesCachedData` line 223, `testSuppressedNativeWriteInvalidatesCacheWithoutProductEvent` line 244, `testJavaGateReopenRestoredIsNotDuplicatedByKernel` line 278). Green log key evidence: four `✓ PASSED Test: NativeEventDispatcherTest - …` lines and `BUILD SUCCESSFUL in 17s`. Regression log key evidence: three `✓ PASSED Test: MemoryEventDispatchNativeTest - …` lines and `BUILD SUCCESSFUL in 19s`.

## 5. Single-consumer static evidence

Production-tree grep for `pollEvents(`:

```
Ghidra/Framework/DB/src/main/java/db/NativeMemoryView.java:1726: public List<EventRecord> pollEvents(long manager, int cap, boolean visibleOnly) {
Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/NativeEventDispatcher.java:37:  * taken with {@code pollEvents(manager, 64, false)} ...
Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/NativeEventDispatcher.java:172: view.pollEvents(manager, EVENT_POLL_CAP, false);
```

Only one production call site exists (`NativeEventDispatcher.java:172`); the other two lines are the API definition and a javadoc reference.

## 6. Deviations and decisions

1. **LS-1 queue-residue assertion only**: `MemoryEventDispatchNativeTest.testSuppressedEventsDoNotReachProgram` previously expected the suppressed event to remain queued; it now asserts `eventCount(..., false) == 0`, because E0 consumes suppressed BYTES as invalidate-only work. All product-event assertions (no BYTES while suppressed, one RESTORED after reopening, one BYTES from the next write, RESTORED before BYTES) are unchanged.
2. **Test writes outside seeded instruction**: `MemoryMapDB.checkRangeForInstructions` rejects writes overlapping a defined instruction; the native-write tests write at `0x1004`, outside the two-byte seeded instruction at `0x1000`. Product code is unchanged.
3. **Native code projection enabled in the new test**: `CodeManager.getInstructionAt` refreshes the same `InstructionDB` object after plain `invalidate()` unless the native code adapter is active; `NativeEventDispatcherTest` sets `ghidra.db.nativeCode.enabled=true` (restoring the ambient value afterward) so the `assertNotSame` cache-invalidity check observes a fresh instruction object, matching the intended `CodeManagerTest.testMemoryChangedInvalidatesCachedInstruction` semantics.
4. **No-detail BYTES seam**: a normal public write always packs an address into the native event detail, so residual ② is tested through the package-private `dispatchOneNativeEventForTests(EventRecord, EventDetail)` seam with `GN_EVENT_NO_KEY`/null detail; no product API was widened.
5. **Gate mirror omitted per O-A**: `DomainObjectAdapter.setEventsEnabled` and `gn_events_set_enabled` stay untouched; the dispatcher uses `event.visible` as its sole dispatch criterion, so the product gate does not stop suppress-period invalidation work.
6. **ABI untouched**: `GN_ABI_VERSION` and `NativeMemoryView.EXPECTED_MINOR` remain at their prior values; no Rust files were rebuilt or edited by this unit.

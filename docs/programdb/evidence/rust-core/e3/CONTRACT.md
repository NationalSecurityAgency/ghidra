# E3 evidence contract — LS-2 #17/#18 code events closure

## 1. Scope

Implements the **E3** unit of `docs/programdb/design/t1-ls2-code-events-design.md` §8.3 (DA182): the Java
test gaps left by E2 (instruction-side `CODE_ADDED` aggregation/identity, `DataType.DEFAULT` zero-event,
the #18 Java-gate BYTES invalidation-only contract) and the oracle differential (`ProgramChangeRecord`
six-field sequence, Java engine leg vs native shell leg). No production code changed (`git diff HEAD --
src/main` empty); no Rust, header, ABI, schema, `.gbf`, or switch default change.

Out of scope and already landed: E0 dispatcher (`c3c89bd5d4`), E1 kernel event face (`6d1f14cf6a`), ABI
minor 3 + DLL rebuild (`4d4007063a`), E2 shell wiring (`9ebf51a5aa`). #16 NO_KEY degrade case was already
pinned by `NativeEventDispatcherTest.testNoKeyBytesEventDegradesToFullInvalidate` and is not repeated.

## 2. Landing points

- `Ghidra/Framework/SoftwareModeling/src/test/java/ghidra/program/database/mem/NativeCodeEventInstructionGateTest.java`
  (new, 368 lines, 4 tests): Toy:BE:64:default, nativeMem/nativeTable/nativeCode=true, nativeCodeEvents
  cleared (follows nativeMem); `@After` restores ambient switches.
  1. `testCreateSingleInstructionFiresCodeAddedWithIdentity` — `parsePrototype` single instruction →
     one `CODE_ADDED`, `start..maxAddr`, oldValue null, `assertSame(created, newValue)`.
  2. `testAddInstructionsBlockFiresSingleAggregateCodeAdded` — manual `InstructionBlock` +
     `PseudoInstruction` + `InstructionSet`, `listing.addInstructions` → one `CODE_ADDED`, null old/new.
     Toy seed `0x55` decodes as 2-byte `imm r5,#0x155`; starts `[0x1000,0x1002,0x1004,0x1006]`,
     expected end `0x1007`.
  3. `testCreateDataDefaultFiresNoCodeAdded` — `createData(at, DataType.DEFAULT)` → zero `CODE_ADDED`.
  4. `testJavaGateClosedBytesWriteInvalidatesOnlyThenOneRestored` — `setEventsEnabled(false)` +
     `putByte(0xAB)` → zero events; reopen → exactly one `RESTORED`; cache modification count rises
     (invalidate-only); byte reads `0xAB`.
- `Ghidra/Framework/SoftwareModeling/src/test/java/ghidra/program/database/mem/NativeCodeEventDifferentialTest.java`
  (new, 1 test `testNativeCodeEventsMatchJavaOracle`): Java leg (mem/table/code/codeEvents all cleared,
  nativeMem=false) vs native leg (mem/table/code=true, codeEvents cleared) opened sequentially; same
  script createInitializedBlock(0x1000,64) → createData(Integer) → setComment/clearComments hit+miss →
  block.putByte → clearCodeUnits → resolve Int/Long + createData + replaceDataTypes, full sequence
  including RESTORED position; six-field normalization (eventType/start/end/object/old/new) with null,
  Address→spaceID@offset, CodeUnit→class+min..max, MemoryBlock→name+range, DataType→pathName,
  MemBuffer→membuffer, UniversalID→universal-id, else class+toString; both programs named
  `DifferentialOracle` because the name leaks into module/group record toString; asserts legs contain
  CODE_ADDED/CODE_REMOVED/CODE_REPLACED/MEMORY_BYTES_CHANGED/RESTORED; first difference reports index and
  both renditions.

## 3. Evidence and XML quadruples

Quadruples are read from `Ghidra/Framework/SoftwareModeling/build/test-results/test/TEST-*.xml` (tests /
skipped / failures / errors); Gradle exit code is not the pass criterion (`ignoreFailures=true`).

| Run | Log | XML suite | tests | failures | errors | skipped |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| InstructionGate red (compile, missing imports/Type) | `logs/e3-red-instructiongate.log` (=`e3-firstrun-instructiongate.log`) | `NativeCodeEventInstructionGateTest` | — | — | — | — |
| InstructionGate green | `logs/e3-green-instructiongate.log` | `NativeCodeEventInstructionGateTest` | 4 | 0 | 0 | 0 |
| Differential first red (leg name leak / switch assert / UniversalID) | `logs/e3-firstrun-differential.log`, `logs/e3-red-differential.log` | `NativeCodeEventDifferentialTest` | — | — | — | — |
| Differential green | `logs/e3-green-differential.log` | `NativeCodeEventDifferentialTest` | 1 | 0 | 0 | 0 |
| Dispatcher regression | `logs/e3-green-dispatcher.log` | `NativeEventDispatcherTest` | 4 | 0 | 0 | 0 |
| Combined final green | `logs/e3-green-final.log` | see below | | | | |

Final combined run (5 suites, all green): `NativeCodeEventInstructionGateTest` 4/0/0/0,
`NativeCodeEventDifferentialTest` 1/0/0/0, `NativeCodeEventWiringTest` 5/0/0/0,
`NativeEventDispatcherTest` 4/0/0/0, `MemoryEventDispatchNativeTest` 3/0/0/0.

## 4. Deviations and notes

1. **Block-aggregation case**: Toy `0x55` seed instructions are 2 bytes; per-byte `getInstructionAt`
   checks inside an instruction return null, so the test asserts the four exact starts and end `0x1007`
   rather than stepping byte by byte.
2. **#16 residual**: not re-added; `NativeEventDispatcherTest.testNoKeyBytesEventDegradesToFullInvalidate`
   already asserts full-invalidate-only + `getNativeEventDegradedCount()` increment.
3. **Oracle normalization**: UniversalID values are minted per program and cannot match across legs;
   normalized to the literal `universal-id`. Leg program names must match (`DifferentialOracle`) because
   module/group record `toString` leaks the name.
4. **Known tooling note**: whole-file `write` of large new test sources in the test directory silently
   no-oped twice; the final files were written via `edit` and byte-verified (13878 / 13244 bytes, UTF-8
   no BOM, first bytes `/*`).

# L1 table final review fix wave — report

Date: 2026-11-29 (Asia/Tokyo)
Worktree: `D:\prog\github\ghidra-l1table`, branch `l1/table`
Scope: the two final-review finding lists (native side + Table routing side), one fix wave.

## Status

Complete. All findings addressed; deferred items untouched.

Commits (not amended, not pushed):

- `cbfbf0a0a4` — `fix(db): relocate native iterators and reset storages after save`
- `f2e9b6e4c9` — `docs(programdb): record final review fixes and re-run counts`

## Important 1 — native iterator relocation

**Change.** `NativeTableStorage.NativeRecordIterator` now snapshots `Table.modCount` when each page is anchored (`expectedModCount`, `NativeTableStorage.java:1073`; snapshots at `:1330`, `:1344`, `:1378`). `advance()` checks it (`:1271`) and, on a mismatch, `reopen()` (`:1254`) releases the native cursor, clears the decoded page and re-opens **exclusively at `current.getKey()`** in the direction being read; before anything was returned it re-opens at the start position. This matches `LongKeyRecordIterator.getRecordLeaf` and makes the existing `Table.java:3130` / iterator javadocs true.

**Tests.** `TableStorageRoutingTest.testNativeIteratorRelocatesAfterSameTableWrite` (`TableStorageRoutingTest.java:253`) iterates forward and reverse, deletes the current/neighbouring records and inserts neighbours mid-iteration, and asserts no deleted key is replayed and no insert is hidden. `NativeTableStorageTest.testIteratorDeleteLastReturnedRecord` (`NativeTableStorageTest.java:337`) covers `delete()` on a storage without an owner.

**RED.** With the `tableChanged()` check disabled (`if (false && ...)`) the gated test failed:

```
TableStorageRoutingTest > testNativeIteratorRelocatesAfterSameTableWrite FAILED
java.lang.AssertionError at TableStorageRoutingTest.java:291
```

**GREEN.** Gated run: `db.NativeTableStorageTest` 9/9 + `db.DBRecordCodecTest` 10/10 + relocation 1/1 = 20/20, 0 skipped; default run skips this test only.

## Important 2 — save/saveAs replaces the native BufferMgr handle

**Change.** `DBHandle.resetNativeStorages()` (`DBHandle.java:791`) closes and resets every table's native storage through the same `Table.resetNativeStorage()` the reload path uses. `resetNativeStoragesIfHandleChanged(long)` (`:805`) compares the pre-save `bufferMgr.getNativeHandle()`. Wired into `save` (`:835`, `:848`), `saveAs(BufferFile,...)` (`:874`, `:898`) and `saveAs(BufferFile, Long,...)` (`:930`, `:949`); `saveAs(File,...)` delegates to the `BufferFile` overload, so the reset happens once (`:977`).

**Tests.** `TableStorageRoutingTest.testResetNativeStoragesOnlyWhenHandleChanges` (`TableStorageRoutingTest.java:718`) proves unchanged handle keeps both storages and a replaced handle drops every table. `testSaveAsKeepsStorageWhenNativeHandleIsUnchanged` (`:746`) exercises the real `DBHandle.saveAs(File,...)` path when the handle does not change.

**RED.** With `resetNativeStorages()` disabled the test failed at the replaced-handle assertion:

```
TableStorageRoutingTest > testResetNativeStoragesOnlyWhenHandleChanges FAILED
java.lang.AssertionError at TableStorageRoutingTest.java:726
```

**GREEN.** Same default run as above: 0 failures.

## Important 3 — acceptance §6 maxKey limitation

**Change.** `docs/programdb/L1-TABLE-FACADE-ACCEPTANCE.md:137` now names the reversed scan (`maxKey.compareTo(...) > 0` keeps the **minimum** long key, `Table.java:515`), drops the "native routed put" attribution, states that `putLongKeyRecord` uses the same `maximumKey < recKey` test, explains the key-allocator consequence (`getKey() == getMaxKey()+1`, `Table.java:800`, used e.g. by `BigRefListV0.java:199`) and the resulting primary-key collision risk, keeps the "fix deferred upstream" position and marks it pre-existing.

## Important 4 — full-suite failure recorded

**Change.** New bullet at `docs/programdb/L1-TABLE-FACADE-ACCEPTANCE.md:132`: full `:DB:test` is 400 tests with the single pre-existing failure `db.buffers.RecoveryFileNativeTest.l0OnWithB1OffStillUsesJavaRecovery`, why it needs `-I docs/programdb/tools/native-managed.init.gradle`, that it reproduces at `83a6c19558` (before the Table routing commits), and the exact reproduction command.

## Cheap corrections

| Item | Change | Covering test / evidence |
|---|---|---|
| rebuild `maximumKey` field | `Table.java:533` syncs `maximumKey = tableRecord.getMaxKey()` after the possible raise | `testRebuildKeepsMaxKeyForRoutedWrites` (`TableStorageRoutingTest.java:488`); RED with the line removed failed at `:504` |
| `deleteNativeAll` root | `Table.java:1442` forces `rootBufferId = -1` on an emptied table, matching Java `deleteAll` (`Table.java:714`) | `testDeleteAllClearsRootEvenWhenStorageKeepsOne` (`:367`); RED line 377 |
| header / rustdoc page semantics | `ghidra_native_db.h:663-683` and `ffi_table.rs:441,533` now state partial pages return `GN_OK` + entries + `has_more=1`; `GN_E_BUFFER_TOO_SMALL` only when no entry fits; "from every export" qualified for invalid-argument calls; `out_page == NULL && cap == 0` probe documented | Rust `iterator_page_too_small_retries_without_position_change` includes the probe assertion (`ffi_table.rs:1137`) |
| `write_page` order | `ffi_table.rs:164` checks `page.required` before any copy and returns without touching the caller plane | same Rust test |
| `decodePage` overflow | `NativeTableStorage.java:1408` uses `bodyLength > bytes - at` | existing buffer-too-small/iterator tests |
| BufferMgr javadoc link | `BufferMgr.java:383` names `doSetSourceFile(BufferFile)` instead of the nonexistent `setSourceFile` link | javadoc/compile |
| `isWhitelisted` javadoc | `NativeTableStorage.java:284` explains the real guard (`DBRecordCodec#isSupported` -> `useLongKeyNodes()`), not a packed IndexField type >7 | `NativeTableStorageTest.testWhitelistExcludesMasterAndIndexSchemas` |
| acceptance §1 lifecycle | line 16: "reload 后重开；addIndex 不重置"; save/saveAs handle change resets storages | `testAddIndexKeepsNativeStorage`, `testReloadResetsStorage`, reset tests |
| acceptance §3.5 wording | line 83: "6 assume-skipped (1 passed, 0 failed)" | — |
| lifecycle tests | `invalidate()` closes/never re-selects (`:700`); `tableRecordChanged()` keeps storage (`:682`) | both pass |
| master/index whitelist pin | `NativeTableStorageTest.java:507` with a native buffer-manager positive control | native gate 9/9 |
| trailing newlines | added to `DBRecordCodec.java`, `NativeTableStorage.java`, `TableStorage.java`, `DBRecordCodecTest.java`, `NativeTableStorageTest.java`, `ghidra_native_db.h`, `TableStorageRoutingTest.java`, `native-table.init.gradle`, acceptance.md, `probe-summary.json` | `git diff --check` clean |
| stale texts | `native-table.init.gradle:12` now names the gated relocation test; `L1TableProbe.java.txt:6` no longer says "never committed" | — |

## Test results (observed)

Default mode (no init script; `TableStorageRoutingTest`, `DBLongKeyTableTest`, `DBIndexedTableTest`, `DBTest`, `TableConcurrencyTest`, `TableTest`, `DBRecordCodecTest`, `NativeTableStorageTest`):

- Total **150 tests / 0 failures / 0 errors / 9 skipped** (`BUILD SUCCESSFUL in 1m 6s`).
- Per class: codec 10, routing 22 (1 skip), long-key 50, indexed 24, table 2, concurrency 11, DBTest 22, native storage 9 (8 skips).
- 9 skips = 8 native-only `NativeTableStorageTest` cases + the gated relocation test; all are `Assume` skips because `BufferMgr.getNativeHandle()==0` without the gate.

Native gate (`-I docs/programdb/tools/native-table.init.gradle`, `--tests db.NativeTableStorageTest --tests db.DBRecordCodecTest --tests db.TableStorageRoutingTest.testNativeIteratorRelocatesAfterSameTableWrite`):

- **20 tests / 0 failures / 0 errors / 0 skipped** (`BUILD SUCCESSFUL in 19s`).

Rust (`cargo test --lib`): **220 passed / 0 failed / 0 ignored**.

## Deferred (untouched)

Statistics/isConsistent positive tests, scratch retention, test-engine handle-scheme/128-sparse defense notes, `deleteRecord(Field)` guard, rebuild error-wrapping mismatch, full §9.3 matrix, per-record FFM edge behaviors. The reversed `rebuild` maxKey **scan** remains an upstream fix (documented, not changed). Full `:DB:test` was not re-run, per the dispatch.

## Concerns

- Running the whole `TableStorageRoutingTest` class under the native init script is not supported: `testUnsupportedSchemaFallsBack` asserts the fixture `DBHandle` uses a Java `BufferMgr`, which the init script turns native. The relocation test is therefore run as a single gated method; its javadoc says so.
- Under that gated single-method run, the class fixture's table is created with switches on, so its initial native storage is replaced by the fake without an explicit close (test-fixture leak in the test engine only, not production code).
- The acceptance doc keeps the Task-5 numbers in §3.1–§3.5/§4/§7 and adds §3.6 with the final re-run numbers, so the historical evidence files stay truthful.
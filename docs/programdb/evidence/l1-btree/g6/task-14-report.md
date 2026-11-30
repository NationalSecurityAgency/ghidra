# Task 14 phase A report

## Status

**RED: G6 performance acceptance is not met.** Source/test work is committed at
`f52e6caaa8`; the gate and limits were not changed. No push, merge, PR, main-repo
product edit, disk-format change, or dependency change was made.

## RED/GREEN evidence

### Iterator cursor reuse

- RED against HEAD `b75fa0642a`: the final `NativeTableStorageTest` suite ran
  10 tests with 1 failure (`build/task14-iterator-red.txt`, copied under
  `task14-tests/`). The direction-switch regression required at most three
  downcalls for two switches; HEAD's two cursor re-opens exceeded that bound.
  The stale-page test is a compatibility regression and also passes on HEAD.
- Intermediate GREEN attempt exposed a real exhaustion regression: an already
  exhausted cursor was reopened (existing `testIteratorCursorRelease` failed,
  10 tests / 3 failures). The exhaustion check was restored before cursor
  reopening. Several initial new assertions also misread Java's repeat-current
  semantics; they were corrected before the final run.
- Final GREEN: `NativeTableStorageTest` 10/10 passed, 0 failures/skips
  (`task14-tests/task14-iterator-green.txt`). Coverage includes stale decoded
  entries, deletion of the returned/current record, direction changes, cursor
  reuse, exhaustion, cursor release, paging, and overflow retry.
- Production real-mode cursor phase: PASS with `stalePage=1 directionSwitch=1`
  over a saved/reopened persistent tree (`task14-tests/task14-cursor-real.txt`).
- `cargo test --lib`: 336 passed, 0 failed, 0 ignored.
- Real-mode `run-l1-btree-cross-open.ps1`: 5 tests, 0 skipped/failures/errors;
  `BTREE_CROSS_OPEN PASS directions=2/2 physicalDumps=16/16 semanticViews=8/8
  productionFfmCursor=1/1 indexedVariableChains=4/4`
  (`task14-tests/task14-cross-open-run.txt`).

All temporary `G6PROF` code was removed from both Java facades. The iterator
optimization was retained because its focused and production regressions pass.

## G6 self-test and full run

Self-test: `G6_SELF_TEST PASS controls=8/8 positiveControl=PASS`
(`self-test/gate-summary.txt`).

Full command: `run-l1-btree-g6.ps1 -Rounds 2` from committed HEAD
`f52e6caaa8`. All four import/open runs passed their identity, functional,
export, and semantic checks. The unchanged gate then threw on round-1 import;
it produced no `summary.json`. `g6-failure.json` records the RED result and the
per-round metrics copied by the runner.

| Cycle | Round | OFF s | ON s | Delta s | Delta % | Result |
|---|---:|---:|---:|---:|---:|---|
| import | 1 | 33.174 | 54.424 | +21.250 | +64.0562% | FAIL |
| import | 2 | 33.230 | 54.383 | +21.153 | +63.6563% | FAIL |
| import | mean | 33.202 | 54.4035 | +21.2015 | +63.8561% | FAIL |
| open | 1 | 17.113 | 18.124 | +1.011 | +5.9078% | FAIL |
| open | 2 | 17.153 | 18.130 | +0.977 | +5.6958% | FAIL |
| open | mean | 17.133 | 18.127 | +0.994 | +5.8017% | FAIL |

Both absolute <=2.1 s and relative <=5% limits remain binding. Open passes the
absolute limit but fails the relative limit in both rounds and on the mean.
Import fails both limits in both rounds and on the mean.

## Next hotspot

The prior G6PROF run measured only ~1.807 s of native table downcall time for
240,000 calls, ~0.461 s of native BufferMgr downcall time for 479,672 calls, and
~0.970 s for the whole BufferMgr Java wrappers. Those paths cannot explain the
remaining ~21 s import gap.

A separate throwaway JFR profiling run (not G6 evidence) found:

- Native import GC: 15.336 s; Java OFF import GC: 1.758 s; delta +13.578 s.
- Sampled main-thread CPU was similar (913 native versus 1,070 OFF samples).
- Sampled native-import allocation: `BufferMgr.getBuffer` / `plane.clone()` was
  approximately 10,838.8 MiB; iterator `decodePage` was approximately 2,429.0 MiB.

The next target is the full-buffer clone at
`Ghidra/Framework/DB/src/main/java/db/buffers/BufferMgr.java:691`, followed by
iterator page-body copies. A safe buffer ownership/reuse design is required;
blindly returning the shared plane would corrupt live `DataBuffer` instances.
This phase does not attempt that broader cache redesign.

## Concerns

- Task 14 phase A remains performance-RED; acceptance must not be declared.
- JFR was used only in throwaway profiling copies under `build/`, never in the
  G6 gate. Committed profiling evidence is sanitized text/JSON only.
- Existing expected native bad-handle diagnostics remain in lifecycle logs;
  the real-mode gate reports zero fallbacks.

# Task 14 read-path wave 2 report

## Status

- Implementation and focused regressions are committed as `90533d383a036520315544b96606b86d3fe4f158` (`perf(db): add cursor sibling hints and cheap cycle checks`).
- BASE for this wave was `f69a9fde06933bfa7684bf9d3e512c732ce983de` (wave-1 evidence commit), verified before starting.
- The unchanged G6 gate started from the clean performance HEAD with empty tracked diffs, completed both requested rounds, and is **RED**: import mean delta **+15.675 s (39.8880%)**; this run also shows open above the limits (mean **+2.521 s, 13.5062%**).
- `-SelfTest` was **not run** because the overall G6 result is RED. No gate threshold, runner code, or tracked evidence from earlier waves was changed.
- Return status: **DONE_WITH_CONCERNS** — scope D+E is implemented and fully verified functionally; performance acceptance (G6 import/open) remains RED.

## Implementation summary

### D. Cursor-local sibling hint

`cursor.rs` gained a hint value that carries **only IDs**:

```rust
pub(super) struct LeafHint {
    pub(super) leaf_id: i32,
    pub(super) incoming: i32,      // expected incoming_link(direction)
    pub(super) direction: Direction,
}
```

- `CursorState` stores `Option<LeafHint>`; no node bytes, `Node`, `Ref`, `BufferMgr` pin, or owned buffer is retained across calls (zero cross-call pins preserved).
- On `next_page`, `usable_hint()` revalidates the hint against the live tree before use: the leaf must decode with the cursor's `record_length` (`Leaf::new`), be non-empty, contain a first entry for `start` in the traversal direction (`first_index`), satisfy the forward range check `start >= leaf.key(0)` / reverse check `start <= leaf.key(count-1)`, and its `incoming_link(direction)` must equal the recorded `incoming`. Any mismatch, a wrong-type node, a wrong range, a wrong link, a freed/out-of-range ID, or a direction change falls back to the root descent; the root remains the correctness authority.
- The hint is refreshed from the leaf where paging stopped (including the first-entry overflow stop, together with the unchanged `last_key`). It is cleared on bounds/chain end, exhaustion, error, table close, and cursor close; the sibling-traversal `HashSet` cycle detection is retained.
- `CursorPage` exposes `pub(super) hint` and a `#[cfg(test)] used_hint` flag observed through test-only helpers (`next_page_observed`, `cursor_hint`, `set_cursor_hint`). There is no ABI, FFI, or disk-format change.

### E. Allocation-free root descent

`find_leaf` no longer allocates a `HashSet` per descent. It uses a fixed `const MAX_DESCENT: usize = 32` stack `[i32; 32]` plus a depth counter:

- duplicate detection is a linear scan over `visited[..depth]`, preserving the exact existing `"cycle in node tree"` error;
- a new clear error `"node tree depth exceeds limit"` fires when a path reaches 32 visited nodes (a 33-entry path is impossible for i32 IDs, so the true maximum legal path still descends);
- the sibling leaf-traversal `HashSet` is unchanged.

The three production switches, BufferMgr pin lifetime, transaction behavior, and cursor semantics were not changed.

## RED/GREEN tests

### RED

1. API RED (`task-14-readpath-wave2-red-api.log`): after adding the new tests, `cargo test --lib` failed to compile with 31 errors for the not-yet-existing `LeafHint`, `engine::cursor_hint`, `engine::set_cursor_hint`, and `next_page_observed` APIs.
2. Behavioral RED (`task-14-readpath-wave2-red-behavioral.log`): with test-only helpers temporarily stubbed, the focused cursor suite ran **16 passed / 2 failed** with the intended failures:
   - `hint_lets_the_next_page_skip_a_corrupt_root` panicked on `Err(-101)` because the old code always re-descends from the root;
   - `descent_beyond_the_fixed_stack_fails_with_a_depth_error` failed because the old `HashSet` descent never reported a depth-limit error.

### GREEN

- Focused cursor suite after implementation: **24 passed; 0 failed** (`cargo test --lib btree::tests::cursor`, `task-14-readpath-wave2-focused-green.log`).
- Full suite: **349 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out** (`cargo test --lib`, `task-14-readpath-wave2-green.log`) — the 341 pre-existing tests plus 8 new ones.

New tests cover: hint hit reported for a page resumed inside the same leaf; corrupt-root skip via the hint; invalid type/range/incoming hints (missing ID, interior root, wrong-range leaf, wrong incoming link) falling back to the root; direction switch ignoring the stored hint; first-entry overflow retaining the leaf hint and unchanged `last_key`; 300 variable records paged, then inserts/deletes before the next page still returning the exact sequence; exhaustion/close/error clearing the hint; and the 32-level descent depth-limit boundary. Every test asserts `assert_no_pins`.

## Other verification

| Verification | Result |
|---|---|
| `cargo build --release --target-dir D:\prog\github\ghidra-l1btree\native\ghidra-native\target-l1table` | PASS; only the six pre-existing Rust dead-code warnings (`task-14-readpath-wave2-release-build.log`) |
| Real-mode `db.NativeTablePersistenceTest` with `-I docs/programdb/tools/native-table-real.init.gradle` | **5/5 PASS**; JUnit XML `tests="5" skipped="0" failures="0" errors="0"`; log shows all five methods `PASSED` and `BUILD SUCCESSFUL` (`task-14-readpath-wave2-native-table-real.log`) |
| `docs/programdb/tools/run-l1-btree-cross-open.ps1` | **PASS**: `BTREE_CROSS_OPEN PASS directions=2/2 physicalDumps=16/16 semanticViews=8/8 productionFfmCursor=1/1 nativeFallbacks=0 indexedVariableChains=4/4` (`task-14-readpath-wave2-cross-open/gate-summary.txt`) |

The real-mode log still contains the pre-existing `gn_table_close ... bad handle` debug messages; all lifecycle, cursor, physical, semantic, and reload assertions passed.

## JFR before/after summary

Source: `.superpowers/sdd/2026-11-29-l1-bplus-tree/task-14-readpath-wave2-profile/profile-summary.json`. Before HEAD: `f69a9fde06933bfa7684bf9d3e512c732ce983de`; after HEAD: `90533d383a036520315544b96606b86d3fe4f158`. A fresh throwaway copy of the wave-1 scratch harness (`build/task14-readpath-wave2-profile.ps1`, gitignored) ran the fixed `WinHelloCPP.exe` import corpus (sha256 `7A98A934...`) with `-Xmx2g`, `settings=profile`, `jdk.ObjectAllocationSample#throttle=1000/s`, JVM flags identical to wave 1. The harness restored the main-repo runtime jars/DLL and verified hash equality in its `finally` block for each invocation, and main tracked trees stayed clean; no build, JFR, or DLL artifact was committed. These are single diagnostic runs, **not G6 evidence**.

| Metric | Before OFF | After OFF | Before ON | After ON |
|---|---:|---:|---:|---:|
| Wall seconds | 34.318 | 32.301 | 51.533 | 47.376 |
| GC pause seconds | 0.687167 | 0.659085 | 1.087600 | 0.970506 |
| GC operation seconds | 1.936913 | 1.434858 | 4.622720 | 3.676694 |
| Sampled allocation GiB | 2.992148 | 2.981788 | 6.384104 | 6.422599 |
| Main CPU samples | 1128 | 1114 | 1112 | 1401 |
| Main native CPU percent | 14.273 | 14.542 | 29.047 | 33.048 |
| Native-table inclusive CPU samples / percent | n/a | n/a | 262 / 23.561% | 336 / 23.983% |
| `openAt` samples / percent | n/a | n/a | 89 / 8.004% | 136 / 9.707% |

ON wall time fell **4.157 s (8.067%)** and GC pause fell **0.117094 s**, while total sampled allocation was flat-to-slightly-higher (**+0.038495 GiB**). The OFF control also moved by **-2.017 s (-5.877%)** even though it does not execute the changed code, and ON main-thread sample counts differ (1112 vs 1401), so these numbers are diagnostic only and establish no causal gain.

## G6 raw rounds, means, and result

Command run exactly from `D:/prog/github/ghidra-l1btree` after confirming HEAD `90533d383a...` and an empty `git status --porcelain`:

```text
powershell.exe -NoProfile -ExecutionPolicy Bypass -File docs/programdb/tools/run-l1-btree-g6.ps1 -Worktree D:/prog/github/ghidra-l1btree -Evidence D:/prog/github/ghidra-l1btree/.superpowers/sdd/2026-11-29-l1-bplus-tree/task-14-readpath-wave2-g6 -Rounds 2
```

Tracked runner SHA-256: `25CAA8B8B72F4C21ADBC34A47271335C75B4AC63E531E34F17F5B2B1620999FB` (unchanged from wave 1). Gate process exit code: **1**.

### Raw rounds (seconds)

| Round | Import OFF | Import ON | Import delta | Import delta % | Open OFF | Open ON | Open delta | Open delta % |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 39.314 | 57.452 | 18.138 | 46.1362% | 20.193 | 22.182 | 1.989 | 9.8499% |
| 2 | 39.281 | 52.493 | 13.212 | 33.6346% | 17.138 | 20.191 | 3.053 | 17.8142% |

### Means and thresholds

| Cycle | OFF mean | ON mean | Delta mean | Delta % | Threshold | Result |
|---|---:|---:|---:|---:|---|---|
| import | 39.2975 | 54.9725 | 15.675 | 39.8880% | delta <= 2.1 s and <= 5% | **RED** |
| open | 18.6655 | 21.1865 | 2.521 | 13.5062% | delta <= 2.1 s and <= 5% | **RED** |

All four functional runs report `PASS` with `decompiled=86`, `sections=8/8`, `knownNd=0`, `fallbackWarnings=0`, `truncatedSections=0`, and `jfr=false`. The runner threw at the first failed cycle assertion (round 1 import), before the open assertion and before writing `summary.json`:

```text
G6 cycle threshold failed: OFF=39.314 ON=57.452 delta=18.138 pct=46.1362364552068 limits=2.1s,5%
```

Raw open data independently exceeds both limits in round 2 and the relative 5% limit in round 1, so open is also RED in this run. **Overall G6 result: RED. SelfTest was not run.** The worktree and main-repo tracked trees were clean after the gate, and the main-repo runtime jars/DLL were restored to their original hashes (`build/l1-btree-g6/runtime-backup/restored-hashes.json`).

## Concerns

- Import remains the dominant G6 gap: mean ON-OFF delta **15.675 s (39.8880%)** across two rounds. Wave 2 does not establish performance acceptance.
- This run's OFF baseline itself was noisy and high (import 39.314/39.281 s versus wave-1 33.245/33.271 s; open 20.193 vs 18.146), and open likewise moved above the limit. A single 2-round sample cannot separate noise from regression, but the gate is RED as measured and is not reinterpreted.
- The JFR pair moved in the favorable direction for wall time and GC pause while the OFF control also moved and sample counts differ; it is not causal performance evidence and is excluded from acceptance.
- The hint cannot avoid a root descent when the next page starts outside the current leaf (the common spill case), so the expected benefit is bounded by same-leaf resumes; this wave provides no measured end-to-end gain.
- Pre-existing debug noise (`gn_table_close ... bad handle`) and Rust dead-code warnings remain, although all required functional checks passed.

## Evidence

- `.superpowers/sdd/2026-11-29-l1-bplus-tree/task-14-readpath-wave2-red-api.log`
- `.superpowers/sdd/2026-11-29-l1-bplus-tree/task-14-readpath-wave2-red-behavioral.log`
- `.superpowers/sdd/2026-11-29-l1-bplus-tree/task-14-readpath-wave2-focused-green.log`
- `.superpowers/sdd/2026-11-29-l1-bplus-tree/task-14-readpath-wave2-green.log`
- `.superpowers/sdd/2026-11-29-l1-bplus-tree/task-14-readpath-wave2-release-build.log`
- `.superpowers/sdd/2026-11-29-l1-bplus-tree/task-14-readpath-wave2-native-table-real.log`
- `.superpowers/sdd/2026-11-29-l1-bplus-tree/task-14-readpath-wave2-cross-open/`
- `.superpowers/sdd/2026-11-29-l1-bplus-tree/task-14-readpath-wave2-profile/` (including `profile-summary.json`)
- `.superpowers/sdd/2026-11-29-l1-bplus-tree/task-14-readpath-wave2-profile-{before,after}-run.log`
- `.superpowers/sdd/2026-11-29-l1-bplus-tree/task-14-readpath-wave2-g6/` (gate command, source/runtime hashes, `round-{1,2}-{java,native}/metrics.json` and logs)

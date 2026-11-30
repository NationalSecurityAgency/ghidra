# Task 14 read-path wave 1 report

## Status

- Implementation and focused regressions are committed as `ae192a221132f1e4df3d520546f7c109b66daa8e` (`perf(db): reduce native node and cursor body copies`).
- The gate started from that clean performance HEAD on branch `l1/btree`; tracked staged and unstaged diffs were empty.
- Functional verification passed: Rust **341/341**, real-mode **5/5**, and cross-open checks passed.
- The unchanged G6 runner completed both requested rounds and all four functional runs, but the overall result is **RED** because import remains far above the 2.1 s / 5% limits. Open passes.
- Because G6 was RED, `-SelfTest` was **not run**. No gate threshold or runner code was changed.

## Implementation summary

1. **Lazy original-node snapshot (copy-on-write).** Existing nodes now retain one owned working byte buffer from `Bm::get_buffer` instead of eagerly cloning it. `Node::bytes_mut()` captures the pre-mutation snapshot exactly once before the first mutable access. All production mutation paths in node/interior/fixed-leaf/variable-leaf code use this API. Clean release without mutation uses current bytes; dirty release uses mutated bytes; abort restores the retained snapshot. Created nodes retain their initialization snapshot and existing abort/free behavior.
2. **Shared interior child IDs.** Cached and returned child IDs use `Rc<Vec<i32>>`, so repeated gets of an interior node share the same allocation while preserving validation and child order.
3. **Borrowed cursor bodies.** Fixed-leaf bodies and inline variable-leaf bodies are exposed as borrowed slices/read guards. Indirect variable bodies remain owned because they are assembled through `ChainedBuffer`. `PageBuilder::push` accepts borrowed or owned data and copies the body once into page bytes.

ABI, disk format, journaling, BufferMgr pin lifetime, transaction behavior, and cursor semantics were not intentionally changed.

## RED/GREEN tests

### RED

Command from `native/ghidra-native`:

```text
cargo test --lib
```

Observed the expected compile-failure RED: 24 errors for the not-yet-present lazy-snapshot, shared-child-ID, fixed-body-slice, and variable cursor-body APIs, plus test-helper import/type errors. Evidence: `task-14-readpath-wave1-red.log`.

### GREEN

The same command after implementation:

```text
cargo test --lib
```

Result: **341 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out** (`task-14-readpath-wave1-green.log`). New coverage includes lazy snapshot creation/retention, abort restoration, clean release without a snapshot, `Rc::ptr_eq` child-ID sharing, borrowed fixed/inline bodies, owned indirect bodies, and byte-identical mixed-scan page output.

## Other verification

| Verification | Result |
|---|---|
| `cargo build --release --target-dir target-l1table` | PASS; existing six Rust dead-code warnings, no build errors |
| Real-mode `db.NativeTablePersistenceTest` with `native-table-real.init.gradle` | **5/5 PASS**, 0 skipped |
| `run-l1-btree-cross-open.ps1` | **PASS**: directions **2/2**, physicalDumps **16/16**, semanticViews **8/8**, productionFfmCursor **1/1**, nativeFallbacks **0**, indexedVariableChains **4/4** |

The real-mode log still contains existing `gn_table_close ... bad handle` debug messages; all lifecycle, cursor, physical, semantic, and reload assertions passed.

## JFR before/after summary

Source: `.superpowers/sdd/2026-11-29-l1-bplus-tree/task-14-readpath-wave1-profile/profile-summary.json`. Baseline HEAD: `d66e4b5ec76aea5e3da2035235dabdaf8fc79e49`; after HEAD: `ae192a221132f1e4df3d520546f7c109b66daa8e`. These are single diagnostic before/after runs on the fixed `WinHelloCPP.exe` corpus, not acceptance evidence and not part of G6.

| Metric | Before OFF | After OFF | Before ON | After ON |
|---|---:|---:|---:|---:|
| Wall seconds | 33.233 | 33.247 | 52.427 | 53.502 |
| GC pause seconds | 0.656190 | 0.527926 | 1.060862 | 1.282346 |
| GC operation seconds | 1.356377 | 0.632690 | 4.219145 | 6.184207 |
| Sampled allocation GiB | 2.981992 | 2.991631 | 6.384645 | 6.378902 |
| Main CPU samples | 1145 | 1128 | 1549 | 1125 |
| Main native CPU percent | 14.236 | 15.071 | 35.765 | 35.467 |
| Native-table inclusive CPU samples / percent | n/a | n/a | 318 / 20.531% | 225 / 20.000% |
| `openAt` native samples / percent | n/a | n/a | 191 / 12.331% | 102 / 9.067% |

ON wall time increased **1.075 s (2.051%)**, GC pause increased **0.221484 s**, and total sampled allocation was effectively flat (**-0.005743 GiB**). Native-table CPU share was effectively flat; `openAt` share fell while total main CPU samples also fell. Java sampled allocation does not directly observe the removed Rust `Vec` clones. **JFR showed no end-to-end improvement; these observations do not establish causality.**

## G6 raw rounds, means, and result

Command run exactly from `D:/prog/github/ghidra-l1btree`:

```text
powershell.exe -NoProfile -ExecutionPolicy Bypass -File docs/programdb/tools/run-l1-btree-g6.ps1 -Worktree D:/prog/github/ghidra-l1btree -Evidence D:/prog/github/ghidra-l1btree/.superpowers/sdd/2026-11-29-l1-bplus-tree/task-14-readpath-wave1-g6 -Rounds 2
```

Tracked runner SHA-256: `25CAA8B8B72F4C21ADBC34A47271335C75B4AC63E531E34F17F5B2B1620999FB` (unchanged).

### Raw rounds (seconds)

| Round | Import OFF | Import ON | Import delta | Import delta % | Open OFF | Open ON | Open delta | Open delta % |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 33.245 | 48.382 | 15.137 | 45.5317% | 18.146 | 18.151 | 0.005 | 0.0276% |
| 2 | 33.271 | 47.373 | 14.102 | 42.3853% | 17.168 | 17.179 | 0.011 | 0.0641% |

### Means and thresholds

| Cycle | OFF mean | ON mean | Delta mean | Delta % | Threshold | Result |
|---|---:|---:|---:|---:|---|---|
| import | 33.2580 | 47.8775 | 14.6195 | 43.9578% | delta <= 2.1 s and <= 5% | **RED** |
| open | 17.6570 | 17.6650 | 0.0080 | 0.0453% | delta <= 2.1 s and <= 5% | **PASS** |

All four functional runs report PASS, semantic comparison 8/8, `knownNd=0`, `fallbackWarnings=0`, `truncatedSections=0`, and `jfr=false`. The runner exited 1 at the first failed cycle assertion after both rounds:

```text
G6 cycle threshold failed: OFF=33.245 ON=48.382 delta=15.137 pct=45.5316588960746 limits=2.1s,5%
```

Because the runner throws before writing `summary.json` on a threshold failure, the committed evidence consists of the sanitized per-round metrics, provenance, runtime hashes, and exact command, matching the prior evidence-commit scope. **Overall G6 result: RED. SelfTest was not run.**

## Concerns

- Import remains the dominant G6 gap: mean ON-OFF delta is 14.6195 s (43.9578%). This wave does not establish end-to-end performance acceptance.
- JFR likewise showed no end-to-end improvement; one before/after run cannot distinguish noise from regression, and reduced `openAt` share is not causal evidence.
- Existing debug noise (`gn_table_close ... bad handle`) and Rust dead-code warnings remain, although all required functional checks passed.
- Wave 2 (sibling hints and cheap cycle detection) remains separate and was not implemented or run.

## Evidence

- `.superpowers/sdd/2026-11-29-l1-bplus-tree/task-14-readpath-wave1-evidence.json`
- `.superpowers/sdd/2026-11-29-l1-bplus-tree/task-14-readpath-wave1-g6/gate-command.txt`
- `.superpowers/sdd/2026-11-29-l1-bplus-tree/task-14-readpath-wave1-g6/source-hashes.json`
- `.superpowers/sdd/2026-11-29-l1-bplus-tree/task-14-readpath-wave1-g6/runtime-hashes.json`
- `.superpowers/sdd/2026-11-29-l1-bplus-tree/task-14-readpath-wave1-g6/round-{1,2}-{java,native}/metrics.json`

# Program DB evidence: what to commit, what to regenerate

The tree records *verdicts*, not captures. A verdict is the argument that a claim
holds; a capture is bulk data a tracked tool reproduces from tracked sources.
Commit verdicts. Regenerate captures when needed.

## Commit these (judgement products)

| Kind | Files |
| --- | --- |
| Verdict / conclusion | `RESULT.md`, `report.md`, `RECORD.md`, `result.txt`, `gate-summary.txt`, `verification-summary.txt` |
| Cross-check result | `compare.json`, `self-compare.json`, `golden-self-compare.json` (from `docs/programdb/tools/compare-db.ps1`) |
| Measured counts | `metrics.json`, `summary.json`, `stats.json`, `corpus.json`, `expected-count.txt` |
| Provenance | `*.log.cmd`, `*.log.env`, `gate-command.txt`, `source-hashes.json`, `runtime-hashes.json`, `tool-hashes.json`, `jar-build-id.txt`, `run-id.txt` |
| Store inventory | `files-before.json`, `files-prekill.json`, `files-after-failure.json`, `store-manifest.json`, `killed-jvm.json` |

`*.log.cmd` is the command line that produced its sibling `*.log`; it, not the log
body, is the evidence. Logs themselves are ignored by the root `.gitignore` (`*.log`).

## Do not commit (regenerable captures)

| Capture | Produced by | Regenerate with |
| --- | --- | --- |
| `state.json`, `golden-*.json`, `candidate-*.json` (0.6–80 MB each) | `ExportStateScript.java`, called as `-postScript ExportStateScript.java -jsonOut <dir>/state.json` | the sibling `*.log.cmd`, or re-run its runner (`run-l1-btree-g6.ps1`, `run-l1-btree-gate.ps1`, `run-l1-btree-recovery.ps1`, `run-l1-btree-programdb.ps1`, `run-b1-open-cycle.ps1`, `run-b2-g5.ps1`, `run-b3-gate.ps1`) |
| `*.gbf` (≈90 MB each) | Ghidra buffer files — the on-disk ProgramDB store (`db.buffers.LocalBufferFile.BUFFER_FILE_EXTENSION`) | re-saved by the run itself: `B3VersionedProgramDriver.java` writes `program.gbf`, `db.<n>.gbf`, `ver.<n>.gbf` |
| `*.jfr` (≈24 MB each) | JVM Flight Recorder, `-XX:StartFlightRecording` passed ad hoc to the measured command | re-record with the settings in `docs/programdb/PERF-ATTRIBUTION.md` (`-XX:StartFlightRecording=settings=profile,dumponexit=true`, read back with `jfr print --events jdk.ExecutionSample --stack-depth 8`) |
| `cross-open/**/*.json`, `*.roots.json` (≈30 MB each) | `BTreeCrossOpenDriver.java` stdout, redirected to files by `run-l1-btree-cross-open.ps1` | re-run that tool; keep only its `gate-summary.txt` and `compare.json` |
| `target-*/`, copied jars | build output | rebuild |

The root `.gitignore` ignores `state.json`, `golden-*.json` (except the verdict
`golden-self-compare.json`), `candidate-*.json`, `*.jfr`, `*.gbf` and `target-*/`
under this directory. Ignore rules never untrack:
captures already in history stay committed, they are just not re-added by later runs.

## Adding new evidence

Commit judgement products only. If a raw snapshot must be kept, measure it first
(`git ls-tree -r -l HEAD -- docs/programdb/evidence`) and state in `RESULT.md` why
the verdict cannot be reproduced from the tracked sources.

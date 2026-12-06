# Deviations from the G6 gate protocol (single-pair measurement, 2026-12-06)

Purpose: measure ONE ON/OFF pair on the rebaselined corpus (notepad++.exe, 8,546,288 B) with the
aggregate engine at l1/btree HEAD 8d5541be86. This is a *measurement*, not a gate verdict.

1. Dispersion skipped. The upstream script always collects 6 OFF-OFF dispersion legs before the
   pair (~48 min) to establish resolution. A single pair cannot produce a PASS/FAIL verdict at
   that resolution anyway, so the 6 legs were not run; `predispersion.json` declares
   resolution='low' conservatively (range placeholder 3.0 s > 2.0 s threshold), which forces the
   per-cycle verdict to UNDECIDED. Script variant: %TEMP%\g6-run\run-l1-btree-g6-single.ps1
   (copy of l1/btree-next:docs/programdb/tools/run-l1-btree-g6.ps1 with the dispersion block replaced).

2. Exporter caps raised (worktree-local, reverted after the run). The l1/btree copy of
   Ghidra/Framework/DB/ghidra_scripts/ExportStateScript.java hardcodes CAP_SYMBOLS/INSTRUCTIONS/
   REFERENCES = 20000 and has no -maxSymbols/-maxInstructions/-maxReferences/-maxDataTypes parsing
   (that support exists only on l1/btree-next). On notepad++.exe the true totals are 61,647 symbols /
   363,996 instructions / 138,277 references, so the export was truncated and the first attempt
   (session 20261206-notepadpp-oldengine, kept in place) failed at Assert-Export:
   "truncated sections in ...java-golden/state.json". Caps were raised to 1,000,000 / 1,000,000 /
   1,000,000 / 100,000 for this run to keep the export complete; decompiled count 8811 matched.

3. Exporter source hash in source-hashes.json therefore reflects the patched file, not HEAD.

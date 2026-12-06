# RESULT — single ON/OFF pair on notepad++.exe, aggregate engine (l1/btree HEAD 8d5541be86)

Measurement, NOT a gate verdict: n=1, dispersion skipped by design (see ../DISPERSION-SKIPPED.md),
resolution declared 'low' → stats.json verdict UNDECIDED, reason n<3.

Corpus: C:\Program Files\Notepad++\notepad++.exe, 8,546,288 B,
SHA256 C52C9ED2EC6D0B5B3F243B29F2124F98DB56B6BA92BB42A9AF2665709464B3CF, decompiled 8,811.
Commit: 8d5541be86123be7eb6b08cb78a8a80b051eb6e5. Order OFF-ON, one pair.

| leg  | import wall | open wall | Δ vs OFF (import) | Δ vs OFF (open) |
|------|-------------|-----------|-------------------|-----------------|
| OFF (java)   | 97.978 s  | 419.322 s | —                 | —               |
| ON (native)  | 159.292 s | 407.222 s | +61.314 s (1.63×) | −12.100 s (−2.9%) |

Op-level counters (native leg):
- import: nativeTables 57/57 eligible, handleCalls 18,075,170, tableCalls 12,591,479, BufferMgr dispose downcalls 25,027,898
- open:   nativeTables 58/58 eligible, handleCalls 1,090, tableCalls 9,533
Correctness: compare PASS, sections 8/8, fallbackWarnings 0, truncatedSections 0, knownNd 0, decompiled 8811.

## Why the import is the informative leg
The open leg runs open + decompile(8811) + export (~7 min); the decompiler dominates it, so a −12 s
move there is noise. The import leg is the storage write path only — that is where the table engine's
cost shows: +61.3 s on 8.8k functions / ~12.6M table calls.

## Cross-branch comparison on the same corpus (context, different builds)
Same corpus, same machine, other engine:
- l1/btree (this run, aggregate engine): ON import 159.292 s, 1.63× OFF.
- l1/btree-next @ f0ebce7f26 (rewritten long_btree): task1 record ON import 550.269 s (5.20× OFF 105.863 s);
  p9 record round-1-native import 1,433 s (OFF legs 97.9–105.9 s).
- OFF import across branches stays 98–106 s, i.e. the Java side is comparable across builds.
So on the real corpus the rewritten engine pays 3.5×–9× the import of the aggregate engine at this HEAD.

# WinDbg TTD recording importer

`TtdTraceLoader` imports structural and recorded-state evidence from Microsoft
Time Travel Debugging `.run` files. It does not use WinDbg, debugger DLLs, or the
recorded executable. A matching `.idx` file is optional; selecting an index
requires its sibling recording and validates their identifiers.

The TTD format is private and may change. The importer implements the observed
layout contract in [packet-layouts.md](packet-layouts.md), not a universal private
format specification. Unknown or malformed framing fails rather than identifying
packets from byte patterns inside payloads.

## Imported information

The loader imports:

- validated page and stream catalogues;
- thread identities and recorded entry contexts;
- module records, captured-image summaries, and recorded unload evidence;
- candidate major markers and counter-derived sparse register results;
- validated hard-checkpoint resume states and timestamp results;
- recorded synthetic-memory outputs for the supported envelope; and
- instruction bytes when a recorded or recovered RIP is covered by available
  code-cache input.

Snapshot zero contains catalogue metadata. Execution snapshots use
`(major << 16) | minor` as candidate counter encoding, not file offsets or a
complete TTD replay. Objects under `Replay` retain packet offsets, status,
and provenance so recorded evidence can be distinguished from inferred timing
and emulated state.

## Bounded replay

Recorded-only loading is the default. The optional **Emulate counter-timed entry
prefix (diagnostic)** mode uses Ghidra's p-code emulator for a bounded,
single-thread prefix. One processor and cache may continue through at most seven
unique, numerically adjacent markers with a shared 4096-instruction budget.
The architecture contract currently supports x86-64 only, not ARM.

Cache input is supplied at candidate counter positions and checked against prior
inputs and completed guest stores. Exact SYSCALL and CPUID instructions may
consume validated adjacent recorded results instead of performing native
operations. Omitted scalar fields retain their prior values as an explicit replay
hypothesis. Unsupported operations, missing input, cache conflicts, ambiguous
markers, or budget exhaustion stop replay without publishing partial failed state.

After a failure, the loader suppresses that thread's speculative snapshots until
a later recorded RIP re-anchors its visible position. A recorded RIP does not by
itself restore complete registers or memory and does not automatically restart
emulation. Other threads' evidence remains visible.

This is not a global cross-thread schedule. Module visibility follows recorded
load majors and uniquely matched unload majors; an absent unload leaves the end
unknown. Candidate ownership, thread lifetimes, general memory timing, vector
completeness, and replay beyond supported operations remain explicitly unknown.

## Evidence footprint and compatibility

Unresolved major objects with no decoded register fields omit the redundant empty
`RegisterNames`/`RegisterValues` pair. Their status, boundary rule, provenance,
detail, marker/source offsets, and objects remain. The deterministic 2050-marker
test selects 2048 majors and checks the omission of **4096 attribute values**
against the previous empty-pair representation without changing state or objects.
This is a logical count reduction, not a measured database-byte/MB saving.

New imports store canonical `HasSerializedSchedule`; `SerializedSchedule` remains
a schema alias, including after save/reopen. Attribute enumeration now returns
only the canonical name. Existing saved traces retain their stored schemas.
Raw contexts, rejected/colliding candidates, gap evidence, and outsourced capture
bytes cannot generally be reconstructed from installed state and are retained.
`StepSnapshots` is also retained as explicit published-position provenance across
continuations with reset minors, filtering, and gap suppression; the visible time
listing is not a lossless replacement for it. No consumer-absence claim is made
for external scripts.

## Options and tests

See the installed **Debugger > Importing WinDbg TTD Recordings** help (linked from
[loader-options.md](loader-options.md)) for UI/headless options and
[differential-timing.md](differential-timing.md) for the supported counter rules.

Fixture-backed tests are in
`Ghidra/Test/DebuggerIntegrationTest/src/test.slow/java`. They use only
the shipped `expCreateThreadExit01.{run,idx}` pair from TestResources `data/trace`
(eight module loads, three thread streams, no non-terminal module unloads).
Missing packet families and malformed cases use deterministic generated pages
and packet objects. Historical private `cmd01`, `notepad01`, `ls01`, and
`notepad02` recordings supplied research evidence, not required user artifacts or
runtime test inputs. No executable, debugger DLL, or current debugger connection
is required. Run fixture-backed tests with
`:DebuggerIntegrationTest:integrationTest`. Deterministic unit tests remain with
`Debugger-importers`.

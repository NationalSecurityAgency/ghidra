# Current TTD layout contract and evidence

This is the **currently implemented, observed layout contract**, not a universal
specification of Microsoft's private format. Integers below are little-endian;
`u16(+n)` means an unsigned 16-bit field at byte offset n from the packet type.
`align4(n) = (n + 3) & ~3`. File/page offsets locate evidence, not replay positions.
Named constants in the readers encode these layouts, not unconfirmed semantics.

## File and page framing

`TtdPageFileReader` owns the canonical `.run` header constants; `TtdIndexReader`
owns the `.idx` constants. Metadata validation reuses them without a reader-to-
metadata dependency. Signatures are the first seven US-ASCII bytes, including NUL:
`TTDLog\0` and `TTDIdx\0`.

| File/structure | Offset | Current interpretation |
| --- | ---: | --- |
| `.run` header | `0x14`, `0x15` | File type 1, revision 0 |
| `.run` header | `0x18` | Page-size shift; accepted range 16 through 24 |
| `.run` header | `0x1a` | Unsigned 16-bit open-info size, after the `0x28`-byte fixed header |
| `.run` header | `0x48` | 16-byte recording identifier |
| `.idx` header | `0x10`, `0x14` | Version 12 or 13; layout discriminator 1 |
| `.idx` header | `0x20` | 16-byte identifier matched to `.run` when using the index |
| `.idx` header | `0x1cc` | Schedule-availability field; availability does not decode a schedule |
| `.idx` header | size `0x300` | Minimum fixed header read by the implementation |
| Allocated page | `+0` | ASCII `Page`; a zero marker denotes an unwritten allocated page |
| Allocated page | `+4` | Positive stream ID |
| Allocated page | `+8`, `+12`, `+16` | Unsigned 32-bit stream-page index, file-page index, next file-page index |
| Allocated page | `+20`, `+24` | Unsigned 32-bit packet count and used-byte field |

The `.run` length is an integral number of `1 << shift` pages, with a header page
and at least one data page. Stream chains require consecutive stream indexes,
matching next-file-page links, and a final page linking to itself. Pages from
different streams can be interleaved. Continuation packet bytes start at `+0x1c`;
their used-byte end is **`+0x14 + usedBytes`**, not `+0x1c + usedBytes`.
First-page prologues are not generically decoded. Process walking starts at a
validated module-load anchor; execution walking starts at a validated initial
hard/soft sequence pair. A complete suffix walk must reach its used-byte end;
payload type bytes are not packet boundaries.

The historical `cmd01`/`notepad01` recordings and shipped
`expCreateThreadExit01` have bytes `14 00 58 00` at header `+0x18`: shift 20 and
open-info size 88 at **`+0x1a`**. Reading that short at `+0x19` incorrectly gives
22528. This is a corrected offset, not an alternative accepted layout. Generated
fixtures also exercise 64-KiB pages and malformed/boundary headers.

## Execution packet framing

Every row starts with type byte `+0`, subtype byte `+1`, and unsigned 16-bit
parameter `+2`. Unless specified, the parameter is not a byte length. These are
the exact size formulas in `TtdExecutionPacketReader`; acceptance of framing
alone does not authorize counter advancement or state installation.

| Type | Size in bytes | Fields / current scope |
| --- | --- | --- |
| `04/01` soft sequence | 20 | 64-bit major at `+4`, raw auxiliary at `+12` |
| `04/02` hard sequence | 24 | Hard-marker framing; not a standalone thread exit or schedule |
| `0e` | `align4(4 + 2 * parameter)` | Length framing only |
| `11` capture | `12 + parameter` | Guest address at `+4`, bytes at `+12`; no automatic timing |
| `12` | 20 | Fixed-size framing only |
| `14` data cache, `15` code cache | 44 | Guest address at `+4`, 32 bytes at `+12` |
| `23` register data | `align4(6 + parameter)` | Zero-ID count at `+4`, nonzero-ID count at `+5`; ID lists and packed values begin at `+6` |
| `26` synthetic read | 16 | Guest address at `+4`, four raw bytes at `+12` |
| `27` synthetic write | 44 | Guest address at `+4`, 32 raw bytes at `+12` |
| `2b` custom event | `align4(22 + 2 * u16(+18))` | Character count bounded to 512 by the implementation |
| `2d`, `2e`, `2f` | 4 | Controls; only separately validated forms have counter effects |
| `33` timestamp | `4 + 4 * subtype` | Counter support is limited to subtypes 1 and 2 |
| `34` timestamp auxiliary | 8 | Counter/timestamp support requires subtype 0 |

The 512-character limit, initial-pair search bounds, interval byte/packet limits,
and loader marker/instruction budgets are implementation resource bounds, not
claims about format-wide maxima. Unknown types (including unframed
`1d`/`1e`/`1f`) are not assigned guessed lengths. The shared packet constants
(`CACHE_LINE_SIZE`, `CACHE_PACKET_SIZE`, `REGISTER_DATA_PREFIX_SIZE`, etc.)
describe byte layout; snapshot shift/mask constants describe candidate counters.

`23` lists zeroed IDs, then nonzero IDs, then values in nonzero-ID order. Widths
must consume exactly the value bytes, and duplicate IDs are rejected. The checked
x64 descriptor names `06..15` as RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI, R8..R15;
`16`/`17` as RIP/RFLAGS (eight bytes each); and `18..1d` as SS/CS/DS/ES/FS/GS
(two bytes each). Checked control/vector widths do not establish complete x87 or
AVX state. Recorder-private IDs remain unnamed. This is an x64 descriptor, not
CPU identification from a header and not ARM support. A decoded partial packet
does not determine its application time.

See [differential-timing.md](differential-timing.md) for the narrower supported
counter rules, hard-resume relationship, and per-stream timestamp baseline.
Exact opcode/control/result bindings are required for recorded special results;
mere proximity to a cache line or major marker is insufficient.

## Process packets and catalogue offsets

| Type | Size | Fields from actual packet type |
| --- | --- | --- |
| `0c` module load | `align4(38 + 2 * u16(+36))` | Major `+4` (u64), base `+12` (u64), size/checksum/timestamp/auxiliary `+20/+24/+28/+32` (u32), UTF-16LE character count `+36`, NUL-terminated path `+38` |
| `0d` module unload | 24 | Major `+4` (u64), base `+12` (u64), uninterpreted auxiliary `+20` (u32) |
| `11` memory capture | `12 + u16(+2)` | Address `+4` (u64), exact captured bytes `+12` |
| `04/01` sequence | 20 | Same soft-marker framing as above |

Module path validation currently bounds the character count to 5..512 and checks
the trailing NUL. Legacy `ModuleLoad.fileOffset` and catalogue `RecordOffset`
remain **four bytes before** the actual packet type for compatibility; verified
`PacketOffset` is the real boundary. The preceding four bytes are not a record
length. Capture offsets are exact packet offsets, and captures need not be
page-sized. Their sparse page index retains all offset/address/length tuples;
selected 64-byte previews are neither full capture storage nor replay state.

## Evidence and reproducibility

The shipped TestResources **`data/trace/expCreateThreadExit01.{run,idx}`** pair
backs integration tests without WinDbg at runtime. It covers eight module loads,
three thread streams, 300 distinct walked execution majors, and process captures;
it has **no non-terminal module-unload packet**. Generated packet/page tests
exercise unloads, synthetic read/write envelopes, malformed boundaries, counter
rules, timestamp cases, register widths, and other missing families. Generated
cases test the implemented contract; they are not independent observations of a
recorder or proof of a global schedule.

Historical private research recordings corroborated these families:

| Historical sample | Observations used by the implementation |
| --- | --- |
| `cmd01`, `notepad01` | Header/page chains, common execution framing, initial x64 register contexts, process module/capture suffixes; index versions 12 and 13 respectively. No non-terminal unloads in either walked process suffix. |
| `cmd01` | Exact initial `2d/05` prelude followed by a second soft marker and matching RIP/RSP cache inputs; no fixed major-increment assumption. |
| `ls01` | `26`/`27` and two different-length `2b` event names; selected x87, CPUID, RDRAND, syscall and atomic windows independently compared with WinDbg. Older cache values can disagree with later memory. |
| `notepad02` | Twenty-eight framed non-terminal `0d` unloads matched by major/base to historical WinDbg events; additional thread streams and nonzero-minor termination counterexamples. |
| `expCreateThreadExit01` | Common framing, recorded entry/cache comparisons and bounded instruction windows; last thread markers can follow actual nonzero-minor termination positions. |

This provenance summarizes the historical `module-load-records`,
`initial-thread-contexts`, `new-recordings`, and `expCreateThreadExit-study`
research notes. Those notes include superseded loader behavior and are **not a
current replay oracle**. The private recordings, their paths, executables, DLLs,
and debugger connections are not required user artifacts or shipped test inputs.
No fresh hash or replay-validation claim is made here. Current behavior is defined
by the source, focused tests, and installed [loader help](../src/main/help/help/topics/TtdTraceLoader/TtdTraceLoader.html).

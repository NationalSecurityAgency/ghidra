# Supported TTD counter rules

`TtdMinorCounter` derives candidate thread-local instruction positions from a
fully walked major interval. These rules are intentionally narrower than a TTD
schedule and do not order different streams.

| Packet | Counter effect |
| --- | --- |
| Initial `04/01` marker | No increment. |
| `0x14` data cache or `0x15` code cache | Add the unsigned 16-bit parameter. |
| Supported `0x2d` ExitEmulation | Add the unsigned 16-bit parameter. |
| `0x2e/01` StartInstruction | Record the current position, then add one instruction. The parameter is validated as a 1–15 byte instruction length. |
| `0x2f/01` StartStep | Record the current position, then add one instruction. |
| `0x33/01` or `/02` timestamp | Add the unsigned 16-bit parameter. |
| `0x34/00`, supported metadata/capture packets, sparse `0x23` results | No increment. |

A supported interval ends at the next validated marker in the same stream. A
strict `2d/02`, register result, `04/02`, then later `04/01` suffix represents a
hard-checkpoint resume alias. Other hard-marker arrangements and unsupported
packet forms stop counting at the last established position.

Counter position is not automatically memory time. Cache and synthetic-memory
records may be inputs or outputs for a special instruction. The loader applies
only explicitly supported relationships and retains packet offsets as provenance.

## Recorded values

Sparse `0x23` scalar fields are absolute replacements, not additive or XOR
deltas. Unknown IDs are not assigned names. Supported checkpoint decoding adds
validated floating-point controls and vector IDs without claiming complete x87
or AVX state.

Timestamp state is maintained separately per stream. `0x33/02` supplies an
absolute 64-bit timestamp; `0x33/01` adds an unsigned 32-bit delta. An adjacent
`0x34/00` supplies the RDTSCP auxiliary value. Missing intervals and checkpoint
resumes invalidate a differential baseline.

Special-result binding requires an exact opcode, control layout, adjacent result,
and supported register set. A mismatch stops before consuming the recorded
output. Ordinary instruction state remains emulated and is never relabeled as a
recorded checkpoint.

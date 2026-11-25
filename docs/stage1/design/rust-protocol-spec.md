# Rust Protocol Layer — Design Spec (Stage 1)

Status: DRAFT for review. Document-only; no production code is implemented here.
Scope: Rust layer replacing `decompile.exe`; Java side (`DecompileProcess`) unchanged.
Evidence: `docs/stage0/crosscheck.md` §1-6, `docs/stage0/protocol-java.md`, `docs/stage0/tools/golden-manifest.json`, `docs/stage0/tools/cp-proxy/src/main.rs`, `docs/3.1-rust-decompiler-plan.md`.

D1 convention: **[D1!]** marks every place this spec assumes an answer. Default design narrative assumes **D1=A**; §4 states the D1=B alternative for each element.

## 1. Module Boundaries

```
Java DecompileProcess (unchanged)
   │  stdin ── command frames  00 00 01 02 …verb+params… 00 00 01 03
   │  stdin ── query replies  00 00 01 08 …string/byte…  00 00 01 09
   ▼
Rust process (replaces decompile.exe)
   ├─ process_lifecycle   spawn/init, binary pipes, stderr drain, dispose/timeout
   ├─ framing_reader      00 00 01 [type]; skip +bytes, skip 0, on 1 read type;
   │                      odd type = continue, even type = terminal (6/10)
   ├─ framing_writer      exact sentinels + flush every chunk
   ├─ payload_codec       string 0e/0f, byte 0c/0d, exception 0a/0b,
   │                      C++ error sub-sentinels 10/11/7, numeric id + PackedFormat
   ├─ command_dispatcher  verb table → engine call → response
   ├─ query_responder     engine callback query → Java → PackedFormat reply
   └─ engine_adapter [D1!] FFI to C++ Architecture / ifacedecomp (engine stays C++)
   │  stdout ── normal 6 / exception 10 / live query requests 8…9
   ▼
Java readToResponse(): loops odd types until even 6 or 10
```

- **Framing reader/writer.** Implements `readToBurst`/`readToResponse` semantics (`protocol-java.md:196-244`): consume positive payload bytes, skip zeros, on `1` read the type byte; loop while `(type & 1)==1`; terminal `6` = response, `10` = exception, other even = alignment error. Writes must flush per chunk — the capture proxy does this because Java blocks until it sees response bytes (`cp-proxy/src/main.rs:202-205`). C++ error sequence `0e text 0f 10 11 07 06` must pass through (`crosscheck.md:99-108`).
- **String/byte payload codec.** Strings are wrapped in `00 00 01 0e … 0f`; raw bytes in `0c … 0d`; numeric id (PackedFormat `ElementId`) plus PackedFormat payload (7-bit varints, headers `0x40/0x80/0xc0`, `marshal.hh:503-701`) lives below the framing layer. Verb is plain ASCII, **no numeric command codes**. [D1!] Under B this codec remains in C++.
- **Command dispatcher.** One command per frame; observed verbs (6/7): `registerProgram` (4 XML params → `archid`), `deregisterProgram`, `flushNative`, `decompileAt`, `setAction`, `setOptions`; `structureGraph` exists in C++ but unexercised. Unknown verbs use the C++ error path (6/16/17/7), not a Rust-native error. [D1!] Under B the C++ `commandmap` still dispatches.
- **Callback/query responder.** Java exposes 19 `DecompileCallback` methods (`getBytes`, `getPcode`, `getPcodeInject`, …); C++ serves them via `ArchitectureGhidra::getPcode/getBytes/getPcodeInject` (`crosscheck.md:32`). Queries are frames `08 … 09` containing string or byte payloads; the id is *not* plaintext in the frame, it is in PackedFormat. [D1!] Rust must emit and await these frames only under A.
- **Process lifecycle.** Names `decompile`/`decompile.exe`, no args in the real install; Windows binary pipe mode; `registerProgram` sets readiness; `dispose()`/timeout/cancel/startup-failure states as in `protocol-java.md` §4; stderr must be drained on a separate thread (`cp-proxy/src/main.rs:161-179`) so Java is not blocked.

## 2. API Sketch and Concurrency Model

Pseudo-signatures only (nothing compiled):

```
trait FrameReader  { fn next_type(&mut self) -> Result<FrameType>;
                     fn payload_until(&mut self, end: Sentinel) -> Result<Payload>; }
trait FrameWriter  { fn write_frame(&mut self, f: Frame) -> Result<()>; }  // flush per chunk
struct Command     { verb: AsciiString, params: Vec<Payload> }
trait Dispatcher   { fn dispatch(&self, cmd: Command, q: &mut dyn QueryChannel)
                                 -> Result<EngineResult>; }
trait QueryChannel { fn ask(&mut self, id: ElementId, data: PackedFormat)
                                 -> Result<PackedFormat>; }   // emits 08…09, awaits Java reply
trait Engine       { fn execute(&self, cmd: Command, cb: &mut dyn QueryChannel)
                                 -> Result<EngineResult>; }   // [D1!] FFI under A
```

Flow: the I/O loop reads one command frame, hands it to a dispatcher/worker, and keeps reading inbound frames. While the engine runs it calls `QueryChannel::ask`, which writes a `08…09` frame and registers a pending reply; the I/O loop demultiplexes inbound `08…09` as query replies (wake the pending ask), `06`/`0a` as terminal command responses, and odd intermediate frames as continuations.

**Deadlock risk.** Java sends a command and then blocks in `readToResponse()`. If the engine, mid-command, emits a query and waits for Java's answer, a Rust design that holds an exclusive engine lock while doing all its own reading *after* the engine returns will deadlock: Java waits for the response, engine waits for the query reply, and nobody reads the reply. Conversely, Java cannot accept a new command while a query is outstanding. The C++ backend avoids this by **inline interleaving on one thread**: `ArchitectureGhidra` callbacks write query frames to stdout and read Java's answer from stdin inside the command, while Java's `readToResponse` treats query frames as intermediate odd-type packets until the terminal even `6`. Rust must preserve exactly that shape: a dedicated I/O/demux path (thread or async task) that services pending queries while the engine call is in flight; do not serialize engine calls with I/O reads. [D1!] Under B this is inherited by the C++ child; the Rust forwarder must not batch or buffer queries, or the same deadlock reappears in front of it.

## 3. Test-Case Mapping to Stage-0 Goldens

| Module | Golden / sentinel that validates it |
|---|---|
| Framing reader/writer | All 32 x86 sessions + ARM session `1795513957939`; first-command byte layout `crosscheck.md:60-70`; `validate-replay.ps1` SHA256 gate (31 deterministic PASS + 1 known ND) |
| String payload codec | `registerProgram` ×32 (4 XML strings) and plaintext verbs `crosscheck.md:72-83`; `00 00 01 0e/0f` counts (2020 in first session) |
| Byte payload codec | 70 `byte_start/end` pairs in first session `crosscheck.md:95`; raw-byte portions of `decompileAt` responses; ARM golden cross-check |
| Command dispatcher | Verb census: `flushNative` 321, `decompileAt` 321, `setAction` 83, `registerProgram` 32, `deregisterProgram` 32, `setOptions` 32; `structureGraph` is an untested verb |
| Error sub-sentinels | `0e text 0f 10 11 07 06` occurring 7× per session (`crosscheck.md:99-108`); must be preserved byte-for-byte |
| Callback/query responder | 2063 `query_response_start/end` pairs in first session, 2020 string + 70 byte payloads; query sequence/order/count must match C++ (plan success criterion) |
| Process lifecycle | 32 full register→decompile→deregister sessions; ARM session has 2 register / 1 deregister / 5 decompileAt; proxy's flush+stderr-drain behavior (`cp-proxy/src/main.rs:161-205`) |
| Nondeterminism handling | Session `1795512574121` (`golden-manifest.json:14-19`): 4 C++ replays → 4 SHA256, 242–290 differing bytes ~offset 49140–101240; **semantic comparison only**, never a byte gate |

Open doubts from `crosscheck.md:45-51`/`§6.5`: #1 (16/17 sentinels) **resolved** = C++ error sub-sentinels; #2 (verb table) **resolved** = 6 plaintext verbs; #4 (`readCommand` framing) **resolved** = one command per frame. Remaining: **#3 half-open** — query `ElementId` → Java method mapping is not in the frame bytes; settle by capturing a session that forces `getPcodeInject`/`getDataType`/`getRegister` and decoding the PackedFormat `ElementId` stream against `PackedDecode` call sites. **#5 unresolved** — PackedFormat `BUFFER_SIZE` and negative-integer encoding; settle by capturing a session with negative addresses/large p-code or comment payloads and decoding against `marshal.hh` §5.6/§5.9.

## 4. D1 Dependency Table (A = Rust owns protocol, B = transport only)

| Design element | D1=A (Rust owns protocol) | D1=B (transport only) | Assumes D1? |
|---|---|---|---|
| Framing reader/writer | Rust parses/emits sentinels, flushes per chunk | Rust forwards raw bytes; framing stays in C++ | Yes — reader semantics in §1/§2 only apply to A |
| Payload codec | Rust decodes/encodes strings, bytes, PackedFormat | C++ owns codec; Rust never inspects payloads | Yes |
| Command dispatcher | Rust verb table + FFI engine call; `structureGraph` is Rust's responsibility | C++ `commandmap` dispatches; Rust only pipes | Yes |
| `registerProgram` / `archid` | Rust parses 4 XML params and returns `archid` | C++ handles both | Yes |
| Query responder / deadlock fix | Rust emits/awaits query frames with dedicated I/O path | Rust must be transparent full-duplex; C++ inline interleaving handles it | Yes (§2 design); B needs only no-buffering rule |
| Engine FFI (`Architecture`/`ifacedecomp`) | Mandatory; build pipeline risk (plan §风险) | Not needed; C++ child remains | Yes |
| Error sentinels 10/11/7/6 | Rust reproduces sequence exactly | Forwarded verbatim | Partly — reproduction only under A |
| Tests / goldens | Rust backend must match 31 deterministic sessions byte-for-byte; ND session semantic | Same gate applies to the whole pipeline, but Rust changes nothing protocol-wise | Partly — gate is D1-independent, fixes are not |
| Process lifecycle | Rust owns init/flush/dispose/timeout/stderr drain | Rust forwards to C++ child; lifecycle mostly unchanged | Partly — owner differs |
| Unknown verbs / forward-compat | Rust must choose error vs forward policy (`structureGraph` untested) | C++ keeps existing behavior for free | Yes |

## 5. Open Questions

1. D1 choice itself — §1/§2 are written for A; §4 is the fallback if B is chosen.
2. Doubt #3: exact `ElementId` → `DecompileCallback` method mapping (half-open).
3. Doubt #5: PackedFormat `BUFFER_SIZE` and negative encoding (unresolved).
4. ND session `1795512574121` needs a semantic oracle (C text / p-code structure) before it can validate any backend.

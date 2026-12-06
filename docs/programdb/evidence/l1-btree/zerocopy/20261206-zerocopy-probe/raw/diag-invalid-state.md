# `Invalid buffer state` from `gn_bmgr_create_buffer_view` — root cause, evidence, fix

Zero-copy page-view variant (`l1/zerocopy`, HEAD `bc2c668b69` + working-tree changes). Probe:
`analyzeHeadless` import of `C:\Program Files\Notepad++\notepad++.exe` with
`B1OpenCycleScript.java`, native buffer manager + native table engine + managed mode all on.
Every run uses a **fresh project directory** (the `analyzeHeadless` project dir is not reusable).

## 1. Hit statistics

| phase | binary | runs | hits (runs with `Invalid buffer state`) | thrown exceptions per hit run |
|---|---|---|---|---|
| diagnosis (temporary `[diag …]` text in the guard) | `target-l1table` @ `F908D3FB…` / `A77D3FE5…` | 5 | **2** (40 %) | 35 exceptions = 105 log lines |
| verification (final fix, no diag text) | `target-l1table` @ `89B66FBF…` | **4** | **0** | — |

Diagnosis runs: `build\probe\diag.log` (0), `diag-r1` (**hit**), `rich-r1` (0), `rich-r2` (0),
`rich-r3` (**hit**). Every run — hit or not — ended `EXIT=0` with
`B1_RESULT PASS expectNative=true expectNativeTable=true importPhase=true`, so the defect never
aborts the analysis; it is thrown and caught per record (`DataTypeManagerDB.dbError` →
`DomainObjectAdapterDB.dbError` → `DomainObjectAdapter.fatalErrorOccurred`), which is why the same
log holds 35 independent exceptions for one and the same id.

Verification runs: `fixed-r1 … fixed-r4`, `invalidStateHits=0`, `B1_RESULT PASS`,
`nativeBufferMgr downcalls≈25.0M`, `[L0]` counters identical in shape to the pre-fix runs.
The only `ERROR`-matching lines in them are 4 × `DEBUG Error processing Provider Element.
(WEVTResourceDataType.java:148)` and 3 × `WARN Decompiling … Unable to resolve constructor`,
i.e. pre-existing and unrelated.

Reproduction logs copied here: `diag-invalid-state-1.log` (first hit, short field set),
`diag-invalid-state-rich-3.log` (second hit, full field set), `fixed-verify-r1.log`,
`fixed-verify-r4.log`.

## 2. The diagnostic lines (verbatim)

First hit (`diag-invalid-state-1.log`, id 2542):

```
ERROR Unexpected Exception: java.io.IOException: Invalid buffer state [diag id=2542 locked=false buffered=false pinned=false view=false clos=0 cur_head=Some(3680) node_ckpt=7] ghidra.framework.model.DomainObjectException caused by: java.io.IOException: Invalid buffer state [diag id=2542 locked=false buffered=false pinned=false view=false clos=0 cur_head=Some(3680) node_ckpt=7]
Caused by: java.io.IOException: Invalid buffer state [diag id=2542 locked=false buffered=false pinned=false view=false clos=0 cur_head=Some(3680) node_ckpt=7]
Caused by: java.io.IOException: gn_bmgr_create_buffer_view: Invalid buffer state [diag id=2542 locked=false buffered=false pinned=false view=false clos=0 cur_head=Some(3680) node_ckpt=7]
```

Second hit, full field set (`diag-invalid-state-rich-3.log`, id 2540):

```
ERROR Unexpected Exception: java.io.IOException: Invalid buffer state [diag id=2540 locked=false buffered=false pinned=false view=false clos=0 cur_head=Some(3680) node_ckpt=7 disk=2799 empty=true bufempty=true dirty=false mod=true free=true next=2541 cnt=2541 nfree=1 boH=256 prev_ver=Some(-1) next_ver=Some(-2)]
Caused by: java.io.IOException: gn_bmgr_create_buffer_view: Invalid buffer state [diag id=2540 locked=false buffered=false pinned=false view=false clos=0 cur_head=Some(3680) node_ckpt=7 disk=2799 empty=true bufempty=true dirty=false mod=true free=true next=2541 cnt=2541 nfree=1 boH=256 prev_ver=Some(-1) next_ver=Some(-2)]
```

Field → meaning, every one of them accounted for by the state described in §3:

| field | value | source |
|---|---|---|
| `locked` | `false` | node not handed out |
| `buffered` | `false` | `nodes[node].buffer == None` — this is the half of the guard that fired |
| `pinned` / `view` | `false` / `false` | not owned by `pinned`, not owned by `views` |
| `clos` | `0` | `lock_count == 0`, no live caller anywhere |
| `disk` | `2799` | `disk_cache_index >= 0` → the page image **is** in the disk cache |
| `empty` / `mod` | `true` / `true` | set by a release that passed `empty == true` and `dirty == true` |
| `dirty` | `false` | cleared by `unload_cached_node` (`bmgr.rs:1299`) after the write-out |
| `free` / `nfree` | `true` / `1` | the id **is** on the free stack, and it is the top (`peek_index` = `free_indexes.last()`) |
| `next` / `cnt` | `2541` / `2541` | it was the most recently allocated id |
| `boH` | `256` | buffers-on-hand at the cache cap → `get_cache_buffer` took its eviction branch |
| `prev_ver` / `next_ver` | `(-1)` / `(-2)` | HEAD / TAIL sentinels: single version, no older copy to fall back to |

## 3. Root cause

**One sentence:** a page id whose `DataBuffer` was deleted (dirty + empty release, `free_index`)
kept its plane in the memory page cache; when that cache saturates, `get_cache_buffer` evicts the
very same plane into the disk cache — which leaves a *legitimate* "unloaded" node
(`buffer == None, locked == false, disk_cache_index >= 0`) whose id is already on the free stack —
and the next `createBuffer_view` peeks that id and the `buffer.is_none()` half of the guard
refused it, although both the copy path and the Java oracle take a fresh `getCacheBuffer()` plane
in exactly that state.

Reproducible path, every hop with its line:

1. A record/buffer is dropped: `NodeMgr.deleteNode` / `Table.remove…` →
   `BufferMgr.deleteBuffer(id)` (`Ghidra/Framework/DB/src/main/java/db/buffers/BufferMgr.java:1070-1088`)
   → `nativeMgr.deleteBuffer(handle(), id)` → `gn_bmgr_delete_buffer` → `Bm::delete_buffer`
   (`bmgr.rs:1956`) → `release_buffer(id, &buf, /*dirty*/ true, /*empty*/ true)`.
2. In `release_dirty_buffer` (`bmgr.rs:1876-1943`) the node is stamped
   `is_dirty = true; modified = true; empty = true; buf_empty = true; locked = false`
   (`:1926-1930`), the id goes back on the free stack **while the plane stays in the cache**:
   `if empty { self.index_provider.free_index(id); }` (`:1937-1938`) and then
   `self.return_to_cache(node, self.plane_from(data))` (`:1941-1942`).
   → node: `buffer = Some`, `empty = true`, `is_dirty = true`, `disk_cache_index = -1`, id free.
3. Analysis keeps allocating pages until `cache_size == max_cache_size`; the next
   `get_cache_buffer()` (`bmgr.rs:1173-1210`) hits the eviction branch, walks back from
   `cache_tail` and — because the skip test only covers `locked || buffer.is_none()`
   (`:1197`), not "id is free" — picks that node, calls `unload_cached_node(old)` (`:1202`:
   `cache_write`, `disk_cache_index = idx`, `is_dirty = false`) and then
   `take_from_cache(old)` (`:1203`: `buffer = None`).
   → node: `buffer = None`, `locked = false`, `disk_cache_index = 2799`, `empty = true`,
   `modified = true`, `is_dirty = false`, id free. **Exactly the diag line.**
4. `ApplyDataArchiveAnalyzer` → `CallingConventionDBAdapterV0.getCallingConventionId` →
   `new FixedKeyNode(...)` → `BufferMgr.createBuffer()` (`BufferMgr.java:811-837`) →
   `gn_bmgr_create_buffer_view` → `peek_index()` returns 2540 → `views.contains_key` false →
   `get_cached_buffer_node` returns the plane-less node → the old guard refused with
   `IllegalState("Invalid buffer state")` (`bmgr.rs:1548`, before the fix
   `!pinned.contains_key(&id) && (locked || buffer.is_none())`).
5. The id is never consumed (the error fires before `allocate_index()`), so it stays on top of the
   free stack and **every** following `createBuffer` in the same run fails on the same id:
   1 id → 35 exceptions → 105 log lines. That is why the counts are 105 or 0 and nothing between.

Why the other runs are clean: the eviction only happens once the page cache is saturated
(`boH == 256`), and only an id that was freed *and* whose node got evicted is affected. When the
cache does not reach its cap inside a run, the freed id still has its plane, so
`buffer.is_none()` is false and `create_buffer_view` reuses it happily — the pre-existing
`recycled_pinned_buffer_id_is_reusable_as_a_view`-style behaviour.

Why the copy variant (T0/T1) never failed: `create_buffer` (`bmgr.rs:1488-1504`) has **no** check;
it takes a fresh `get_cache_buffer()` plane (`:1500`) — exactly what Java `JavaBufferMgr.createBuffer`
does (`int id = indexProvider.allocateIndex(); … buf = buf != null ? buf : getCacheBuffer();`,
`JavaBufferMgr.java:1013-1039`). The zero-copy path was the only one that treated the same,
legal state as corruption.

Rejected hypotheses, with the evidence that kills them:

* **(a) a locked page whose id was recycled by `free_index`.** Not it: `locked=false` and
  `clos=0` in both hits; every `locked = true` site (`bmgr.rs:971, 1462, 1496, 1558, 1619`) is
  paired with a `lock_count += 1` and every unlock with a `-= 1`, so `lock_count == 0` also
  excludes a phantom lock.
* **(b) a plane taken out by `take_from_cache` and never returned.** Not it: `buffer.is_none()`
  with `disk_cache_index >= 0` and `is_dirty == false` is precisely the shape produced by
  `unload_cached_node` + `take_from_cache` *inside the cache*, and `dirty=false` proves the
  page was written out and cleanly unloaded, not lost from a view (`views=false`).
* **(c) a pin conflict.** Not it: `pinned=false`; and `pinned` ids are exempt from the guard
  anyway.

## 4. The stale `disk_cache_index` question (asked explicitly: does the recycle resurrect old bytes?)

No. The recycled node keeps `disk_cache_index == 2799` (a *deleted* page's image; Java
`removeFromCache` also leaves `diskCacheIndex` alone), but the bytes cannot come back:

* `load_cached_node` (`bmgr.rs:1304`) — the only reader of `disk_cache_index` — is reached only
  from `get_buffer_node`/`get_buffer` when the node has **no** plane. After the recycle the node is
  `locked`, and after its release it owns a plane again (`return_to_cache`), so the reload path is
  unreachable for that id.
* When the recycled page is evicted *again*, `unload_cached_node` finds
  `disk_cache_index >= 0` **and** `is_dirty == true` (the release set it, `:1926`) and rewrites
  the same slot: `else if self.nodes[n].is_dirty { self.cache_write(n, existing)?; }`
  (`bmgr.rs:1296-1297`). The stale image is overwritten before any reload can see it.
* If the release is *clean* instead, `is_dirty` stays false, so nothing rewrites the slot — but
  such a node keeps `empty = true` (a deleted page) and `load_cached_node` refuses plane-less
  **empty** nodes (`Invalid or locked buffer`), so there is no resurrection either. This is the
  same set of states Java has; the fix does not widen it.

Proved by the unit test below, which evicts the recycled page a second time and reads the bytes
back through the disk cache.

## 5. Unit tests (in `native/ghidra-native/src/db/bmgr.rs`, `#[cfg(test)] mod tests`)

* `recycled_id_whose_plane_was_evicted_is_still_allocatable_as_a_view` (`bmgr.rs:4559`) —
  reproduces the exact field state: create page → `release_buffer(id, &plane, true, true)`
  (delete: `free_index`, plane stays cached) → `unload_cached_node` + `take_from_cache` +
  `return_free_buffer` (the two steps of the eviction walk) → asserts
  `buffer.is_none() && !locked && disk_cache_index >= 0 && lock_count == 0` → then requires
  `create_buffer_view()` to return **the same id**, `len == buffer_size()`, `lock_count == 1`,
  `views` contains it, free stack empty, not corrupted; writes `0x3c` through the view pointer,
  dirty-unpins, asserts `lock_count == 0`, then evicts a second time, reloads with `get_buffer`
  and asserts `[0] == 0x3c` (stale image overwritten), clean release, `dispose`.
  **Before the fix this test failed with** (verbatim):
  `a plane-less clean node is recyclable, not corrupt: BmError { kind: IllegalState, message: "Invalid buffer state [diag id=0 locked=false buffered=false pinned=false view=false clos=0 cur_head=Some(4) node_ckpt=1 disk=0 empty=true bufempty=true dirty=false mod=true free=true next=1 cnt=1 nfree=1 boH=0 prev_ver=Some(-1) next_ver=Some(-2)]" }`
  — the desktop reproduction of the field line, same shape, same `disk>=0 / empty=true /
  dirty=false / free=true`.
  **After the fix: passes.**
* `recycled_id_whose_page_is_still_locked_is_refused_as_a_view` (`bmgr.rs:4626`) — pins the half of
  the guard that stays: dirty release → `get_buffer(id)` (page out, node locked) →
  `index_provider.free_index(id)` → `create_buffer_view()` must fail `IllegalState` with the
  message exactly `"Invalid buffer state"`, leaving the free stack `vec![id]`, `lock_count == 1`,
  no view, not corrupted. Passes.

Full suite: `cargo test --release --offline --lib` → `397 passed; 0 failed` (EXIT=0).
Also green in debug: `cargo test --offline --lib -- db::bmgr` → `61 passed`.

## 6. Fix (minimal, `bmgr.rs` `create_buffer_view`)

```rust
if !self.pinned.contains_key(&id) && self.nodes[node].locked {
    return Err(BmError::illegal_state("Invalid buffer state"));
}
```

i.e. the `|| self.nodes[node].buffer.is_none()` half is gone; the `locked` half and the pin
exemption stay. The existing fallback one statement later —
`let mut plane = match plane { Some(b) => b, None => self.get_cache_buffer()? }` (`bmgr.rs:1562`)
— already does what the copy path does (`:1500`) and what `JavaBufferMgr.createBuffer` does, so
no new code path is introduced. The temporary `[diag …]` formatting is removed; the message stays
byte-identical to `"Invalid buffer state"` because Java exact-matches that text
(`BufferMgr.java:914`, `:1037`) to map native state failures to `AssertException`.

Why this is safe:

* **No plane leak, no silent overwrite.** No plane is dropped or shared: a plane-less node has
  nothing to hand out, and the page comes from `get_cache_buffer()`, which either carves a new
  plane, reuses a `free_buffers` entry, or evicts a page it has just written to the disk cache.
  The node is `locked` immediately after, so nobody else can take it, and `views.insert` makes the
  new owner explicit. The bytes of the old page are in the disk cache and, if the recycled page is
  ever written out, they are overwritten rather than served (§4).
* **Index order unchanged.** `peek_index()` (`:1517`) and `allocate_index()` (`:1566`) are
  untouched; the recycle still consumes exactly the id that was peeked, in the same place. The
  only runs whose behaviour changes are the ones that previously *aborted* on this id — and an
  aborted allocation had no observable allocation order to preserve. Nothing about `buffer_id`
  or file bytes changes for a run that never hit the guard.
* **`createBuffer` semantics match the copy path and the oracle**, as required: a plane-less node
  is "reuse the id, take a fresh plane", not an error.
* **M1 and the other release-side guards are unaffected.** This edit does not touch `views`,
  `pinned`, `lock_count`, `nodes[..].locked`, or any release path. `release_buffer_inner`
  (`:1812`), `release_clean_buffer` (`:1858`…) and `release_dirty_buffer` (`:1878`…) still refuse
  `views.contains_key(id)` first, so a view released through the copy path still cannot be taken
  over; and the retained `locked` half still refuses a page that a live owner holds. The
  `delete_buffer` path (`:1956`) still refuses while a view is open, and `checkpoint`/`undo`/`redo`
  still require `lock_count == 0`.

**Deliberate divergence from the oracle, and why:** `locked && !pinned && !view` is still an
error, while Java `createBuffer` would silently reuse a node whose buffer a caller still holds
(`node.buffer; node.locked = true`). In this Rust port the plane of a locked node is *out* of the
node (`buffer == None`) and owned by `views` or by a `Vec<u8>` the caller owns, so "reuse it" is
not even representable — handing out a second owner would mean two writers on one page and would
later trip the `views` guard in `release_clean_buffer`/`release_dirty_buffer`, i.e. poison the
manager with sticky corruption. So this half stays a hard error, and the user sees it (as
`IOException`, the same way the guard reports today) instead of silent aliasing. Its message and
its refusal-before-mutation behaviour are unchanged.

## 7. Residual risks

1. The `locked` half can still fire, in which case the analysis sees `IOException: Invalid buffer
   state` exactly as before. That is intentional (see §6), and after this fix it can only mean a
   genuinely leaked lock — e.g. `create_buffer`/`create_buffer_view` take `nodes[node].locked = true`
   (`:1496`, `:1558`) **before** `get_cache_buffer()?`, so a cache-exhaustion error there leaves a
   locked plane-less node behind. Pre-existing, unrelated to this bug, and now the only way to
   reach that error.
2. `get_cache_buffer()` can still fail with `Out of cache buffer space` when every cached page is
   live (locked/pinned). That surfaces as an IO error, not a state error, and is unchanged.
3. The eviction walk does not consider the free stack, so a freed-and-evicted node is the only
   case that reaches `create_buffer_view` plane-less. If a future change makes `get_cache_buffer`
   prefer free-stack nodes, this code keeps working (the fallback is unconditional).
4. Verification is empirical: 4/4 clean runs plus 2 reproducing unit tests. The pre-fix rate was
   2/5 runs (40 %), so 4 clean runs do not *prove* absence with statistical certainty; the
   mechanism-level evidence (§3) and the deterministic test do.

## 8. How to reproduce

```powershell
# build + install (main runtime)
cd D:\prog\github\ghidra-l1zc\native\ghidra-native
cargo build --release --offline --target-dir target-l1table
powershell -NoProfile -ExecutionPolicy Bypass -File C:\Users\qiang\AppData\Local\Temp\l1zc\install.ps1 -Which zc
# probe (fresh project dir per run)
powershell -NoProfile -ExecutionPolicy Bypass -File C:\Users\qiang\AppData\Local\Temp\l1zc\run-fix-verify.ps1 -Count 4 -Start 1
# restore the main runtime
powershell -NoProfile -ExecutionPolicy Bypass -File C:\Users\qiang\AppData\Local\Temp\l1zc\install.ps1 -Which restore
```

`run-diag-loop.ps1` / `run-diag-rich.ps1` in the same temp directory are the instrumented variants
used to catch the two hits.


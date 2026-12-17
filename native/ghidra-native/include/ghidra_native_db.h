/* ghidra_native_db.h — Unified Rust native kernel, L0 buffer-layer ABI (frozen draft).
 * Signatures copied verbatim from docs/programdb/design/l0-abi-draft.md §1.1-§1.3 and
 * §1.3a (the Q1 addition). Macro style mirrors native/ghidra-native/include/ghidra_native.h
 * (GHIDRA_DISASM_API -> GN_API; GN_EXPORTS selects dllexport on Windows).
 * Hand-written; no cbindgen (design §3).
 *
 * Error codes: values mirror src/lib.rs and §2 of the draft. Where the draft and the
 * existing ghidra_native.h enum GnativeError overlap they agree exactly (GN_OK 0,
 * GN_E_IO -1, GN_E_ILLEGAL_ARG -4, GN_E_BAD_HANDLE -100, GN_E_INTERNAL -101,
 * GN_E_ABI -102). The other codes (-2, -3, -5, -6, -7, -8) are added here because
 * ghidra_native.h predates them. There is deliberately no separate "corrupt" code:
 * a corrupt file reports GN_E_IO carrying the Java message "Corrupt file" (§2).
 * GN_E_BUFFER_TOO_SMALL (-9) was added with the L1 table ABI (design
 * l1-table-dbrecord-design.md §7.1); it means "retry with the reported size".
 * The constants are macros wrapped in #ifndef, not enumerators, so this header may be
 * included in the same TU as ghidra_native.h without a duplicate-enumerator error and
 * without depending on include order.
 */
#ifndef GHIDRA_NATIVE_DB_H
#define GHIDRA_NATIVE_DB_H

#include <stdint.h>

#if defined(_WIN32)
#  ifdef GN_EXPORTS
#    define GN_API __declspec(dllexport)
#  else
#    define GN_API __declspec(dllimport)
#  endif
#else
#  if defined(__GNUC__) && __GNUC__ >= 4
#    define GN_API __attribute__((visibility("default")))
#  else
#    define GN_API
#  endif
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------ *
 * 0. Handles and error codes
 *
 * A handle is a slot-map value: high 32 bits = slot index, low 32 bits =
 * generation. Generations start at 1 and are never 0, so GN_NULL_HANDLE is
 * never issued. A stale handle therefore yields GN_E_BAD_HANDLE instead of
 * undefined behaviour. GN_NULL_HANDLE is only valid where documented
 * (gn_bufmgr_create's source_file), never for gn_bfile_*.
 *
 * Threading: the native side holds one mutex per handle, so a handle may be
 * used from different threads over its lifetime (§3.5). This does NOT make
 * handle *sequences* atomic — the Java facade keeps its existing
 * synchronized blocks, taking the Java lock before the Rust lock and never
 * the reverse. Callers must not interleave two operations on one handle from
 * two threads and expect serialisable semantics.
 *
 * Ownership: every handle obtained from gn_bfile_create / gn_bfile_open must
 * be released with gn_bfile_dispose (idempotent: a second dispose returns
 * GN_OK). gn_bfile_close closes the file but the handle still needs disposal.
 * ------------------------------------------------------------------ */
typedef uint64_t gn_handle; /* 0 = invalid handle */
#define GN_NULL_HANDLE ((gn_handle)0)

#ifndef GN_OK
#define GN_OK 0
#endif
#ifndef GN_E_IO
#define GN_E_IO (-1)
#endif
#ifndef GN_E_EOF
#define GN_E_EOF (-2)
#endif
#ifndef GN_E_CLOSED
#define GN_E_CLOSED (-3)
#endif
#ifndef GN_E_ILLEGAL_ARG
#define GN_E_ILLEGAL_ARG (-4)
#endif
#ifndef GN_E_NO_SUCH_ELEMENT
#define GN_E_NO_SUCH_ELEMENT (-5)
#endif
#ifndef GN_E_CANCELLED
#define GN_E_CANCELLED (-6)
#endif
#ifndef GN_E_ILLEGAL_STATE
#define GN_E_ILLEGAL_STATE (-7)
#endif
#ifndef GN_E_FILE_NOT_FOUND
#define GN_E_FILE_NOT_FOUND (-8)
#endif
/* Added for L1 tables: the caller's buffer is too small, so the call wrote
 * nothing and reported the exact byte count in its *out_len / *out_bytes slot.
 * Java retries internally after growing its buffer and only surfaces this as an
 * IOException when the record exceeds its own limit (design §7.5). */
#ifndef GN_E_BUFFER_TOO_SMALL
#define GN_E_BUFFER_TOO_SMALL (-9)
#endif
/* Added for LS-2 code-M3-6: the bm memory-projection generation no longer
 * matches expected_gen in gn_code_unit_merge_page; the caller must fall
 * back to a whole-iterator restart rather than resuming mid-stream. */
#ifndef GN_E_STALE_SNAPSHOT
#define GN_E_STALE_SNAPSHOT (-10)
#endif
/* Added for G5 (A09), registered in the boundary contract §3.2 (DA175): the
 * schema version in the master record (column 1, `db/TableRecord.java:29`)
 * differs from the version the adapter expects. The kernel does NOT compare
 * versions itself: it only exposes the stored value through
 * gn_table_schema_version (DA175), and the adapter/shell - which has the
 * Upgradeable / OpenMode.UPGRADE view of `data/CompositeDBAdapterV1.java:58-68`
 * - decides whether the data is upgradable and how. The kernel never rewrites
 * the record. This code stays defined for the shell-side check, which reports
 * it (or maps it to Java VersionException). */
#ifndef GN_E_SCHEMA_VERSION
#define GN_E_SCHEMA_VERSION (-11)
#endif
#ifndef GN_E_BAD_HANDLE
#define GN_E_BAD_HANDLE (-100)
#endif
#ifndef GN_E_INTERNAL
#define GN_E_INTERNAL (-101)
#endif
#ifndef GN_E_ABI
#define GN_E_ABI (-102)
#endif

/* ------------------------------------------------------------------ *
 * 1.1 General / diagnostics
 *
 * gn_last_error() returns a thread_local, NUL-terminated UTF-8 string owned
 * by the DLL. It is never NULL and never needs freeing; the pointer stays
 * valid only until the next gn_* call on the same thread that sets an error
 * (§3.4). Any negative return leaves a non-empty message, so callers may
 * always build an exception message from it.
 * ------------------------------------------------------------------ */
GN_API uint32_t gn_abi_version(void);     /* major<<16 | minor; L0 = 0x00010001 */
GN_API const char *gn_last_error(void);   /* thread_local, UTF-8 */
GN_API int32_t gn_last_error_kind(void);  /* last error code on this thread, 0 = none */

/* Cancellation callback: returning non-zero means "cancelled". The callback
 * runs on the calling thread (Rust never spawns a thread to call it); ctx is
 * passed through unchanged. A NULL is_cancelled makes the operation
 * uncancellable. */
typedef int32_t (*gn_cancel_fn)(void *ctx);
typedef struct gn_monitor {
  gn_cancel_fn is_cancelled; /* NULL: not cancellable */
  void *ctx;
} gn_monitor;

/* ------------------------------------------------------------------ *
 * 1.2 DataBuffer ABI view
 *
 * This does NOT migrate DataBuffer; it only describes the block across the
 * boundary. Memory: `data` is always caller-allocated and caller-owned — the
 * native side never allocates and never retains the pointer after return.
 * `data_len` must equal the file's buffer_size, otherwise the call fails with
 * GN_E_ILLEGAL_ARG ("Bad buffer size"). On get, `data` may be NULL only when
 * reading an empty block; empty blocks are returned with id == -1 and dirty
 * cleared to 0. On put, only the fields listed here are read; `dirty` and
 * `_pad` are ignored.
 * ------------------------------------------------------------------ */
typedef struct gn_buf {
  int32_t id;        /* DataBuffer.id; -1 when the block read back is empty */
  uint8_t empty;     /* DataBuffer.empty */
  uint8_t dirty;     /* DataBuffer.dirty; cleared to 0 after get */
  uint8_t _pad[2];
  uint8_t *data;     /* caller-allocated, length must be == buffer_size */
  uint32_t data_len; /* must equal buffer_size (GN_E_ILLEGAL_ARG otherwise) */
} gn_buf;

/* ------------------------------------------------------------------ *
 * 1.3 LocalBufferFile
 *
 * All functions return int32_t: 0 = success, positive = success-with-info
 * (reserved for bool results), negative = GN_E_* code. Paths are UTF-8;
 * Windows wide-char conversion and long-path (\\?\) handling are done on the
 * Rust side (§3.6). Every out-pointer is caller-allocated and caller-owned;
 * passing NULL for a required out-pointer yields GN_E_ILLEGAL_ARG.
 *
 * Handle lifecycle: create/open produce a handle; close() closes the file but
 * the handle must still be disposed; dispose() releases the handle and is
 * idempotent. Using a closed handle yields GN_E_CLOSED, using a disposed one
 * GN_E_BAD_HANDLE.
 * ------------------------------------------------------------------ */
GN_API int32_t gn_bfile_create(const char *path_utf8, int32_t buffer_size, gn_handle *out);
GN_API int32_t gn_bfile_open(const char *path_utf8, uint8_t read_only, gn_handle *out);
GN_API int32_t gn_bfile_close(gn_handle f);
GN_API int32_t gn_bfile_dispose(gn_handle f);                 /* idempotent; releases the handle */
GN_API int32_t gn_bfile_delete(gn_handle f, uint8_t *out_ok); /* mirrors boolean delete() */

/* Payload rewrites the incremental mirror (LS-1 T5) has skipped so far in
 * this process; an evidence counter for the cycle harness, not control. */
GN_API uint64_t gn_bfile_mirror_skips(void);

/* Repoint an open handle at the new path after the Java facade renamed the file
 * on disk (LocalBufferFile.renameFile). The new path must already name the
 * renamed file: GN_E_IO otherwise, GN_E_CLOSED for a closed handle. Only the
 * path changes; the open handle, header state and read-only flag are kept. */
GN_API int32_t gn_bfile_set_path(gn_handle f, const char *path_utf8);

GN_API int32_t gn_bfile_is_read_only(gn_handle f, uint8_t *out);
/* Bring the file into the requested read-only state: read_only != 0 makes it
 * read-only, 0 makes it writable. *out_changed (optional, may be NULL) reports
 * whether the state actually changed (0 = already in that state). */
GN_API int32_t gn_bfile_set_read_only(gn_handle f, uint8_t read_only, uint8_t *out_changed);
GN_API int32_t gn_bfile_get_buffer_size(gn_handle f, int32_t *out);
GN_API int32_t gn_bfile_get_index_count(gn_handle f, int32_t *out);
/* In-memory header setters used when reconstructing managed buffer files;
 * the file id is persisted by the next header write/close. count < 0 is
 * GN_E_ILLEGAL_ARG. */
GN_API int32_t gn_bfile_set_buffer_count(gn_handle f, int32_t count);
GN_API int32_t gn_bfile_set_file_id(gn_handle f, int64_t file_id);
GN_API int32_t gn_bfile_get_file_id(gn_handle f, int64_t *out);

/* Block I/O. `data` is caller-owned in both directions; the native side only
 * reads/writes the caller's buffer and retains no pointer (§3.2). */
GN_API int32_t gn_bfile_get(gn_handle f, int32_t index, gn_buf *inout);
GN_API int32_t gn_bfile_put(gn_handle f, int32_t index, const gn_buf *in);

/* Free blocks. Two-phase on purpose — the native side never allocates:
 * call with buf == NULL (or a buffer whose cap is too small) and cap = 0 to
 * learn the length in *out_len, then call again with a buffer of at least
 * *out_len int32 slots. Returns GN_E_EOF for an out-of-range index, matching
 * "Free buffer index too large" (§2). */
GN_API int32_t gn_bfile_get_free_indexes(gn_handle f, int32_t *buf, uint32_t cap,
                                         uint32_t *out_len);
GN_API int32_t gn_bfile_set_free_indexes(gn_handle f, const int32_t *idx, uint32_t len);
/* Update block `index` as free and link it to `next_index` (-1 ends the
 * chain); mirrors LocalBufferFile.putFreeBlock. Returns GN_E_EOF for
 * "Free buffer index too large" (§2). */
GN_API int32_t gn_bfile_put_free_block(gn_handle f, int32_t index, int32_t next_index);
/* Truncate to `index_count` buffers; mirrors LocalBufferFile.truncate. */
GN_API int32_t gn_bfile_truncate(gn_handle f, int32_t index_count);

/* User parameters. get_param returns GN_E_NO_SUCH_ELEMENT when the name is
 * absent (the Java facade turns that into null). Parameter names come back as
 * consecutive NUL-terminated UTF-8 in the caller's buf; the order is the
 * Java Hashtable.keys() bucket order, which is not insertion order, not
 * sorted, and unstable across runs (§4 Q1) — the write-out order is supplied
 * by the facade through gn_bfile_set_param_order, never derived by Rust. */
GN_API int32_t gn_bfile_get_param(gn_handle f, const char *name_utf8, int32_t *out);
GN_API int32_t gn_bfile_set_param(gn_handle f, const char *name_utf8, int32_t value);
GN_API int32_t gn_bfile_clear_params(gn_handle f);
GN_API int32_t gn_bfile_get_param_names(gn_handle f, char *buf, uint32_t cap,
                                        uint32_t *out_bytes, uint32_t *out_count);

/* 1.3a: order in which the header is written, supplied by the Java facade
 * (Hashtable.keys() order, §4 Q1). `names` is consecutive NUL-terminated
 * UTF-8 with `count` entries. If never called, Rust keeps set_param call
 * order (tests only). Must be called before the header is written. */
GN_API int32_t gn_bfile_set_param_order(gn_handle f, const char *names, uint32_t count);

/* Long operation. The monitor, if non-NULL, is invoked on the calling thread;
 * a non-zero return cancels with GN_E_CANCELLED. */
GN_API int32_t gn_bfile_clone(gn_handle f, const char *dest_path_utf8, const gn_monitor *mon);

/* Static helpers mirroring LocalBufferFile.peek / poke: no handle, no state —
 * open the file, read/write one block, close. Same gn_buf ownership rules. */
GN_API int32_t gn_bfile_peek(const char *path_utf8, int32_t index, gn_buf *inout);
GN_API int32_t gn_bfile_poke(const char *path_utf8, int32_t index, const gn_buf *in);

/* =====================================================================
 * L0 step 4: BufferMgr
 *
 * Native kernel of java db.buffers.BufferMgr (S1: the Java side is not
 * modified yet).  One handle owns the buffer-node model (empty/modified
 * flags, version chains, checkpoint chains), an IndexProvider, and a
 * scratch cache file <temp>/ghidra<unique>.cache — the Java "ghidra" +
 * ".cache" prefix/suffix pair of a LocalBufferFile.  All file I/O goes
 * through the same BufferFile layer as gn_bfile_*, so a buffer's bytes
 * cross this ABI twice: once as caller memory, once as the cache file.
 *
 * Semantics that are intentionally the Java ones (see the recon doc for
 * the line references): max undos is reported as maxCheckpoints, i.e. the
 * value already includes the +1 baseline slot; clear_checkpoints carries
 * the upstream +1 drift; a corrupted manager refuses buffer traffic with
 * GN_E_ILLEGAL_STATE ("Corrupted BufferMgr state") but gn_bmgr_can_save
 * reports 0 instead of failing.
 *
 * Handle discipline matches gn_bfile_*: gn_bmgr_close is dispose(false)
 * and leaves the slot closed, so every later call reports GN_E_CLOSED;
 * gn_bmgr_dispose releases the slot and is idempotent.  Both delete the
 * cache file.  Entry points are internally serialised.
 * ===================================================================== */

/* source_path_utf8 == NULL creates an empty manager and passes
 * requested_buffer_size through LocalBufferFile.getRecommendedBufferSize;
 * otherwise the source file is opened read/write and its own buffer size
 * and index layout win.  approx_cache_size <= 0 keeps the 4MiB Java
 * default, values below the 64KiB minimum are raised to it.  max_undos < 1
 * selects DEFAULT_CHECKPOINT_COUNT (10) undo levels. */
GN_API int32_t gn_bmgr_open(const char *source_path_utf8, int32_t requested_buffer_size,
                            int64_t approx_cache_size, int32_t max_undos, gn_handle *out);
GN_API int32_t gn_bmgr_close(gn_handle bm);   /* == dispose(false) */
GN_API int32_t gn_bmgr_dispose(gn_handle bm); /* idempotent */

/* Corruption flag.  is_corrupted never fails because of corruption: it
 * only reports the sticky flag that set_corrupted_state raises. */
GN_API int32_t gn_bmgr_get_buffer_size(gn_handle bm, int32_t *out);
GN_API int32_t gn_bmgr_get_lock_count(gn_handle bm, int32_t *out);
GN_API int32_t gn_bmgr_is_corrupted(gn_handle bm, uint8_t *out);
GN_API int32_t gn_bmgr_set_corrupted_state(gn_handle bm);

/* L1' step 3: transaction page pins. A pinned page stays locked in the cache
 * and reports the version frozen at pin time, so an imaged page is served
 * without the two-lookup version path. limit == 0 disables and flushes.
 * The manager flushes pins itself at checkpoint/undo/redo/save boundaries, so
 * lock_count is zero there; gn_bmgr_unpin_all is the explicit DBHandle hook. */
GN_API int32_t gn_bmgr_set_pin_limit(gn_handle bm, int32_t limit);
GN_API int32_t gn_bmgr_unpin_all(gn_handle bm);
GN_API int32_t gn_bmgr_get_pin_stats(gn_handle bm, int32_t *out_pinned,
                                     uint64_t *out_epoch);

/* Byte plane.  The caller allocates *inout.data with data_len ==
 * gn_bmgr_get_buffer_size() and the manager fills it (same rule as
 * gn_bfile_get/put); NULL data means "no bytes exchanged", which is only
 * valid where noted.  gn_bmgr_get_buffer mirrors getBuffer(id): it locks
 * the node and returns a non-dirty buffer, hence out_dirty is always 0.
 * gn_bmgr_release_buffer takes the dirty/empty decisions from the caller
 * because the native side never derives them from a DataBuffer
 * (releaseBuffer decides between the clean and the dirty path). */
GN_API int32_t gn_bmgr_get_buffer(gn_handle bm, int32_t id, gn_buf *inout,
                                  int32_t *out_id, uint8_t *out_empty, uint8_t *out_dirty);
GN_API int32_t gn_bmgr_create_buffer(gn_handle bm, gn_buf *inout, int32_t *out_id);
GN_API int32_t gn_bmgr_release_buffer(gn_handle bm, int32_t id, const gn_buf *in,
                                      uint8_t dirty, uint8_t empty);
GN_API int32_t gn_bmgr_delete_buffer(gn_handle bm, int32_t id);

/* Allocated / free buffer counts straight from the index provider, so they
 * agree with what get_buffer/create_buffer can hand out. */
GN_API int32_t gn_bmgr_get_index_count(gn_handle bm, int32_t *out);
GN_API int32_t gn_bmgr_get_allocated_count(gn_handle bm, int32_t *out);
GN_API int32_t gn_bmgr_get_free_count(gn_handle bm, int32_t *out);

/* Chained buffers (C1 kernel half, plan §4).  A chained buffer is addressed by
 * buffer_id, the id of its first node — the value Java keeps in
 * ChainedBuffer.firstBufferId — and the open handles are held by the manager,
 * so a handle can never outlive the Bm it walks.  gn_chained_create registers
 * the new chain (one owner) and returns its id.  gn_chained_open is
 * re-entrant: opening an id that already has a live handle adds an owner
 * (+1 refcount) and returns 0 without re-reading the pages, because Java lets
 * several ChainedBuffer objects be built over one firstBufferId; the handle is
 * removed by the last gn_chained_close (closing more often than opening is not
 * an error).  gn_chained_delete frees every node through delete_buffer and
 * drops the handle regardless of owners, like Java delete(): the other owners
 * then fail with "Chained buffer not open: <id>".  Reads and writes run through
 * get_buffer/release_buffer, so they land on the checkpoint ledger exactly like
 * the Java ChainedBuffer loops (contract §9).
 * A handle caches the chain's index/data node-id tables, so any operation that
 * may free or reassign ids invalidates it: undo, redo, recovery import
 * (set_index_count / set_free_index_list / apply_recovery), and an external
 * gn_bmgr_delete_buffer of any node the chain addresses (its first node, a data
 * node or an index node — a freed id can be reallocated to a foreign page).
 * The next call on such a handle fails with GN_E_ILLEGAL_STATE ("Chained buffer
 * handle expired: <id>") and drops the handle, so the caller reopens and
 * re-reads the pages instead of addressing freed nodes.  Deleting an id the
 * chain does not address leaves its handle alone.
 * A zero-length get/put is a no-op and accepts a NULL pointer; the range is
 * validated before the pointer is touched, so a refused call locks nothing.
 * gn_chained_get_into writes into the plane of a page the caller already holds
 * as a view (gn_bmgr_create_buffer_view / gn_bmgr_pin_buffer) at dst_offset;
 * the page stays locked and dirty and must still be released by the caller.
 * setSize/split/append are not part of M1. */
GN_API int32_t gn_chained_create(gn_handle bm, int32_t size, int32_t *out_id);
GN_API int32_t gn_chained_open(gn_handle bm, int32_t buffer_id);
GN_API int32_t gn_chained_close(gn_handle bm, int32_t buffer_id);
GN_API int32_t gn_chained_delete(gn_handle bm, int32_t buffer_id);
GN_API int32_t gn_chained_length(gn_handle bm, int32_t buffer_id, int32_t *out_len);
GN_API int32_t gn_chained_get(gn_handle bm, int32_t buffer_id, int32_t offset,
                              uint8_t *dst, int32_t len);
GN_API int32_t gn_chained_put(gn_handle bm, int32_t buffer_id, int32_t offset,
                              const uint8_t *src, int32_t len);
GN_API int32_t gn_chained_get_byte(gn_handle bm, int32_t buffer_id, int32_t offset,
                                   uint8_t *out_byte);
GN_API int32_t gn_chained_put_byte(gn_handle bm, int32_t buffer_id, int32_t offset,
                                   uint8_t value);
GN_API int32_t gn_chained_get_into(gn_handle bm, int32_t buffer_id, int32_t offset,
                                   int32_t dst_plane_id, int32_t dst_offset,
                                   int32_t len);

/* Checkpoints / undo / redo.  at_checkpoint is the Java
 * currentCheckpointHead == null test that every other decision uses.
 * undo(redoable = 0) discards the undone checkpoint and clears the whole
 * redo stack (BufferMgr.undo :1353-1357), undo(redoable != 0) pushes it
 * onto the redo stack for gn_bmgr_redo.  All three return 0 through *out_ok
 * when the operation is legal but not applicable (nothing to do). */
GN_API int32_t gn_bmgr_at_checkpoint(gn_handle bm, uint8_t *out);
GN_API int32_t gn_bmgr_checkpoint(gn_handle bm, uint8_t *out_ok);
GN_API int32_t gn_bmgr_undo(gn_handle bm, uint8_t redoable, uint8_t *out_ok);
GN_API int32_t gn_bmgr_redo(gn_handle bm, uint8_t *out_ok);
GN_API int32_t gn_bmgr_clear_checkpoints(gn_handle bm);
GN_API int32_t gn_bmgr_set_max_undos(gn_handle bm, int32_t max_undos);

/* Reports maxCheckpoints (max undos + 1), exactly like getMaxUndos(). */
GN_API int32_t gn_bmgr_get_max_undos(gn_handle bm, int32_t *out);
GN_API int32_t gn_bmgr_has_undo(gn_handle bm, uint8_t *out);
GN_API int32_t gn_bmgr_has_redo(gn_handle bm, uint8_t *out);
GN_API int32_t gn_bmgr_get_undo_count(gn_handle bm, int32_t *out);
GN_API int32_t gn_bmgr_get_redo_count(gn_handle bm, int32_t *out);
GN_API int32_t gn_bmgr_get_mod_count(gn_handle bm, int64_t *out);
GN_API int32_t gn_bmgr_is_changed(gn_handle bm, uint8_t *out);
GN_API int32_t gn_bmgr_modified_since_snapshot(gn_handle bm, uint8_t *out);
GN_API int32_t gn_bmgr_reset_modified_since_snapshot(gn_handle bm);

/* Cache statistics: hits/misses since the last reset, the low-water mark,
 * the current cache buffer count and the buffers held by the manager.
 * reset_cache_stats sets low_water = cache_size - 1 (Java
 * resetCacheStatistics). */
GN_API int32_t gn_bmgr_get_cache_stats(gn_handle bm, int64_t *hits, int64_t *misses,
                                       int32_t *low_water, int32_t *cache_size,
                                       int32_t *buffers_on_hand);
GN_API int32_t gn_bmgr_reset_cache_stats(gn_handle bm);

/* getStatusInfo() text, same two-phase negotiation as
 * gn_bfile_get_param_names: buf == NULL or cap < *out_len returns GN_OK
 * with *out_len = bytes needed including the NUL. */
GN_API int32_t gn_bmgr_get_status_info(gn_handle bm, char *buf, uint32_t cap, uint32_t *out_len);

/* Deletes every <temp>/ghidra*.cache the current user can remove; returns
 * GN_OK even when there was nothing to delete. */
GN_API int32_t gn_bmgr_cleanup_old_cache_files(void);

/* 0 when saving is not allowed, which includes the corrupted state (Java
 * canSave returns false instead of throwing there). */
GN_API int32_t gn_bmgr_can_save(gn_handle bm, uint8_t *out);

/* S3: save plane (JavaBufferMgr.doSave / save / saveAs).
 *
 * Both take the *path* of the target buffer file: the host passes the file it
 * obtained from ManagedBufferFile.getSaveFile() (save) or the empty
 * LocalBufferFile handed to saveAs.  The kernel opens/writes/closes that file
 * itself — every allocated buffer of the current generation, then the free
 * chain and the cache-file parameters — and leaves the association /
 * rebaselining step to the host, exactly where Java runs doSetSourceFile
 * (after saveCompleted / setReadOnly).  A zero-length target is created as a
 * fresh buffer file (LocalBufferFile defers the header write).
 *
 * Errors, with the Java message text: "Save not allowed" (save without a
 * source), "Corrupted BufferMgr state", "Attempted save while buffers are
 * locked" / "Attempted saveAs while buffers are locked",
 * "Empty buffer file must be provided" (saveAs target not empty).
 * Monitor cancellation returns GN_E_CANCELLED. */
GN_API int32_t gn_bmgr_save(gn_handle bm, const char *out_path_utf8, const gn_monitor *mon);
GN_API int32_t gn_bmgr_save_as(gn_handle bm, const char *out_path_utf8, const gn_monitor *mon);

/* The ascending free-index list of the current generation, i.e.
 * indexProvider.getFreeIndexes() — what doSave passes to
 * outFile.setFreeIndexes(...).  Same two-phase negotiation as
 * gn_bmgr_get_status_info: out == NULL or cap < *out_len returns GN_OK with
 * *out_len = number of indexes; otherwise the indexes are written and
 * *out_len is set. */
GN_API int32_t gn_bmgr_get_free_indexes(gn_handle bm, int32_t *out, uint32_t cap,
                                        uint32_t *out_len);

/* =====================================================================
 * L1 B1: ChangeMapFile
 *
 * Independent handles own a Bm + ChainedBuffer pair for changemap.gbf.
 * Every entry point is internally serialized by a per-handle mutex. The
 * facade must continue to take its Java lock before entering Rust and never
 * in the reverse order.
 *
 * Handle discipline matches gn_bmgr_*: close/abort leave the slot closed, so
 * later calls report GN_E_CLOSED until dispose releases it. dispose is
 * idempotent. get_mod_data uses two-phase negotiation: out_data == NULL or
 * out_cap smaller than the required size returns GN_OK and writes the required
 * byte count to out_len without touching out_data.
 * ===================================================================== */

/* Write constructor. Creates the map when file_path does not exist; otherwise
 * updates it after validating the old target id and index count. old_version
 * is written only for a new map. */
GN_API int32_t gn_changemap_create_write(uint64_t *out_handle, const char *file_path,
                                         int64_t old_file_id, int64_t old_index_cnt,
                                         int32_t old_version, int64_t new_file_id,
                                         int64_t new_index_cnt);

/* Read-only constructor; validates magic and target id before returning. */
GN_API int32_t gn_changemap_open_read(uint64_t *out_handle, const char *file_path,
                                      int64_t target_file_id, int64_t target_index_cnt);

/* Set the header parameter order supplied by the Java facade. `names` is
 * consecutive NUL-terminated UTF-8 with `count` entries. Call after create/open
 * and before close/save; Rust never derives this order. */
GN_API int32_t gn_changemap_set_param_order(uint64_t handle, const char *names,
                                            uint32_t count);

/* bufferChanged(index, empty): empty != 0 clears the bit, otherwise sets it. */
GN_API int32_t gn_changemap_buffer_changed(uint64_t handle, int64_t index, int32_t empty);

/* getModData(); two-phase output as described above. */
GN_API int32_t gn_changemap_get_mod_data(uint64_t handle, uint8_t *out_data,
                                         int64_t out_cap, int64_t *out_len);

/* isValidFor(targetFile); *out_valid is 0 or 1. */
GN_API int32_t gn_changemap_is_valid_for(uint64_t handle, int64_t target_file_id,
                                         int32_t *out_valid);

/* close through the Java tmp+rename dance. GN_E_CANCELLED is swallowed and
 * reported as GN_OK, matching ChangeMapFile.close(). */
GN_API int32_t gn_changemap_close(uint64_t handle, const gn_monitor *monitor);

/* Abort publication without tmp+rename. */
GN_API int32_t gn_changemap_abort(uint64_t handle);

/* Idempotently release the handle. */
GN_API int32_t gn_changemap_dispose(uint64_t handle);

/* =====================================================================
 * L1 B2: RecoveryFile
 *
 * Recovery snapshots use independent generation handles and one mutex per
 * handle, with the same close/dispose and thread-local error discipline as
 * gn_changemap_*. The Java facade supplies header parameter order explicitly.
 * Rust never derives Hashtable enumeration order.
 *
 * gn_recovery_apply is the only operation taking two handles. Its fixed lock
 * order is recovery handle -> Bm handle; callers must not introduce a reverse
 * acquisition. It validates buffer size, free entries and all mapped source data
 * before publishing, then extends indexes, restores the free list, installs
 * modified buffers in ascending source-id order, checkpoints, and clears the
 * modified-since-snapshot flag. Successful recovery first discards target
 * undo/redo/current-checkpoint history. Cancellation, I/O, bad data or panic
 * leaves the Bm corrupted, drops both handle locks, and disposes the Bm handle;
 * later calls on that handle return GN_E_BAD_HANDLE. Direct Bm diagnostics
 * retain the sticky corruption flag.
 * ===================================================================== */

/* Constructors. create_write starts invalid; close publishes valid only after
 * durable data/header sync. open_write requires a valid snapshot with the same
 * source id. open_read accepts valid or invalid snapshots. */
GN_API int32_t gn_recovery_create_write(uint64_t *out_handle, const char *file_path,
                                        int64_t source_file_id, int32_t index_count,
                                        int32_t buffer_size);
/* Create/truncate an invalid snapshot, sync valid=0, and close without publishing. */
GN_API int32_t gn_recovery_invalidate(const char *file_path, int64_t source_file_id,
                                      int32_t index_count, int32_t buffer_size);
GN_API int32_t gn_recovery_open_write(uint64_t *out_handle, const char *file_path,
                                      int64_t source_file_id);
GN_API int32_t gn_recovery_open_read(uint64_t *out_handle, const char *file_path);

GN_API int32_t gn_recovery_is_valid_for(uint64_t handle, int64_t source_file_id,
                                        int32_t *out_valid);
GN_API int32_t gn_recovery_get_timestamp(uint64_t handle, int64_t *out_timestamp);
GN_API int32_t gn_recovery_get_source_id(uint64_t handle, int64_t *out_source_id);
GN_API int32_t gn_recovery_get_index_count(uint64_t handle, int32_t *out_count);
GN_API int32_t gn_recovery_set_index_count(uint64_t handle, int32_t count);
GN_API int32_t gn_recovery_set_free_index_list(uint64_t handle, const int32_t *indexes,
                                               uint32_t len);

/* Modified source buffers. put_buffer requires data_len == snapshot buffer_size.
 * get_buffer is two-phase: out_data == NULL or out_cap too small returns GN_OK,
 * sets *out_len to the required size and *out_found to 1, and does not touch
 * out_data. An absent source id reports *out_len = 0 and *out_found = 0. */
GN_API int32_t gn_recovery_put_buffer(uint64_t handle, int32_t source_id,
                                      const uint8_t *data, uint32_t data_len);
GN_API int32_t gn_recovery_get_buffer(uint64_t handle, int32_t source_id,
                                      uint8_t *out_data, uint32_t out_cap,
                                      uint32_t *out_len, uint8_t *out_found);
GN_API int32_t gn_recovery_remove_buffer(uint64_t handle, int32_t source_id);

/* Two-phase enumeration: NULL or too-small output returns GN_OK, writes the
 * required *out_count, and leaves output untouched. Buffer indexes use native
 * IntIntHashtable bucket order; free indexes retain stored order. */
GN_API int32_t gn_recovery_get_buffer_indexes(uint64_t handle, int32_t *out_indexes,
                                             uint32_t out_cap, uint32_t *out_count);
GN_API int32_t gn_recovery_get_free_index_list(uint64_t handle, int32_t *out_indexes,
                                              uint32_t out_cap, uint32_t *out_count);

/* User parameters exclude ~RF. internal keys. get_user_params uses the same
 * two-phase packed-NUL output as gn_bfile_get_param_names. get_user_param returns
 * GN_E_NO_SUCH_ELEMENT for an absent name. */
GN_API int32_t gn_recovery_get_user_params(uint64_t handle, char *out_names, uint32_t out_cap,
                                           uint32_t *out_bytes, uint32_t *out_count);
GN_API int32_t gn_recovery_get_user_param(uint64_t handle, const char *name_utf8,
                                          int32_t *out_value);
GN_API int32_t gn_recovery_set_user_param(uint64_t handle, const char *name_utf8,
                                          int32_t value);
GN_API int32_t gn_recovery_clear_user_params(uint64_t handle);

/* All parameter names, including reserved keys, in packed NUL-terminated UTF-8.
 * Two-phase semantics match get_user_params; Java supplies Hashtable enumeration
 * order explicitly rather than relying on this storage order. */
GN_API int32_t gn_recovery_get_parameter_names(uint64_t handle, char *out_names,
                                              uint32_t out_cap, uint32_t *out_bytes,
                                              uint32_t *out_count);
GN_API int32_t gn_recovery_set_parameter_order(uint64_t handle, const char *names,
                                               uint32_t count);

/* Cancellation before close returns GN_E_CANCELLED and leaves the handle open
 * for retry. Once started, durable close is not interrupted. A failed close is
 * retryable on the same handle; success leaves it GN_E_CLOSED until dispose. */
GN_API int32_t gn_recovery_close(uint64_t handle, const gn_monitor *monitor);
/* Additive cancellable close: also polls during map/free-chain serialization. */
GN_API int32_t gn_recovery_close_cancellable(uint64_t handle, const gn_monitor *monitor);
GN_API int32_t gn_recovery_dispose(uint64_t handle); /* idempotent */
GN_API int32_t gn_recovery_apply(uint64_t recovery, gn_handle bm,
                                 const gn_monitor *monitor);

/* Crash recovery for the A/B snapshot pair beside a source buffer file.
 *
 * Probes snapshotA.grf / snapshotB.grf in `directory`, compares their embedded
 * ~RF.Timestamp values (never the file mtime), and applies the newer valid one
 * through the same staging/publication path as gn_recovery_apply. Two valid
 * candidates with equal timestamps are not applied: both pairs (snapshots and
 * change sets) are removed best effort, no pages are published, and the call
 * succeeds with out_slot 2 (Java RecoveryMgr.getRecoveryFile:274-284 and
 * RecoveryMgr.java:99-106). Otherwise the selected snapshot and its change set
 * are kept; the loser pair is removed best effort (a cleanup failure is
 * reported through gn_last_error with GN_OK).
 *
 * When require_change_set is non-zero, changeA.grf / changeB.grf must exist for
 * the selected slot (missing -> GN_E_IO); the change-set content itself is
 * still applied by Java.
 *
 * out_slot: 0 for snapshotA, 1 for snapshotB, 2 when no snapshot was applied
 * (equal timestamps). out_timestamp: the selected snapshot's embedded
 * timestamp, or the tied timestamp when out_slot is 2. Both out pointers are
 * required and are only written on success.
 *
 * Errors: GN_E_ILLEGAL_ARG (NULL out pointer/path), GN_E_BAD_HANDLE (unknown
 * bm), GN_E_ILLEGAL_STATE (an open transaction), GN_E_IO
 * (no valid candidate, or a required change set is missing), GN_E_CANCELLED
 * (cancelled monitor). An apply failure poisons and disposes the Bm handle,
 * exactly like gn_recovery_apply. */
GN_API int32_t gn_recovery_restore(gn_handle bm, const char *directory,
                                   int64_t source_file_id, uint8_t require_change_set,
                                   uint8_t *out_slot, int64_t *out_timestamp,
                                   const gn_monitor *monitor);

/* =====================================================================
 * L1 B3: version file handler (read-only .ver.N.gbf chain)
 *
 * One generation handle per opened chain, one mutex per handle, and the same
 * close/dispose and thread-local error discipline as gn_recovery_*. The
 * handler opens versions orig_ver..target_ver-1 and serves the original buffer
 * file identified by target_file_id.
 *
 * Two-phase outputs: a NULL or too-small buffer writes only the required
 * size/count and copies nothing; the caller retries with a large enough
 * buffer. Every output pointer is mandatory and a NULL one reports
 * GN_E_ILLEGAL_ARG. No Rust-owned allocation ever leaves a call: buffers and
 * strings are caller-allocated and caller-owned, and gn_last_error() stays the
 * only library-owned string. Names are UTF-8.
 *
 * Errors: a missing version file is GN_E_FILE_NOT_FOUND; a bad version range
 * or path count is GN_E_ILLEGAL_ARG before any file is touched; corruption is
 * GN_E_IO carrying the verbatim Java text in gn_last_error(); an index or
 * parameter the chain does not hold is GN_E_NO_SUCH_ELEMENT. After
 * gn_version_handler_close every other call reports GN_E_CLOSED; after
 * gn_version_handler_dispose every other call reports GN_E_BAD_HANDLE.
 * Repeating close or dispose itself always returns GN_OK.
 * ===================================================================== */

/* Open `count` UTF-8 paths in ascending version order for target_file_id.
 * `count` must equal target_ver - orig_ver and target_ver must exceed
 * orig_ver; a NULL array is GN_E_ILLEGAL_ARG. On failure *out_handle is left
 * untouched. */
GN_API int32_t gn_version_handler_open(uint64_t *out_handle, const char *const *paths,
                                       uint32_t count, int64_t target_file_id,
                                       int32_t target_ver, int32_t orig_ver);

/* Original file id / buffer count, both taken from the first version file. */
GN_API int32_t gn_version_handler_get_original_file_id(uint64_t handle, int64_t *out);
GN_API int32_t gn_version_handler_get_original_buffer_count(uint64_t handle, int32_t *out);

/* Two-phase original free-index list in ascending order. */
GN_API int32_t gn_version_handler_get_free_indexes(uint64_t handle, int32_t *buf,
                                                   uint32_t cap, uint32_t *out_len);

/* Two-phase packed NUL-terminated UTF-8 parameter names of the first version
 * file in on-disk storage order, reserved ~VF. keys included. *out_bytes counts
 * the terminating NUL of every name. Java rebuilds Hashtable enumeration order
 * itself; this order is never the product order. */
GN_API int32_t gn_version_handler_get_old_parameter_names(uint64_t handle, char *buf,
                                                          uint32_t cap, uint32_t *out_bytes,
                                                          uint32_t *out_count);

/* Value of a first-version-file parameter; an absent name reports
 * GN_E_NO_SUCH_ELEMENT. */
GN_API int32_t gn_version_handler_get_old_parameter(uint64_t handle, const char *name_utf8,
                                                    int32_t *out);

/* Two-phase original buffer lookup. On GN_OK the metadata is always written:
 * a free or payload-less buffer reports *out_empty = 1, *out_id = -1 and
 * *out_size = 0 while reading no payload; a stored buffer reports
 * *out_empty = 0, its block id and the owning version file's buffer size.
 * data == NULL or cap < *out_size stops after the metadata, so callers retry
 * with at least *out_size bytes. An index the chain never modified reports
 * GN_E_NO_SUCH_ELEMENT and leaves the output parameters untouched. */
GN_API int32_t gn_version_handler_get_old_buffer(uint64_t handle, int32_t index,
                                                 uint8_t *data, uint32_t cap,
                                                 uint32_t *out_size, int32_t *out_id,
                                                 int32_t *out_empty);

/* Two-phase forward modified-buffer bit map of the original buffer file. */
GN_API int32_t gn_version_handler_get_forward_mod_map(uint64_t handle, uint8_t *buf,
                                                      uint32_t cap, uint32_t *out_len);

GN_API int32_t gn_version_handler_close(uint64_t handle);   /* idempotent */
GN_API int32_t gn_version_handler_dispose(uint64_t handle); /* idempotent */

/* =====================================================================
 * L2 M1: memory-block image (mem)
 *
 * Native mirror of the sub-block image of one MemoryBlockDB block.  Java
 * pushes the ordered run of sub-blocks down when the block opens and after
 * every structural change, and gn_mem_get_into resolves (block, offset, len)
 * into (chain, chain_offset, len) segments straight out of it, so the Java
 * read path never walks the sub-block table again.
 *
 * ABI v1.1 (gn_abi_version() == 0x00010001) widened this entry from 24 to 32
 * bytes: `chain_base` was appended, and the old uint8_t `kind` plus its three
 * hand-written pad bytes became a uint32_t `kind` — the same offset 0, but
 * now without a padding field, so `chain_id` still starts at 4.  Every field
 * below sits at its natural offset (0/4/8/16/24); the struct is 32 bytes with
 * an 8-byte alignment, and an array whose address is not 8-byte aligned is
 * GN_E_ILLEGAL_ARG rather than a shifted read.  `byte_len` stays int64_t: a
 * single sub-block may exceed 4 GiB, and narrowing it here would truncate the
 * span.  Callers built against 1.0 must refuse 1.1 (and the reverse) instead
 * of reading a 24-byte entry as a 32-byte one.
 *
 * `kind` is the persisted MemoryMapDBAdapterV3.V3_SUB_TYPE_COL value, not an
 * ABI-local enum: 0 = BitMapped, 1 = ByteMapped, 2 = Buffer,
 * 3 = Uninitialized, 4 = FileBytes.  Any other value is GN_E_ILLEGAL_ARG.
 *
 * `chain_base` is where the sub-block's window starts inside the chain it
 * names: 0 for Buffer and Uninitialized, the fileBytesOffset for a FileBytes
 * segment (a range that spans layers arrives as one segment per layer and
 * each segment restarts at its own offset), and the mapped block's own offset
 * for the mapped kinds.  A read is resolved as
 * chain_offset = chain_base + (offset - block_offset), so Java slices a layer
 * boundary at push time and the kernel never needs to know layers exist.
 *
 * Error codes are a namespace of their own (they collide by value with the
 * generic table above and must be translated per entry point):
 *   -1 invalid manager handle, -2 illegal argument (bad count/pointer pair,
 *   unknown kind, layout the image rejects, or an unattached block id),
 *   -12 the request is not served by this path (a mapped sub-block, or a
 *   segment deeper than a 32-bit ChainedBuffer offset can reach), -13 this
 *   manager cannot serve it right now (closed, or a chain the image names is
 *   not openable).  -1, -2 and -12 never touch the destination; -13 may leave
 *   a written prefix, so a caller must treat the buffer as undefined for it.
 * ===================================================================== */

/* Sub-block kinds: the persisted Java values (V3_SUB_TYPE_*), not a new
 * numbering — the image crosses the boundary exactly as the database stores
 * it. */
#ifndef GN_MEM_KIND_BIT_MAPPED
#define GN_MEM_KIND_BIT_MAPPED    0   /* mapped bytes; never served by mem */
#endif
#ifndef GN_MEM_KIND_BYTE_MAPPED
#define GN_MEM_KIND_BYTE_MAPPED   1   /* mapped bytes; never served by mem */
#endif
#ifndef GN_MEM_KIND_BUFFER
#define GN_MEM_KIND_BUFFER        2   /* bytes live in chain `chain_id` */
#endif
#ifndef GN_MEM_KIND_UNINITIALIZED
#define GN_MEM_KIND_UNINITIALIZED 3   /* reads as zero; names no chain */
#endif
#ifndef GN_MEM_KIND_FILE_BYTES
#define GN_MEM_KIND_FILE_BYTES    4   /* bytes live in the layer chain at
                                       * `chain_base` (originalBuffers[layer]) */
#endif
/* T1 LS-1 C2d (DA187 D-1, append-only): two wire-only kinds, never persisted
 * to V3_SUB_TYPE_COL, that tile a block whose sub-block names no chain window
 * the kernel may serve directly.  Neither changes any struct or export above.
 * GN_MEM_KIND_UNROUTED: the shell could name no window; the kernel refuses it
 * (-12) and never projects it into the initialized set.
 * GN_MEM_KIND_FILE_BYTES_LIVE: a FileBytes segment whose layer has been
 * written (`isShadowSparse(layer) == false`).  The GnMemSub fields mean
 * exactly what they mean for kind 4 — `chain_id` is the layer's ORIGINAL
 * chain, `chain_base` the offset inside that layer — but the bytes are
 * answered from the layer's LAYERED chain located through the
 * `gn_mem_set_file_bytes_chains` record keyed by that original chain; writes
 * go to the layered chain with the original as prefill source.  With no
 * record for the layer the kernel refuses (-12, read and write) instead of
 * serving the original bytes. */
#ifndef GN_MEM_KIND_UNROUTED
#define GN_MEM_KIND_UNROUTED      5
#endif
#ifndef GN_MEM_KIND_FILE_BYTES_LIVE
#define GN_MEM_KIND_FILE_BYTES_LIVE 6
#endif

/* One sub-block.  Size 32, alignment 8, fields at 0/4/8/16/24 — mirrored by
 * Rust's #[repr(C)] GnMemSub and by db.NativeMemoryView.SubSpec. */
typedef struct gn_mem_sub {
  uint32_t kind;         /* GN_MEM_KIND_*; out of range = GN_E_ILLEGAL_ARG */
  int32_t  chain_id;     /* chain holding the bytes; unused by kinds 0/1/3 */
  int64_t  byte_len;     /* extent inside the block; must be > 0 */
  uint64_t block_offset; /* start inside the block; 0-based, gap-free, in order */
  uint64_t chain_base;   /* window start inside the chain; see above */
} gn_mem_sub;

/* Attach the image of one block.  `subs` points at `count` entries; count == 0
 * is a legal zero-length block and ignores `subs`, count < 0 or above the
 * implementation's limit is -2.  The image is copied: the array may be freed
 * as soon as the call returns.  Re-attaching an id replaces its image; the
 * block's own chain references are taken here (one per distinct chain id) and
 * given back by gn_mem_detach. */
GN_API int32_t gn_mem_attach(gn_handle bm, int32_t block_id,
                             const gn_mem_sub *subs, int32_t count);

/* Rebuild the image after a structural change (split, join, convert,
 * initialize): same contract as gn_mem_attach, whose whole image it replaces. */
GN_API int32_t gn_mem_reload(gn_handle bm, int32_t block_id,
                             const gn_mem_sub *subs, int32_t count);

/* Drop the image of one block.  Idempotent: detaching an id that was never
 * attached succeeds. */
GN_API int32_t gn_mem_detach(gn_handle bm, int32_t block_id);

/* Read `len` bytes at `offset` of the block into `out`.
 *
 * Returns the number of bytes served, which is the block's tail when the
 * request overruns the end (same clamp as MemoryBlockDB), 0 when the offset is
 * at or past the end, and a negative code otherwise.  `out` must be 8-byte
 * aligned when len > 0.  Since ABI v1.1 FileBytes segments are served from
 * their layer's chain at `chain_base`; mapped segments are refused with -12. */
GN_API int64_t gn_mem_get_into(gn_handle bm, int32_t block_id, int64_t offset,
                               uint8_t *out, int64_t len);
/* Write a block-relative range from `src`, returning the number of bytes
 * stored (>= 0) or a negative code. The mirror of gn_mem_get_into: one call
 * resolves the sub-block spans and writes each one into its own chain, so a
 * FileBytes segment is written at its chain_base + offset.
 *
 * A range that runs past the block end stores the tail that fits and returns
 * that count. Uninitialized and mapped spans are refused (-12) for the reasons
 * the read path gives: giving a block storage is a structural change the shell
 * owns. -13 means the chain could not be opened or written right now.
 *
 * `src` must be NULL with len == 0, or point at len readable bytes; no
 * alignment is required. */
GN_API int64_t gn_mem_put_into(gn_handle bm, int32_t block_id, int64_t offset,
                                const uint8_t *src, int64_t len);

/* Bytes this manager handle has served out of FileBytes segments: the
 * Java-side coverage assertion compares it with its own path.  Cumulative; an
 * unknown handle reads as 0. */
GN_API uint64_t gn_mem_file_bytes_hits(gn_handle bm);

/* LS-2 code-M3-6 initialized-address projection (DA123 route C). Java pushes
 * per-block address facts and per-span opaque long-key ranges (computed by
 * its single AddressMapDB implementation); the kernel stores, sorts and
 * compares them and serves the Buffer/FileBytes spans as key-sorted
 * segments. The kernel never derives a key: there is deliberately no
 * gn_mem_key_* export. Return codes are the gn_mem_* namespace (0 ok,
 * -1 invalid handle, -2 illegal argument). */
typedef struct GnMemSpanKey {
    int64_t key_lo;
    int64_t key_hi;
} GnMemSpanKey;

typedef struct GnMemInitSeg {
    int64_t key_lo;
    int64_t key_hi;
    int64_t off_lo;
    int64_t off_hi;
    uint32_t space_id;
    uint8_t perm;
    uint8_t _pad[3];
    int32_t block_id;
} GnMemInitSeg;

GN_API int32_t gn_mem_set_block_addr(gn_handle bm, int32_t block_id,
                                     uint32_t space_id, int64_t base_offset,
                                     uint32_t perm);
GN_API int32_t gn_mem_set_span_keys(gn_handle bm, int32_t block_id,
                                    const GnMemSpanKey *keys, uint32_t count);
GN_API int32_t gn_mem_initialized_generation(gn_handle bm, uint64_t *out_gen);
/* Writes up to cap segments (NULL out exactly when cap == 0, the count-only
 * form) and always reports the total in out_total and the written count in
 * out_written. */
GN_API int32_t gn_mem_initialized_iter(gn_handle bm, GnMemInitSeg *out,
                                       uint32_t cap, uint32_t *out_total,
                                       uint32_t *out_written);

/* =====================================================================
 * L1 table: long-key primary table over a native buffer manager
 *
 * Frozen ABI of docs/programdb/design/l1-table-dbrecord-design.md §7. A table
 * handle is bound to the gn_bmgr handle passed to gn_table_open for its whole
 * lifetime; the table never closes or disposes that manager. Record bodies are
 * opaque bytes: this layer neither encodes nor decodes DBRecord fields, and an
 * iterator page entry is exactly [key:i64be][bodyLen:i32be][body] (§6.5/§7.4).
 *
 * Ownership: every buffer is caller-allocated and caller-owned. No Rust heap
 * allocation leaves an export; gn_last_error() stays the only library-owned
 * string. All out-pointers are required (NULL -> GN_E_ILLEGAL_ARG) except the
 * data buffers documented as optional probes below.
 *
 * Lifecycle: close is idempotent and also closes every cursor of the table;
 * afterwards table calls report GN_E_CLOSED. dispose releases the handle
 * (idempotent, unknown handles included); afterwards calls report
 * GN_E_BAD_HANDLE, as they do for a stale generation.
 *
 * Errors: GN_E_ILLEGAL_ARG for a NULL out-pointer, a negative capacity, an
 * unsupported key type (only LONG_TYPE 3) or field type, or a malformed schema
 * encoding; GN_E_BUFFER_TOO_SMALL with the exact required size and no partial
 * write when a body or the first page entry does not fit. A cancelled monitor
 * reports GN_E_CANCELLED. A build without a table engine (production default)
 * answers GN_E_ILLEGAL_STATE with the message "native table engine not linked"
 * from every export that gets past argument validation - an invalid argument
 * still reports GN_E_ILLEGAL_ARG first - so the in-memory test engine can never
 * stand in for L1 persistence.
 *
 * G5 (A09, DA175): the schema_version passed here is informational only - the
 * engine records it at open and never compares it with the master record. Once
 * a table is bound to its master record (gn_table_bind_master), the record's
 * stored schema version (column 1) is reported by gn_table_schema_version
 * (read-only); comparing it with the adapter's version and deciding about an
 * upgrade (`OpenMode.UPGRADE`) stays with the adapter/shell, exactly as Java's
 * adapters do. The record is never rewritten by the kernel.
 * ===================================================================== */

typedef struct gn_table_statistics {
    int32_t buffer_count;
    int32_t size;
    int32_t interior_node_count;
    int32_t record_node_count;
    int32_t chained_buffer_count;
} gn_table_statistics;

GN_API int32_t gn_table_open(gn_handle bmgr, int32_t root_buffer_id,
                             uint8_t key_type, int32_t schema_version,
                             const uint8_t *field_types, int32_t field_types_len,
                             gn_handle *out_table);

GN_API int32_t gn_table_close(gn_handle table);
GN_API int32_t gn_table_dispose(gn_handle table);

/* ---- L1' prototype sessions (ghidra.db.nativeSession.enabled) ------------
 * A session caches the table-to-engine binding so hot-path calls skip the
 * handle-registry lookup. Open it over a live table handle and close it
 * exactly once, before gn_table_close/gn_table_dispose. Every gn_session_*
 * export has the same arguments, results and errors as its gn_table_*
 * counterpart. Cursors are ordinary handles continued by the
 * gn_table_iter_next_page / gn_table_read_window exports. */
GN_API int32_t gn_session_open(gn_handle table, gn_handle *out_session);
GN_API int32_t gn_session_close(gn_handle session);
GN_API int32_t gn_session_get(gn_handle session, int64_t key,
                              uint8_t *out_body, int32_t out_cap,
                              int32_t *out_len, uint8_t *out_found);
GN_API int32_t gn_session_put(gn_handle session, int64_t key,
                              const uint8_t *body, int32_t body_len,
                              int32_t *out_root_buffer_id, uint8_t *out_inserted);
GN_API int32_t gn_session_put_observed(gn_handle session, int64_t key,
                                       const uint8_t *body, int32_t body_len,
                                       gn_old_record_fn observer, void *ctx,
                                       int32_t *out_root_buffer_id,
                                       uint8_t *out_inserted);
GN_API int32_t gn_session_has(gn_handle session, int64_t key, uint8_t *out_found);
GN_API int32_t gn_session_delete(gn_handle session, int64_t key,
                                 int32_t *out_root_buffer_id, uint8_t *out_deleted);
GN_API int32_t gn_session_iter_open(gn_handle session,
                                    int64_t min_key, int64_t max_key,
                                    int64_t start_key, uint8_t start_inclusive,
                                    uint8_t direction,
                                    uint8_t *out_page, int32_t out_page_cap,
                                    int32_t *out_bytes, int32_t *out_count,
                                    uint8_t *out_has_more, gn_handle *out_cursor);
GN_API int32_t gn_session_read_at(gn_handle session,
                                  int64_t min_key, int64_t max_key,
                                  int64_t start_key, uint8_t start_inclusive,
                                  uint8_t direction, int32_t max_records,
                                  uint8_t *out_page, int32_t out_page_cap,
                                  int32_t *out_bytes, int32_t *out_count,
                                  uint8_t *out_has_more, gn_handle *out_cursor);

/* ---- L1' prototype record views (ghidra.db.nativeRecordView.enabled) ------
 * One descent locates the record and returns its location inside the already
 * loaded page image; no body is copied and no page is assembled.
 *
 * gn_session_lookup_view: direction 0 = forward (first key >= start, or > start
 * when start_inclusive = 0), 1 = reverse (last key <= start, or < start). On
 * success *out_found = 1 and *out_view is a non-zero token, *out_offset and
 * *out_length locate the body inside the image, *out_key is the record key.
 * *out_found = 0 means the range is empty. GN_E_ILLEGAL_STATE means the record
 * exists but its bytes are not in a page image (an indirect variable record, or
 * a read without the image store); the caller keeps the copying read.
 *
 * gn_session_view: returns the borrowed address of the body. The address is
 * valid only until gn_session_view_release, or until any write, undo/redo
 * invalidation or close on the session; the caller must not read it afterwards.
 * A stale or unknown token reports GN_E_ILLEGAL_STATE.
 *
 * Invalidation is enforced, not conventional: every view records the engine
 * epoch it was created at and gn_session_view compares it on each access, so a
 * write, gn_session_invalidate_views or close makes the token unusable.
 * gn_session_view_release is idempotent; releasing a stale token succeeds. */
GN_API int32_t gn_session_lookup_view(gn_handle session, int64_t start_key,
                                      uint8_t start_inclusive, uint8_t direction,
                                      gn_handle *out_view, uint64_t *out_offset,
                                      uint64_t *out_length, int64_t *out_key,
                                      uint8_t *out_found);
GN_API int32_t gn_session_view(gn_handle session, gn_handle view,
                               uint64_t *out_address, uint64_t *out_length,
                               int64_t *out_key);
GN_API int32_t gn_session_view_release(gn_handle session, gn_handle view);
GN_API int32_t gn_session_invalidate_views(gn_handle session);

/* Missing key: GN_OK, *out_found = 0, *out_len = 0. Found but out_cap is too
 * small: GN_E_BUFFER_TOO_SMALL with the exact *out_len and no partial write.
 * A NULL out_body probes the length (behaves as out_cap == 0). */
GN_API int32_t gn_table_get(gn_handle table, int64_t key,
                            uint8_t *out_body, int32_t out_cap,
                            int32_t *out_len, uint8_t *out_found);

GN_API int32_t gn_table_put(gn_handle table, int64_t key,
                            const uint8_t *body, int32_t body_len,
                            int32_t *out_root_buffer_id, uint8_t *out_inserted);

/* Called from inside gn_table_put_observed while the target leaf is located,
 * before the record is replaced or inserted. `body` is NULL for an insert;
 * otherwise it points at the replaced body for `body_len` bytes. A non-zero
 * return aborts the put with that status and leaves the tree unchanged. */
typedef int32_t (*gn_old_record_fn)(void *ctx, int64_t key,
                                    const uint8_t *body, int32_t body_len);

GN_API int32_t gn_table_put_observed(gn_handle table, int64_t key,
                                     const uint8_t *body, int32_t body_len,
                                     gn_old_record_fn observer, void *ctx,
                                     int32_t *out_root_buffer_id,
                                     uint8_t *out_inserted);

GN_API int32_t gn_table_has(gn_handle table, int64_t key, uint8_t *out_found);
/* Mutations this table has seen through the kernel (>= 0), or a negative code.
 * The Java reader compares it with Table.modCount before serving a cached page:
 * a kernel write the Java counter never saw must invalidate that page. Counts a
 * failed write too, because the engine already treats one as "may have touched
 * a page" - over-invalidating is safe, missing an invalidation is not. */
GN_API int32_t gn_table_mod_count(gn_handle table, int64_t *out_count);

GN_API int32_t gn_table_delete(gn_handle table, int64_t key,
                               int32_t *out_root_buffer_id, uint8_t *out_deleted);

/* LS-3 T2 Phase 3 probe (DA132): insert/delete on a variable-string
 * field-key table (0x34/0x84) whose root is a single leaf. `key` is the
 * full stored encoding ([len][value][primaryKey]); splits, updates and
 * chained bodies refuse until the engine batch lands. */
GN_API int32_t gn_table_put_fieldkey(gn_handle table, const uint8_t *key,
                                     int32_t key_len, const uint8_t *body,
                                     int32_t body_len,
                                     int32_t *out_root_buffer_id,
                                     uint8_t *out_inserted);
GN_API int32_t gn_table_delete_fieldkey(gn_handle table, const uint8_t *key,
                                        int32_t key_len,
                                        int32_t *out_root_buffer_id,
                                        uint8_t *out_deleted);

/* direction: 0 = forward, 1 = reverse; anything else is GN_E_ILLEGAL_ARG.
 * start_inclusive must be 0 or 1. min_key/max_key are inclusive (i64::MIN/MAX
 * for unbounded); start_key is the anchor of the first page, and
 * start_inclusive = 0 starts strictly beyond it, which is what before/after
 * cursors need. Every later page — in either direction — resumes strictly
 * beyond the key the cursor returned last, so switching direction continues
 * from the neighbouring entry instead of repeating that key. A page which
 * stops on a full capacity returns GN_OK with the entries that fit and
 * *out_has_more = 1; when not even the first entry fits the cursor is still
 * reported (with GN_E_BUFFER_TOO_SMALL), so the caller can retry in place. */
GN_API int32_t gn_table_iter_open(gn_handle table,
                                  int64_t min_key, int64_t max_key,
                                  int64_t start_key, uint8_t start_inclusive,
                                  uint8_t direction,
                                  uint8_t *out_page, int32_t out_page_cap,
                                  int32_t *out_bytes, int32_t *out_count,
                                  uint8_t *out_has_more, gn_handle *out_cursor);

/* A page that stops because the next entry does not fit is not an error: it
 * returns GN_OK with the entries that fit and *out_has_more = 1, and the next
 * call resumes at the entry that did not fit. GN_E_BUFFER_TOO_SMALL (with
 * *out_bytes required, *out_count = 0, *out_has_more = 1, nothing written and
 * no position change) is reported only when not even the first entry fits;
 * retrying the same direction then returns that same entry. No entry is ever
 * truncated. out_page == NULL with out_page_cap == 0 is a probe: it answers
 * GN_OK with *out_count = 0 and *out_has_more = 0 when no entry remains, and
 * GN_E_BUFFER_TOO_SMALL with the required size of the next entry otherwise. */
GN_API int32_t gn_table_iter_next_page(gn_handle cursor, uint8_t direction,
                                       uint8_t *out_page, int32_t out_page_cap,
                                       int32_t *out_bytes, int32_t *out_count,
                                       uint8_t *out_has_more);

GN_API int32_t gn_table_iter_close(gn_handle cursor);

/* G2/A10 cursor generations. gn_table_generation is the table's current view
 * generation, the same counter gn_table_mod_count reports: one number, one
 * meaning, so the shell's cache bookkeeping and this check cannot drift.
 * gn_table_iter_generation is the generation a cursor (record or raw-key)
 * anchored on when it opened, and gn_table_iter_is_stale reports (in *out_stale)
 * whether the table moved since then. Stale is a report, not a failure: the
 * cursor still steps and the caller re-anchors it by its last key, which is how
 * Java behaves (Table.java:2775-2824); the engine never injects a
 * concurrent-modification error. */
GN_API int32_t gn_table_generation(gn_handle table, int64_t *out_generation);
GN_API int32_t gn_table_iter_generation(gn_handle cursor, int64_t *out_generation);
GN_API int32_t gn_table_iter_is_stale(gn_handle cursor, uint8_t *out_stale);

/* P5 positioned read. Same page envelope and direction rules as
 * gn_table_iter_open. max_records >= 1 bounds the page by record count as well
 * as by the byte capacity. max_records == 1 is a one-shot read: no cursor is
 * created and *out_cursor stays 0. A larger max_records returns a cursor which
 * gn_table_read_window continues; that call resumes strictly beyond the last
 * returned key. GN_E_BUFFER_TOO_SMALL (nothing written, no position change)
 * reports the required bytes; for max_records > 1 the cursor is closed, so the
 * caller retries the whole open. */
GN_API int32_t gn_table_read_at(gn_handle table,
                                int64_t min_key, int64_t max_key,
                                int64_t start_key, uint8_t start_inclusive,
                                uint8_t direction, int32_t max_records,
                                uint8_t *out_page, int32_t out_page_cap,
                                int32_t *out_bytes, int32_t *out_count,
                                uint8_t *out_has_more, gn_handle *out_cursor);

GN_API int32_t gn_table_read_window(gn_handle cursor, uint8_t direction,
                                    int32_t max_records,
                                    uint8_t *out_page, int32_t out_page_cap,
                                    int32_t *out_bytes, int32_t *out_count,
                                    uint8_t *out_has_more);

/* Five-field statistics of this table (db.TableStatistics). */
GN_API int32_t gn_table_get_statistics(gn_handle table,
                                       gn_table_statistics *out_stats);

/* Structural self-check: cancellation is GN_E_CANCELLED and writes no verdict;
 * a failed check is GN_OK with *out_consistent = 0, matching Java
 * Table.isConsistent(). */
GN_API int32_t gn_table_is_consistent(gn_handle table, const gn_monitor *monitor,
                                      uint8_t *out_consistent);

/* --- UC-C1 address map. DA89: family 0x01, handles are
 * (0x01<<56)|(slot<<32)|gen; any other family, stale generation or closed slot
 * is GN_E_BAD_HANDLE (-100). Generic error codes only: GN_E_ILLEGAL_ARG (-4),
 * GN_E_ILLEGAL_STATE (-7), GN_E_BUFFER_TOO_SMALL (-9), GN_E_BAD_HANDLE (-100),
 * GN_E_INTERNAL (-101). No upcalls. --- */
GN_API int32_t gn_addr_map_open(const uint8_t *snapshot, uint32_t snapshot_len,
                                gn_handle *out_handle);

GN_API int32_t gn_addr_map_reload(gn_handle handle,
                                  const uint8_t *snapshot, uint32_t snapshot_len);

/* Relative encoding (AddressMapDB.getKey). INDEX_OP is 0 create, 1 match,
 * 2 match-or-next, 3 match-or-previous; *out_status is 0 ok, 1 need-create,
 * 2 invalid address, 3 illegal address class. */
GN_API int32_t gn_addr_map_encode(gn_handle handle,
                                  int32_t space_rank, int32_t space_type,
                                  int64_t offset, uint32_t desc_flags,
                                  int64_t namespace_id, int32_t index_op,
                                  int64_t *out_key, int32_t *out_status);

/* Absolute encoding (AddressMapDB.getAbsoluteEncoding). */
GN_API int32_t gn_addr_map_encode_absolute(gn_handle handle,
                                           int32_t space_rank, int32_t space_type,
                                           int64_t offset, uint32_t desc_flags,
                                           int64_t namespace_id, int32_t index_op,
                                           int64_t *out_key, int32_t *out_status);

/* Decode one key. KIND is the address type tag; KIND 0 (old encoding) must be
 * finished by AddressFactory.oldGetAddressFromLong. FLAGS: bit 0 truncated
 * (stack), bit 1 ext-from. */
GN_API int32_t gn_addr_map_decode(gn_handle handle, int64_t key,
                                  int64_t *out_offset, int32_t *out_kind,
                                  int32_t *out_base_index, int64_t *out_namespace,
                                  uint32_t *out_flags);

/* Key ranges of one address range. out_pairs is [min0,max0,...]; pair_cap is the
 * number of int64 slots. A NULL out_pairs is a probe (GN_OK, only *out_count);
 * a non-NULL buffer smaller than needed is GN_E_BUFFER_TOO_SMALL (-9) and still
 * writes the required count. No partial writes on success. */
GN_API int32_t gn_addr_map_key_range(gn_handle handle,
                                     int32_t start_rank, int32_t start_type,
                                     int64_t start_offset, uint32_t start_flags,
                                     int64_t start_namespace,
                                     int32_t end_rank, int32_t end_type,
                                     int64_t end_offset, uint32_t end_flags,
                                     int64_t end_namespace, uint8_t absolute,
                                     int64_t *out_pairs, uint32_t pair_cap,
                                     uint32_t *out_count);

GN_API int32_t gn_addr_map_close(gn_handle handle);
GN_API int32_t gn_addr_map_dispose(gn_handle handle);
GN_API int32_t gn_addr_map_live_count(uint32_t *out_count);

/* =====================================================================
 * LS-2 code-M1 read projections (ghidra.db.nativeCode.enabled)
 *
 * Appended only; no existing symbol changes. The five ProgramDB code tables
 * are read through the ordinary gn_table_* handles; bodies are decoded in Rust
 * from the same flat DBRecord.write byte string as DBRecordCodec, so Java never
 * builds a DBRecord for a projection read. All integers in the record body are
 * big-endian. Point/boundary calls copy one record; cursor calls stream it.
 *
 * Missing key: GN_OK with found = 0 (and every blob len = -1). A null
 * STRING/BINARY blob reports off = 0 and len = -1. A malformed body is
 * GN_E_IO (-1), gn_last_error() = "code <table> key <key>: malformed body
 * (<field>)". Bad arguments are GN_E_ILLEGAL_ARG (-4); a bad table or cursor
 * handle (including a stale generation or the wrong family) is
 * GN_E_BAD_HANDLE (-100). An unlinked table engine answers GN_E_ILLEGAL_STATE
 * (-7) with "native table engine not linked".
 *
 * Two-phase byte buffers: when the caller's buffer is too small the call
 * writes only *out_required (never a partial record) and returns
 * GN_E_BUFFER_TOO_SMALL (-9) with *out_used = 0. Cursor behavior on -9 is
 * per-shape: point-style iterators (comment/proto/context) hold the entry
 * and do not advance, retrying with the required size returns the same
 * record with *out_has_more = 1; page-style iterators (inst/data) instead
 * truncate the page by count (a partial page is returned and the cursor
 * has advanced past those records), so the caller must size its buffer
 * for the counts it requested.
 * ===================================================================== */

typedef struct gn_code_inst {
  int64_t key;      /* record key (address key) */
  int32_t proto_id; /* Prototypes table key; 0 when flags indicate no proto */
  uint8_t flags;
  uint8_t found;    /* 1 = record present */
  uint8_t pad[2];
} gn_code_inst;

typedef struct gn_code_data {
  int64_t key;
  int64_t datatype_id;
  uint8_t found; /* 1 = record present */
  uint8_t pad[7];
} gn_code_data;

/* Each comment string is a (off, len) slice of the caller's byte buffer, in
 * this order: eol, pre, post, plate, repeatable. len = -1 means the string was
 * null in the record. */
typedef struct gn_code_comment {
  int64_t key;
  int32_t found;
  int32_t eol_off;
  int32_t eol_len;
  int32_t pre_off;
  int32_t pre_len;
  int32_t post_off;
  int32_t post_len;
  int32_t plate_off;
  int32_t plate_len;
  int32_t repeat_off;
  int32_t repeat_len;
} gn_code_comment;

typedef struct gn_code_proto {
  int64_t proto_id;
  int64_t address;
  int32_t bytes_off; /* mask/bytes slice of the caller's byte buffer */
  int32_t bytes_len; /* -1 = null */
  uint8_t in_delay_slot;
  uint8_t found;
  uint8_t pad[4];
} gn_code_proto;

typedef struct gn_code_context {
  int64_t key;
  int32_t off;
  int32_t len; /* -1 = null */
  int32_t found;
} gn_code_context;

/* ---- point reads and positioned boundary reads -------------------------- */
GN_API int32_t gn_code_inst_get(gn_handle table, int64_t key,
                                gn_code_inst *out);
/* direction: 0 = forward (first key >= start), 1 = reverse (last key <= start);
 * start_inclusive = 0 starts strictly beyond start. min_key/max_key are
 * inclusive. Nothing in range: GN_OK with out->found = 0. */
GN_API int32_t gn_code_inst_boundary(gn_handle table, int64_t min_key,
                                     int64_t max_key, int64_t start_key,
                                     uint8_t start_inclusive, uint8_t direction,
                                     gn_code_inst *out);

GN_API int32_t gn_code_data_get(gn_handle table, int64_t key,
                                gn_code_data *out);
GN_API int32_t gn_code_data_boundary(gn_handle table, int64_t min_key,
                                     int64_t max_key, int64_t start_key,
                                     uint8_t start_inclusive, uint8_t direction,
                                     gn_code_data *out);

GN_API int32_t gn_code_comment_get(gn_handle table, int64_t key,
                                   gn_code_comment *out, uint8_t *out_bytes,
                                   int32_t out_bytes_cap, int32_t *out_used,
                                   int32_t *out_required);

GN_API int32_t gn_code_proto_get(gn_handle table, int64_t key,
                                 gn_code_proto *out, uint8_t *out_bytes,
                                 int32_t out_bytes_cap, int32_t *out_used,
                                 int32_t *out_required);

GN_API int32_t gn_code_context_get(gn_handle table, int64_t key,
                                   gn_code_context *out, uint8_t *out_bytes,
                                   int32_t out_bytes_cap, int32_t *out_used,
                                   int32_t *out_required);

/* ---- multi-range cursors (family 0x03) ----------------------------------
 * ranges is range_count pairs [min0,max0, min1,max1, ...] of inclusive keys,
 * consumed in ascending order; an empty pair (min > max) is skipped. Ranges
 * must be ascending and non-overlapping (the key-range plans produced by
 * AddressMap are disjoint); an overlapping range visits its keys again. Each
 * cursor visits every key of every range in ascending order. Cursor handles are
 * (0x03<<56)|(slot<<32)|gen; a table handle passed where a cursor is expected
 * is GN_E_BAD_HANDLE. */
GN_API int32_t gn_code_inst_iter_open(gn_handle table, const int64_t *ranges,
                                      int32_t range_count,
                                      gn_handle *out_cursor);
GN_API int32_t gn_code_data_iter_open(gn_handle table, const int64_t *ranges,
                                      int32_t range_count,
                                      gn_handle *out_cursor);
GN_API int32_t gn_code_comment_iter_open(gn_handle table,
                                         const int64_t *ranges,
                                         int32_t range_count,
                                         gn_handle *out_cursor);
GN_API int32_t gn_code_proto_iter_open(gn_handle table, const int64_t *ranges,
                                       int32_t range_count,
                                       gn_handle *out_cursor);
GN_API int32_t gn_code_context_iter_open(gn_handle table,
                                         const int64_t *ranges,
                                         int32_t range_count,
                                         gn_handle *out_cursor);

GN_API int32_t gn_code_inst_iter_close(gn_handle cursor);
GN_API int32_t gn_code_data_iter_close(gn_handle cursor);
GN_API int32_t gn_code_comment_iter_close(gn_handle cursor);
GN_API int32_t gn_code_proto_iter_close(gn_handle cursor);
GN_API int32_t gn_code_context_iter_close(gn_handle cursor);

/* Raw page for any code cursor: [key:i64be][bodyLen:i32be][body] repeated.
 * On entry *out_count is the maximum record count and must be positive; on
 * success it is the number of entries written. *out_bytes is the byte count.
 * out == NULL with out_cap == 0 is still GN_E_ILLEGAL_ARG here (use the typed
 * *_iter_next exports for a probe). */
GN_API int32_t gn_code_cursor_page(gn_handle cursor, uint8_t *out,
                                   int32_t out_cap, int32_t *out_bytes,
                                   int32_t *out_count, uint8_t *out_has_more);
GN_API int32_t gn_code_cursor_close(gn_handle cursor);

/* Typed single-record steps. *out_count is the maximum record count on entry
 * and the actual count (0 at end of stream) on success; *out_has_more reports
 * whether another record remains. The *_iter_next exports with byte buffers
 * are two-phase exactly like the point reads above. */
GN_API int32_t gn_code_inst_iter_next(gn_handle cursor, gn_code_inst *out,
                                      int32_t out_cap, int32_t *out_count,
                                      uint8_t *out_has_more);
GN_API int32_t gn_code_data_iter_next(gn_handle cursor, gn_code_data *out,
                                      int32_t out_cap, int32_t *out_count,
                                      uint8_t *out_has_more);
GN_API int32_t gn_code_comment_iter_next(gn_handle cursor,
                                         gn_code_comment *out, int32_t out_cap,
                                         uint8_t *out_bytes,
                                         int32_t out_bytes_cap,
                                         int32_t *out_count, int32_t *out_used,
                                         int32_t *out_required,
                                         uint8_t *out_has_more);
GN_API int32_t gn_code_proto_iter_next(gn_handle cursor, gn_code_proto *out,
                                       int32_t out_cap, uint8_t *out_bytes,
                                       int32_t out_bytes_cap, int32_t *out_count,
                                       int32_t *out_used, int32_t *out_required,
                                       uint8_t *out_has_more);
GN_API int32_t gn_code_context_iter_next(gn_handle cursor,
                                         gn_code_context *out, int32_t out_cap,
                                         uint8_t *out_bytes,
                                         int32_t out_bytes_cap,
                                         int32_t *out_count, int32_t *out_used,
                                         int32_t *out_required,
                                         uint8_t *out_has_more);

/* LS-2 code-M3: row-body codec. The body layout is owned by the kernel; Java
 * only carries field values. Encode writes the same bytes as
 * `DBRecord.write` (big-endian; STRING/BINARY = i32 len (-1 null) | bytes).
 * Comment slices are (offset, len) pairs inside the body; len == -1 is null. */
typedef struct gn_code_comment_fields {
    int32_t eol_off, eol_len;
    int32_t pre_off, pre_len;
    int32_t post_off, post_len;
    int32_t plate_off, plate_len;
    int32_t repeat_off, repeat_len;
} gn_code_comment_fields;

GN_API int32_t gn_code_inst_encode(int32_t proto_id, uint8_t flags,
                                   uint8_t *out, int32_t out_cap, int32_t *out_used);
GN_API int32_t gn_code_data_encode(int64_t datatype_id,
                                   uint8_t *out, int32_t out_cap, int32_t *out_used);
GN_API int32_t gn_code_comment_encode(const uint8_t *eol, int32_t eol_len,
                                      const uint8_t *pre, int32_t pre_len,
                                      const uint8_t *post, int32_t post_len,
                                      const uint8_t *plate, int32_t plate_len,
                                      const uint8_t *repeatable, int32_t repeatable_len,
                                      uint8_t *out, int32_t out_cap, int32_t *out_used);
GN_API int32_t gn_code_inst_decode(const uint8_t *body, int32_t body_len,
                                   int32_t *out_proto_id, uint8_t *out_flags);
GN_API int32_t gn_code_data_decode(const uint8_t *body, int32_t body_len,
                                   int64_t *out_datatype_id);
GN_API int32_t gn_code_comment_decode(const uint8_t *body, int32_t body_len,
                                      gn_code_comment_fields *out);

/* LS-2 code-M3-4: the same row-body contract for `Prototypes`
 * (BINARY | LONG | BOOLEAN) and `ContextTable` (STRING). Offsets are relative
 * to the body start; len == -1 means a null column. */
typedef struct gn_code_proto_fields {
    int32_t bytes_off, bytes_len;
    int64_t address;
    uint8_t in_delay_slot;
    uint8_t pad[7];
} gn_code_proto_fields;

typedef struct gn_code_context_fields {
    int32_t off, len;
    int32_t pad;
} gn_code_context_fields;

GN_API int32_t gn_code_proto_encode(const uint8_t *bytes, int32_t bytes_len,
                                    int64_t address, uint8_t in_delay_slot,
                                    uint8_t *out, int32_t out_cap, int32_t *out_used);
GN_API int32_t gn_code_proto_decode(const uint8_t *body, int32_t body_len,
                                    gn_code_proto_fields *out);
GN_API int32_t gn_code_context_encode(const uint8_t *text, int32_t text_len,
                                      uint8_t *out, int32_t out_cap, int32_t *out_used);
GN_API int32_t gn_code_context_decode(const uint8_t *body, int32_t body_len,
                                      gn_code_context_fields *out);

/* LS-2b M2: the same row-body contract for `Comment History`
 * (LONG | BYTE | INT | INT | STRING | STRING | LONG). The String Data slice
 * distinguishes null (-1) from empty (0) because a deletion diff must not
 * collapse into an empty replacement. Offsets are relative to the body
 * start; len == -1 means a null column. Struct layout is natural-alignment
 * (48 B): address@0, comment_type@8, pos1@12, pos2@16, data pair@20/24,
 * user pair@28/32, date@40. */
typedef struct gn_code_history_fields {
    int64_t address;
    uint8_t comment_type;
    uint8_t pad[3];
    int32_t pos1, pos2;
    int32_t data_off, data_len;
    int32_t user_off, user_len;
    int64_t date;
} gn_code_history_fields;

GN_API int32_t gn_code_history_encode(int64_t address, uint8_t comment_type,
                                      int32_t pos1, int32_t pos2,
                                      const uint8_t *data, int32_t data_len,
                                      const uint8_t *user, int32_t user_len,
                                      int64_t date,
                                      uint8_t *out, int32_t out_cap,
                                      int32_t *out_used);
GN_API int32_t gn_code_history_decode(const uint8_t *body, int32_t body_len,
                                      gn_code_history_fields *out);

/* LS-5a M2 (DA163, first leg): the same row-body contract for the three
 * DataType spine tables — ParentChild (LONG | LONG), Categories
 * (STRING | LONG) and Archive IDs (STRING | STRING | BYTE | LONG |
 * BOOLEAN). Offsets are relative to the body start; len == -1 means a
 * null column. Struct layouts are natural-alignment: gn_dt_category_fields
 * is 16 B (name pair@0/4, parent@8); gn_dt_archive_fields is 40 B
 * (domain pair@0/4, name pair@8/12, type@16, pad[7], last_sync@24,
 * dirty@32, pad[7]) — pinned by the Rust-side dt_fields_layout_is_pinned
 * test. */
typedef struct gn_dt_category_fields {
    int32_t name_off, name_len;
    int64_t parent;
} gn_dt_category_fields;

typedef struct gn_dt_archive_fields {
    int32_t domain_off, domain_len;
    int32_t name_off, name_len;
    uint8_t type_b;
    uint8_t pad0[7];
    int64_t last_sync;
    uint8_t dirty;
    uint8_t pad1[7];
} gn_dt_archive_fields;

GN_API int32_t gn_dt_parent_encode(int64_t parent, int64_t child,
                                   uint8_t *out, int32_t out_cap,
                                   int32_t *out_used);
GN_API int32_t gn_dt_parent_decode(const uint8_t *body, int32_t body_len,
                                   int64_t *out_parent, int64_t *out_child);
GN_API int32_t gn_dt_category_encode(const uint8_t *name, int32_t name_len,
                                     int64_t parent,
                                     uint8_t *out, int32_t out_cap,
                                     int32_t *out_used);
GN_API int32_t gn_dt_category_decode(const uint8_t *body, int32_t body_len,
                                     gn_dt_category_fields *out);
GN_API int32_t gn_dt_archive_encode(const uint8_t *domain, int32_t domain_len,
                                    const uint8_t *name, int32_t name_len,
                                    uint8_t type_b, int64_t last_sync,
                                    uint8_t dirty,
                                    uint8_t *out, int32_t out_cap,
                                    int32_t *out_used);
GN_API int32_t gn_dt_archive_decode(const uint8_t *body, int32_t body_len,
                                    gn_dt_archive_fields *out);

/* LS-5a M2 (DA164, second leg): the remaining spine tables — Composite
 * (13 columns: STRING | STRING | BOOLEAN | LONG | INT | INT | INT | LONG |
 * LONG | LONG | LONG | INT | INT) and Component (7 columns: LONG | INT |
 * LONG | STRING | STRING | INT | INT). Offsets are relative to the body
 * start; len == -1 means a null column. Struct layouts are
 * natural-alignment: gn_dt_composite_fields is 88 B (name pair@0/4,
 * comment pair@8/12, is_union@16, pad0[7], category_id@24, length@32,
 * alignment@36, num_components@40, pad1[4], source_archive_id@48,
 * source_data_type_id@56, source_sync_time@64, last_change_time@72,
 * pack@80, min_align@84) and gn_dt_component_fields is 48 B (parent@0,
 * offset@8, pad0[4], data_type_id@16, field_name pair@24/28, comment pair
 * @32/36, component_size@40, ordinal@44) — pinned by the Rust-side
 * dt_composite_fields_layout_is_pinned and
 * dt_component_fields_layout_is_pinned tests. */
typedef struct gn_dt_composite_fields {
    int32_t name_off, name_len;
    int32_t comment_off, comment_len;
    uint8_t is_union;
    uint8_t pad0[7];
    int64_t category_id;
    int32_t length, alignment, num_components;
    uint8_t pad1[4];
    int64_t source_archive_id;
    int64_t source_data_type_id;
    int64_t source_sync_time;
    int64_t last_change_time;
    int32_t pack, min_align;
} gn_dt_composite_fields;

typedef struct gn_dt_component_fields {
    int64_t parent;
    int32_t offset;
    uint8_t pad0[4];
    int64_t data_type_id;
    int32_t field_name_off, field_name_len;
    int32_t comment_off, comment_len;
    int32_t component_size, ordinal;
} gn_dt_component_fields;

GN_API int32_t gn_dt_composite_encode(const uint8_t *name, int32_t name_len,
                                      const uint8_t *comment,
                                      int32_t comment_len,
                                      uint8_t is_union, int64_t category_id,
                                      int32_t length, int32_t alignment,
                                      int32_t num_components,
                                      int64_t source_archive_id,
                                      int64_t source_data_type_id,
                                      int64_t source_sync_time,
                                      int64_t last_change_time,
                                      int32_t pack, int32_t min_align,
                                      uint8_t *out, int32_t out_cap,
                                      int32_t *out_used);
GN_API int32_t gn_dt_composite_decode(const uint8_t *body, int32_t body_len,
                                      gn_dt_composite_fields *out);
GN_API int32_t gn_dt_component_encode(int64_t parent, int32_t offset,
                                      int64_t data_type_id,
                                      const uint8_t *field_name,
                                      int32_t field_name_len,
                                      const uint8_t *comment,
                                      int32_t comment_len,
                                      int32_t component_size,
                                      int32_t ordinal,
                                      uint8_t *out, int32_t out_cap,
                                      int32_t *out_used);
GN_API int32_t gn_dt_component_decode(const uint8_t *body, int32_t body_len,
                                      gn_dt_component_fields *out);

/* LS-5b M2 (DA169 proposed): leaf data-type row codecs for the Typedefs,
 * Pointers, Arrays, Enumeration Data Types, Enumeration Data Type Values
 * and Built-in datatypes tables. Same conventions as the spine block
 * above: byte arrays are UTF-8 (-1 = null, empty pointer = empty), a
 * too-small out reports GN_E_BUFFER_TOO_SMALL, *out_used receives the
 * body length. Bodies are big-endian; string columns carry a signed
 * i32 byte-length prefix (-1 = null). Struct layouts are
 * natural-alignment, pinned by Rust-side dt_leaf_*_fields_layout_is_pinned
 * tests: typedef 64 B (data_type_id@0, flags@8, pad[2]@10, name pair@12/16,
 * category_id@24, source_archive_id@32, universal_data_type_id@40,
 * source_sync_time@48, last_change_time@56); pointer 24 B
 * (data_type_id@0, category_id@8, length@16, pad[7]); array 32 B
 * (data_type_id@0, dimension@8, length@12, pad[8]@16, category_id@24);
 * enum 64 B (name pair@0/4, comment pair@8/12, category_id@16, size@24,
 * pad[7]@25, source_archive_id@32, source_data_type_id@40,
 * source_sync_time@48, last_change_time@56); enum value 40 B
 * (name pair@0/4, value@8, enum_id@16, comment pair@24/28, pad[8]);
 * builtin 24 B (name pair@0/4, class_name pair@8/12, category_id@16). */
typedef struct gn_dt_leaf_typedef_fields {
    int64_t data_type_id;
    int16_t flags;
    uint8_t pad0[2];
    int32_t name_off, name_len;
    int64_t category_id;
    int64_t source_archive_id;
    int64_t universal_data_type_id;
    int64_t source_sync_time;
    int64_t last_change_time;
} gn_dt_leaf_typedef_fields;

typedef struct gn_dt_leaf_pointer_fields {
    int64_t data_type_id;
    int64_t category_id;
    uint8_t length;
    uint8_t pad0[7];
} gn_dt_leaf_pointer_fields;

typedef struct gn_dt_leaf_array_fields {
    int64_t data_type_id;
    int32_t dimension;
    int32_t length;
    uint8_t pad0[8];
    int64_t category_id;
} gn_dt_leaf_array_fields;

typedef struct gn_dt_leaf_enum_fields {
    int32_t name_off, name_len;
    int32_t comment_off, comment_len;
    int64_t category_id;
    uint8_t size;
    uint8_t pad0[7];
    int64_t source_archive_id;
    int64_t source_data_type_id;
    int64_t source_sync_time;
    int64_t last_change_time;
} gn_dt_leaf_enum_fields;

typedef struct gn_dt_leaf_enum_value_fields {
    int32_t name_off, name_len;
    int64_t value;
    int64_t enum_id;
    int32_t comment_off, comment_len;
    uint8_t pad0[8];
} gn_dt_leaf_enum_value_fields;

typedef struct gn_dt_leaf_builtin_fields {
    int32_t name_off, name_len;
    int32_t class_name_off, class_name_len;
    int64_t category_id;
} gn_dt_leaf_builtin_fields;

GN_API int32_t gn_dt_leaf_typedef_encode(int64_t data_type_id, int16_t flags,
                                         const uint8_t *name, int32_t name_len,
                                         int64_t category_id,
                                         int64_t source_archive_id,
                                         int64_t universal_data_type_id,
                                         int64_t source_sync_time,
                                         int64_t last_change_time,
                                         uint8_t *out, int32_t out_cap,
                                         int32_t *out_used);
GN_API int32_t gn_dt_leaf_typedef_decode(const uint8_t *body, int32_t body_len,
                                         gn_dt_leaf_typedef_fields *out);
GN_API int32_t gn_dt_leaf_pointer_encode(int64_t data_type_id,
                                         int64_t category_id, uint8_t length,
                                         uint8_t *out, int32_t out_cap,
                                         int32_t *out_used);
GN_API int32_t gn_dt_leaf_pointer_decode(const uint8_t *body, int32_t body_len,
                                         gn_dt_leaf_pointer_fields *out);
GN_API int32_t gn_dt_leaf_array_encode(int64_t data_type_id, int32_t dimension,
                                       int32_t length, int64_t category_id,
                                       uint8_t *out, int32_t out_cap,
                                       int32_t *out_used);
GN_API int32_t gn_dt_leaf_array_decode(const uint8_t *body, int32_t body_len,
                                       gn_dt_leaf_array_fields *out);
GN_API int32_t gn_dt_leaf_enum_encode(const uint8_t *name, int32_t name_len,
                                      const uint8_t *comment,
                                      int32_t comment_len, int64_t category_id,
                                      uint8_t size, int64_t source_archive_id,
                                      int64_t source_data_type_id,
                                      int64_t source_sync_time,
                                      int64_t last_change_time,
                                      uint8_t *out, int32_t out_cap,
                                      int32_t *out_used);
GN_API int32_t gn_dt_leaf_enum_decode(const uint8_t *body, int32_t body_len,
                                      gn_dt_leaf_enum_fields *out);
GN_API int32_t gn_dt_leaf_enum_value_encode(const uint8_t *name,
                                            int32_t name_len, int64_t value,
                                            int64_t enum_id,
                                            const uint8_t *comment,
                                            int32_t comment_len,
                                            uint8_t *out, int32_t out_cap,
                                            int32_t *out_used);
GN_API int32_t gn_dt_leaf_enum_value_decode(const uint8_t *body,
                                            int32_t body_len,
                                            gn_dt_leaf_enum_value_fields *out);
GN_API int32_t gn_dt_leaf_builtin_encode(const uint8_t *name, int32_t name_len,
                                         const uint8_t *class_name,
                                         int32_t class_name_len,
                                         int64_t category_id,
                                         uint8_t *out, int32_t out_cap,
                                         int32_t *out_used);
GN_API int32_t gn_dt_leaf_builtin_decode(const uint8_t *body, int32_t body_len,
                                         gn_dt_leaf_builtin_fields *out);

/* LS-2 code-M3-6 (DA126): stateless merged start rows over the Instructions
 * and Data tables plus the initialized projection of bm (0 = no memory
 * stream). Rows are key-sorted with kind ranks 0=instruction, 1=data,
 * 2=memory breaking key ties; resume names the last emitted (key, rank)
 * pair (rank 255 = scan start). expected_gen pins the projection
 * snapshot (UINT64_MAX skips the check; a mismatch is an error, never a
 * torn merge). */
typedef struct GnCodeUnitRow {
    int64_t key;
    int64_t ref_id;
    uint8_t kind;
    uint8_t flags;
    uint8_t _pad[6];
} GnCodeUnitRow;

GN_API int32_t gn_code_unit_merge_page(gn_handle inst_table, gn_handle data_table,
                                       gn_handle bm, int64_t lo, int64_t hi,
                                       int64_t resume_key, uint8_t resume_rank,
                                       uint64_t expected_gen, GnCodeUnitRow *out,
                                       int32_t cap, int32_t *out_count,
                                       uint8_t *out_has_more,
                                       int64_t *out_resume_key,
                                       uint8_t *out_resume_rank);

/* LS-4 M1 (2026-12-09): reading an index backing table through the kernel.
 *
 * An index table's key is an `IndexField` - the indexed value followed by the
 * primary key - so it is not an `int64_t`. Every long-key entry point above reads
 * one 8-byte key per entry, so they reject those rows with GN_E_ILLEGAL_ARG;
 * these two exports hand the node's own bytes back instead.
 *
 * `gn_table_raw_iter_open` takes a table opened with `gn_table_open(..., key_type
 * = 0x30 | indexed type, ...)`, that is a foreign key type, and returns a cursor
 * that closes through `gn_table_iter_close`. */
GN_API int32_t gn_table_raw_iter_open(gn_handle table, gn_handle *out_cursor);

/* Next page: repeated `[keyLen:uint32][key][bodyLen:int32][body]`, all big-endian,
 * keys and bodies exactly as the node holds them. `direction` must match the
 * cursor's opening direction (0 after `gn_table_raw_iter_open`, 1 after
 * `gn_table_raw_iter_open_reverse`, the `direction` argument of
 * `gn_table_raw_iter_open_range`); a mismatch answers GN_E_ILLEGAL_ARG rather than
 * silently serving rows the caller did not ask for. `page_cap` is a byte budget and
 * an entry is never split; when even one entry does not fit nothing is written,
 * `*out_bytes` reports that entry's size and the call answers GN_E_BUFFER_TOO_SMALL,
 * so a retry with a larger page sees the same entry. */
/*
 * Open a descending raw-key iterator: the backward twin of
 * `gn_table_raw_iter_open`. The scan starts at the last leaf and runs to the first,
 * so a descending index stream needs no buffering. `gn_table_raw_iter_next_page`
 * serves both directions and the handle closes through `gn_table_iter_close`.
 */
GN_API int32_t gn_table_raw_iter_open_reverse(gn_handle table, gn_handle *out_cursor);
/*
 * Open an iterator over a raw-key range. `min_flags`/`max_flags`: 0 = no bound on
 * that side, 1 = inclusive, 2 = exclusive; `direction`: 0 = ascending, 1 = descending.
 * Bounds compare the node's key bytes as unsigned bytes, the order the Java BTree
 * search uses for `Field.getBinaryData()`. A range no key satisfies opens an iterator
 * whose first page is empty. The handle closes through `gn_table_iter_close`.
 */
GN_API int32_t gn_table_raw_iter_open_range(gn_handle table, const uint8_t *min,
                                            int32_t min_len, uint8_t min_flags,
                                            const uint8_t *max, int32_t max_len,
                                            uint8_t max_flags, uint8_t direction,
                                            gn_handle *out_cursor);
GN_API int32_t gn_table_raw_iter_next_page(gn_handle cursor, uint8_t direction,
                                          void *out_page, int32_t page_cap,
                                          int32_t *out_entries, int32_t *out_bytes);

/* LS-4 前置缺口 ③ (2026-12-09): three exports shipped in `ffi_table.rs` but never
 * declared here. Declarations only - no ABI, no behaviour change.
 *
 *   gn_table_first_key_in_range  ffi_table.rs:1381  smallest key in [min,max]
 *   gn_table_last_key_in_range   ffi_table.rs:1420  largest key in [min,max]
 *   gn_table_iter_open_anchored  ffi_table.rs:1468  iteration starting at an anchor
 *
 * `*out_found` is 0 when the range holds no record; the table is never modified. */
GN_API int32_t gn_table_first_key_in_range(gn_handle table,
                                           int64_t min_key, int64_t max_key,
                                           int64_t *out_key, uint8_t *out_found);
GN_API int32_t gn_table_last_key_in_range(gn_handle table,
                                          int64_t min_key, int64_t max_key,
                                          int64_t *out_key, uint8_t *out_found);
GN_API int32_t gn_table_iter_open_anchored(gn_handle table,
                                           int64_t min_key, int64_t max_key,
                                           int64_t anchor, uint8_t anchor_inclusive,
                                           uint8_t *out_page, int32_t out_page_cap,
                                           int32_t *out_bytes, int32_t *out_count,
                                           uint8_t *out_has_more, uint8_t *out_has_prev,
                                           int32_t *out_anchor_index,
                                           gn_handle *out_cursor);

/* LS-4 前置缺口 ③ (2026-12-09): the same audit found nine more exports that live
 * in `ffi_bmgr.rs` / `ffi_chained.rs` but were never declared. Declarations only
 * - no ABI, no behaviour change. Signatures are copied from the Rust definitions
 * (line numbers as of this commit); the shell reaches them through JBridge. */
GN_API int32_t gn_bmgr_get_shared_handles(gn_handle bm, int32_t *out_count);
GN_API int32_t gn_bmgr_create_buffer_view(gn_handle bm, int32_t *out_id,
                                          uint8_t **out_ptr, int32_t *out_len);
GN_API int32_t gn_bmgr_pin_buffer(gn_handle bm, int32_t id, uint8_t **out_ptr,
                                  int32_t *out_len, uint8_t *out_empty);
GN_API int32_t gn_bmgr_unpin_buffer(gn_handle bm, int32_t id, uint8_t copied,
                                    const gn_buf *input, uint8_t dirty,
                                    uint8_t empty);
GN_API int32_t gn_chained_append(gn_handle bm, int32_t buffer_id, int32_t src_id);
GN_API int32_t gn_chained_set_size(gn_handle bm, int32_t buffer_id,
                                   int32_t new_size, int32_t preserve_data);
GN_API int32_t gn_chained_split(gn_handle bm, int32_t buffer_id, int32_t offset,
                                int32_t *out_id);
GN_API int32_t gn_chained_shape(gn_handle bm, int32_t buffer_id, int32_t *out_six);
GN_API int32_t gn_chained_tables(gn_handle bm, int32_t buffer_id, int32_t *dst,
                                 int32_t cap, int32_t *out_len);
/* Link canary (`lib.rs`): `*out_echo = seed ^ 0x5A5A`; NULL out_echo is an
 * illegal argument. Declared late only because nothing but the smoke test calls it. */
GN_API int32_t gn_native_ping(int32_t seed, int32_t *out_echo);

/* LS-4 缺口② (2026-12-09): the row count as a cache-invalidation signal.
 *
 * `gn_table_statistics` cannot carry it: `record_node_count` counts leaves, so a
 * row added inside an existing leaf changes no field. Java's
 * `getBaseAddresses(forceRead = false)` compares `Table.getRecordCount()`, which
 * counts rows. Append-only: the struct above and its export are untouched; this is
 * a new type and a new symbol, so an old caller keeps its old layout.
 *
 * Layout: five `int32_t` counters, then `int64_t record_count` at offset 24 (the
 * 8-byte alignment is part of the ABI). The count is a full traversal of the
 * leaves - the tree stores no row counter - and reflects committed state at the
 * moment of the call, which is what makes it usable as an invalidation signal. */
typedef struct gn_table_shape {
    int32_t buffer_count;
    int32_t size;
    int32_t interior_node_count;
    int32_t record_node_count;
    int32_t chained_buffer_count;
    int64_t record_count; /* rows reachable from the root; 0 for an empty table */
} gn_table_shape;

GN_API int32_t gn_table_get_shape(gn_handle table, gn_table_shape *out_shape);

/* G1 (2026-12-14): the per-table record-key allocator.
 *
 * Java keeps one high-water mark per table - "the max key ever used" - in
 * `Table.maximumKey` and persists it as master-record column 7 (`MaxKey`). This
 * block hands that state to the engine: `gn_table_bind_master` loads the column,
 * a successful put raises it and rewrites the column, and `gn_table_key_state` /
 * `gn_table_alloc_key` read it.
 *
 * Append-only: no struct layout and no existing export changes; this is one new
 * type and three new symbols, so an old caller keeps its old ABI.
 *
 * Semantics, all Java-faithful:
 *  - `gn_table_alloc_key` is a *peek*: `Table.getKey()` returns
 *    `maximumKey + 1` (0 when the mark is `INT64_MIN`) and reserves nothing, so
 *    two calls return the same key. The mark rises only when a put stores a
 *    greater key, insert or replace alike.
 *  - A delete never lowers the mark; Java `deleteAll` resets it to `INT64_MIN`,
 *    but this ABI has no deleteAll export, so there is no reset entry yet.
 *  - Long-key tables only. A field-key table has no numeric key space here - its
 *    keys are composed from column values by the shell - so both readers report
 *    `GN_E_ILLEGAL_ARG` instead of inventing a second allocator.
 *  - An unbound table has no persisted mark: `gn_table_key_state` reports
 *    `(INT64_MIN, 0)` and puts persist nothing. A missing master record, a
 *    negative `master_root`, or a record body without the nine master columns is
 *    `GN_E_ILLEGAL_ARG`; rebinding reloads the column. A version difference is
 *    NOT a bind error (DA175): the stored schema version (column 1) is exposed
 *    read-only by `gn_table_schema_version` and the adapter decides about
 *    upgrading.
 *
 * The persisted column is rewritten in place - same master key, same record
 * length - through the engine's ordinary long-key write path, so `.gbf` layout
 * and journal accounting are unchanged.
 *
 * Layout: two `int64_t` marks, `max_key` first (`next_key` at offset 8). */
typedef struct gn_key_state {
    int64_t max_key;  /* last key ever stored; INT64_MIN when none was */
    int64_t next_key; /* max_key + 1, or 0 when max_key is INT64_MIN */
} gn_key_state;

GN_API int32_t gn_table_key_state(gn_handle table, gn_key_state *out_state);
GN_API int32_t gn_table_alloc_key(gn_handle table, int64_t *out_key);
GN_API int32_t gn_table_bind_master(gn_handle table, int32_t master_root,
                                    int64_t table_num);

/* G2/A04 engine-owned transaction boundary.
 *
 * `bm` is a gn_bmgr handle and plays the Java `DBHandle` role for the manager it
 * already addresses. begin/commit/abort are reentrant exactly as Java's
 * `DomainObjectDBTransaction` is: the outermost begin records the manager's
 * write count, every nested begin only deepens the count, and commit/abort act
 * on the checkpoint plane only when the depth returns to zero. An empty commit
 * takes no checkpoint (Java `DBHandle.endTransaction` skips `bufferMgr.checkpoint()`
 * when `modCount == transactionModCount`). commit/abort with no open transaction
 * return `GN_E_ILLEGAL_STATE`.
 *
 * *out_committed / *out_undone report whether the call actually moved the
 * checkpoint plane: 0 for a nested begin/commit/abort or a commit that saved
 * nothing, 1 when the outermost commit took a checkpoint or the outermost abort
 * ran `undo(false)`.
 *
 * is_changed mirrors Java `DBHandle.isChanged`: the cached manager change state
 * really is refreshed after a commit or an abort, so a whole transaction can be
 * observed as "no change" again when it rolled back to the checkpoint it began
 * on. can_undo answers `!tx_open && !has_undo()` without a separate call. */
GN_API int32_t gn_txn_begin(gn_handle bm, int64_t *out_depth);
GN_API int32_t gn_txn_commit(gn_handle bm, uint8_t *out_committed);
GN_API int32_t gn_txn_abort(gn_handle bm, uint8_t *out_undone);
GN_API int32_t gn_txn_depth(gn_handle bm, int64_t *out_depth);
GN_API int32_t gn_txn_is_active(gn_handle bm, uint8_t *out_active);
GN_API int32_t gn_txn_is_changed(gn_handle bm, uint8_t *out_changed);
GN_API int32_t gn_txn_can_undo(gn_handle bm, uint8_t *out_can);

/* G6/A13+A12 record-event queue.
 *
 * Append-only: no existing declaration or struct above changes. The queue hangs
 * off the `gn_handle bm` (a gn_bmgr handle) - the same handle the G2
 * transaction exports use - so one manager's events are readable through the
 * handle that produced them, across every table handle bound to that manager.
 * It mirrors what the Java side reports through `TraceSink.event(String,
 * String, long, int)` (`TraceSink.java:77-109`): one entry per getKey / put /
 * delete / transaction boundary, in the order the writes really happened.
 *
 * Ordering guarantee: `seq` is assigned at the production point (engine write
 * path, not the FFI edge), strictly monotonic per manager, and is never
 * renumbered or reordered by a later call. `gn_event_clear` empties the queue
 * without resetting the counter, so two reads are always ordered. Nothing here
 * batches, merges or drops an event because of transaction boundaries: a batch
 * suppression is a visibility fact (`visible`), not a missing row.
 *
 * Production points (G6 §2): key allocation (`Table.getKey`, `Table.java:862`),
 * row put (`Table.java:1319`), row delete (`Table.java:1487`), field-key put
 * (`Table.java:871`) and field-key delete (a Rust self-evidence extension - the
 * Java non-`LongField` branch traces nothing, `Table.java:1670-1685`), plus the
 * outer transaction boundaries (`TraceSink.java:121-131`). The manager's own
 * master high-water rewrite and the internal seed writes produce no event.
 *
 * Suppression: while events are disabled, new events are still enqueued and
 * still numbered, marked `visible = 0`. Re-enabling (`0 -> 1`) appends one
 * `GN_EV_RESTORED` with `visible = 1` and replays nothing
 * (`DomainObjectAdapter.java:334-340`); suppressed events stay in the queue and
 * are readable from the full view. `gn_event_suppressed_count` reports the
 * cumulative number of suppressed events - it is not cleared by
 * `gn_event_clear`.
 *
 * The queue never drops an event (DA175, Q1): it grows on demand for the
 * lifetime of the handle, so every produced event can be polled in order. It
 * lives only in memory for the lifetime of the handle; `.gbf` layout, journal
 * accounting and `GN_ABI_VERSION` are unchanged.
 *
 * Errors: an unknown manager handle is `GN_E_BAD_HANDLE`, a disposed one
 * `GN_E_CLOSED`, a null out pointer or a negative capacity `GN_E_ILLEGAL_ARG`.
 * A capacity smaller than the queue is not an error: `gn_event_poll` writes
 * `min(cap, count)` events and reports how many it wrote.
 *
 * Layout: `seq` at 0, `type` at 8, `len` at 12, `table_num` at 16, `key` at 24,
 * `txn` at 32, `depth` at 40, `visible` at 44, `reserved` at 45 (48 bytes,
 * align 8). */

/* `key` sentinel for an event with no single row key: `TraceSink.NO_KEY`
 * (`TraceSink.java:50`). */
#define GN_EVENT_NO_KEY INT64_MIN

typedef enum gn_event_type {
    GN_EV_GET_KEY = 1,        /* Table.getKey: the key about to be handed out */
    GN_EV_PUT = 2,            /* row put; `len` is the body length written */
    GN_EV_DELETE = 3,         /* row delete; `key` is the deleted key */
    GN_EV_PUT_FIELDKEY = 4,   /* field-key put (no numeric key: NO_KEY) */
    GN_EV_DELETE_FIELDKEY = 5,/* field-key delete; Rust extension, not in Java */
    GN_EV_TXN_BEGIN = 6,      /* outer transaction opened (depth 0 -> 1) */
    GN_EV_TXN_END = 7,        /* outer transaction committed (depth -> 0) */
    GN_EV_ROLLBACK = 8,       /* outer transaction aborted (depth -> 0) */
    GN_EV_RESTORED = 9,       /* events re-enabled after a suppressed batch */
    GN_EV_REBUILD = 10,       /* reserved: no rebuild export yet, never emitted */
    /* U7 (A14/A15, design
     * docs/programdb/design/t1-ls1-u7-events-bytes-changed-design.md §4.1):
     * append-only values 11..17 in `ProgramEvent.java:26-32` order. 1..10 keep
     * their values and meanings; new values are only ever appended. */
    GN_EV_MEM_BLOCK_ADDED = 11,   /* block added (no U7 producer; see U6) */
    GN_EV_MEM_BLOCK_REMOVED = 12, /* block removed; detail.addr1..2 = first/last */
    GN_EV_MEM_BLOCK_CHANGED = 13, /* block changed; `len` is 0, detail.addr1 = start */
    GN_EV_MEM_BLOCK_MOVED = 14,   /* reserved: a move reports GN_EV_MEM_BLOCKS_JOINED */
    GN_EV_MEM_BLOCK_SPLIT = 15,   /* split; detail ids = original/fresh block */
    GN_EV_MEM_BLOCKS_JOINED = 16, /* join or move; detail ids = absorbed/merged block */
    GN_EV_MEM_BYTES_CHANGED = 17  /* bytes written; `len` = bytes actually stored */
} gn_event_type;

typedef struct gn_event {
    int64_t seq;         /* per-manager monotonic serial; clear does not reset */
    int32_t type;        /* one of gn_event_type */
    int32_t len;         /* payload bytes; 0 when not applicable */
    int64_t table_num;   /* master record key as the table identity; 0 = manager */
    int64_t key;         /* row key, or GN_EVENT_NO_KEY */
    int64_t txn;         /* transaction number, the TraceSink.txn analogue */
    int32_t depth;       /* G2 transaction depth when the event was produced */
    uint8_t visible;     /* 1 = the events_enabled gate was open, 0 = suppressed */
    uint8_t reserved[3]; /* padding; always zero */
} gn_event;

/* Number of queued events. `visible_only` != 0 counts only the events the
 * events_enabled gate passed (`visible = 1`). */
GN_API int32_t gn_event_count(gn_handle bm, int32_t *out_count,
                              uint8_t visible_only);

/* Read up to `cap` queued events in production order (oldest first) and remove
 * exactly the ones written. `*out_written` reports how many were copied; a
 * capacity below the queue length is truncated, not an error. `dst` may be NULL
 * only when `cap == 0`, and then nothing is removed. */
GN_API int32_t gn_event_poll(gn_handle bm, gn_event *dst, int32_t cap,
                             int32_t *out_written, uint8_t visible_only);

/* Drop every queued event; `seq` keeps counting. The suppressed counter is
 * cumulative and survives a clear. */
GN_API int32_t gn_event_clear(gn_handle bm);

/* events_enabled gate. false -> true appends one GN_EV_RESTORED with
 * `visible = 1`; true -> false changes no queued entry; repeating a set is a
 * no-op (a second false does not append another RESTORED). */
GN_API int32_t gn_events_set_enabled(gn_handle bm, uint8_t enabled);
GN_API int32_t gn_events_enabled(gn_handle bm, uint8_t *out_enabled);

/* Cumulative number of events that were enqueued while the gate was closed. */
GN_API int32_t gn_event_suppressed_count(gn_handle bm, int64_t *out_count);

/* G5/A09 (DA175): read-only schema version of the bound master record.
 *
 * gn_table_bind_master loads the record's column 1 (`db/TableRecord.java:29`)
 * and keeps it; this export reports that stored value and nothing else. The
 * kernel does not compare it with the schema_version passed to gn_table_open
 * and never rewrites the record: comparing and deciding about an upgrade
 * (`OpenMode.UPGRADE`, `data/CompositeDBAdapterV1.java:58-68`) stays with the
 * adapter/shell, which may report GN_E_SCHEMA_VERSION itself.
 *
 * A table that has not been bound to a master record reports
 * GN_E_ILLEGAL_STATE; a NULL out pointer is GN_E_ILLEGAL_ARG. Append-only
 * addition (DA175): no existing declaration or struct changes. */
GN_API int32_t gn_table_schema_version(gn_handle table, int32_t *out_version);

/* ------------------------------------------------------------------ *
 * T1 LS-1 U1 (A02): append-only V3 memory-block row codec.
 *
 * ABI minor 2 (0x00010002) adds only the declarations below. Existing
 * declarations and structs above are unchanged. Java checks the ABI major
 * only, so the minor bump is safe.
 *
 * Errors introduced here (no existing code is reused or renumbered):
 *   GN_MEM_BAD_ROW     -14  malformed row body / persisted kind / length
 *   GN_MEM_BAD_SUB_KEY -15  reserved for a future sub-block key rule
 * Existing codes still apply: GN_OK 0, GN_E_ILLEGAL_ARG -4,
 * GN_E_BUFFER_TOO_SMALL -9, GN_MEM_ILLEGAL_ARG -2.
 *
 * `GnMemBlockRowV3` mirrors the seven V3 `Memory Blocks` columns; a NULL
 * string pointer or length < 0 encodes SQL NULL as BE4 -1. The body is
 * [BE4 len + UTF-8 bytes] x 3, flags u8, start/length BE8, segment BE4.
 * `GnMemSubRowV3` / `GnMemSubBlockSpec` mirror the six V3
 * `Sub Memory Blocks` columns; the fixed 37-byte body is parent BE8, type
 * u8, length/offset/data2 BE8, data1 BE4 (including the FILE_BYTES layered
 * ID, which Java reads back through a wider `getLongValue`).
 * ------------------------------------------------------------------ */

typedef struct gn_mem_block_row_v3 {
    const uint8_t *name;
    int32_t name_len;
    const uint8_t *comments;
    int32_t comments_len;
    const uint8_t *source;
    int32_t source_len;
    uint8_t flags;
    int64_t start_addr;
    int64_t length;
    int32_t segment;
} gn_mem_block_row_v3;

typedef struct gn_mem_sub_row_v3 {
    int64_t parent_id;
    uint8_t kind;
    int64_t length;
    int64_t start_offset;
    int32_t data1;
    int64_t data2;
} gn_mem_sub_row_v3;

typedef struct gn_mem_sub_block_spec {
    int64_t parent_id;
    uint8_t kind;
    int64_t length;
    int64_t start_offset;
    int32_t data1;
    int64_t data2;
} gn_mem_sub_block_spec;

GN_API int32_t gn_mem_encode_block_row_v3(const gn_mem_block_row_v3 *row,
                                           uint8_t *out_body, int32_t out_cap,
                                           int32_t *out_len);
GN_API int32_t gn_mem_decode_block_row_v3(const uint8_t *body, int32_t body_len,
                                           gn_mem_block_row_v3 *out);
GN_API int32_t gn_mem_encode_sub_row_v3(const gn_mem_sub_row_v3 *row,
                                         uint8_t *out_body, int32_t out_cap,
                                         int32_t *out_len);
GN_API int32_t gn_mem_decode_sub_row_v3(const uint8_t *body, int32_t body_len,
                                         gn_mem_sub_row_v3 *out);
/* Legacy: every segment gets `data2 = data2_base` (0 for BUFFER) and no
 * scheme is validated. That constant is the stored behaviour for existing
 * callers, including FILE_BYTES (a known gap, OQ-13). Mapped callers that
 * need per-segment `data2` advance use `gn_mem_sub_block_plan_mapped` (C5b). */
GN_API int32_t gn_mem_sub_block_plan(int64_t total_len, int64_t max_sub_block_size,
                                     uint8_t kind, int32_t data1, int64_t data2_base,
                                     gn_mem_sub_block_spec *out_specs, int32_t out_cap,
                                     int32_t *out_count);
GN_API int32_t gn_mem_sub_block_commit(gn_handle table, int64_t parent_key,
                                       const gn_mem_sub_block_spec *specs,
                                       int32_t spec_count, int32_t *out_root,
                                       int64_t *out_keys);
GN_API int32_t gn_mem_sub_block_update_columns(gn_handle table, int64_t sub_key,
                                               const gn_mem_sub_block_spec *spec,
                                               int32_t *out_root);

/* T1 LS-1 U2 (A03): address -> block resolution (append-only, ABI minor 2).
 * GnMemBlockDesc: one attached block's address facts, 32 bytes, 8-byte aligned.
 * base_offset is the block's first byte in its address space (may be negative
 * in signed spaces); length is an unsigned 64-bit count and callers must NOT
 * store an end offset. flags: bit0=mapped, bit1=initialized,
 * bit2=signed_space (caller fact; the kernel consumes it and never derives
 * signedness from space_id), bits3..31 reserved=0. */
typedef struct GnMemBlockDesc {
    int32_t  block_id;      /* 0 */
    uint32_t space_id;      /* 4 */
    int64_t  base_offset;   /* 8 */
    uint64_t length;        /* 16, > 0 */
    uint32_t perm;          /* 24, read=1|write=2|execute=4, <= 7 */
    uint32_t flags;         /* 28, bits 0..2 defined, others reserved=0 */
} GnMemBlockDesc;           /* sizeof 32, alignof 8 */

/* GnMemAddrBlock: result of gn_mem_find_block, 48 bytes, 8-byte aligned. */
typedef struct GnMemAddrBlock {
    uint8_t  found;         /* 0, 1 = address is in [base, base+length) */
    uint8_t  signed_space;  /* 1, copied from GnMemBlockDesc.flags bit2 */
    uint16_t reserved0;     /* 2 */
    int32_t  block_id;      /* 4, -1 when found == 0 */
    uint32_t space_id;      /* 8 */
    int64_t  base_offset;   /* 16 */
    uint64_t length;        /* 24 */
    int64_t  block_offset;  /* 32, addr - base, never negative on hit */
    uint32_t perm;          /* 40 */
    uint32_t flags;         /* 44 */
} GnMemAddrBlock;            /* sizeof 48, alignof 8 */

/* GnMemAddrRange: one coalesced allAddrSet closed range, 32 bytes/8 aligned. */
typedef struct GnMemAddrRange {
    uint32_t space_id;      /* 0 */
    int32_t  reserved;      /* 4 */
    int64_t  lo;            /* 8, inclusive */
    int64_t  hi;            /* 16, inclusive */
    int32_t  block_count;   /* 24 */
    int32_t  reserved1;     /* 28 */
} GnMemAddrRange;            /* sizeof 32, alignof 8 */

/* Atomically replace the sorted address index and allAddrSet snapshot. */
GN_API int32_t gn_mem_set_addr_index(gn_handle bm, const GnMemBlockDesc *blocks,
                                     uint32_t count, uint32_t generation_hint);
/* Pure address -> block lookup; a miss (found=0, block_id=-1) is success. */
GN_API int32_t gn_mem_find_block(gn_handle bm, uint32_t space_id, int64_t offset,
                                 GnMemAddrBlock *out);
/* Read-only coalesced allAddrSet snapshot; cap=0 needs a NULL `out` array. */
GN_API int32_t gn_mem_addr_set_ranges(gn_handle bm, GnMemAddrRange *out, uint32_t cap,
                                      uint32_t *out_total, uint32_t *out_written);
/* Monotonic generation for count/fetch torn-view detection. */
GN_API int32_t gn_mem_addr_index_generation(gn_handle bm, uint64_t *out_gen);
/* The only invalidation entrance; `all` is ignored (0 also clears everything). */
GN_API int32_t gn_mem_invalidate_cache(gn_handle bm, uint32_t all);

/* T1 LS-1 U3 (A06): cross-block getBytes(Address, ...) loop (append-only,
 * same ABI minor 2; no new error codes).
 *
 * Java's MemoryMapDB.getBytes(Address, ...) starts wherever the address lands
 * and walks block by block with addr.addNoWrap(lastRead). This entrance answers
 * that loop in one downcall so the kernel, not the shell, decides short reads
 * and overflow. Address resolution is the U2 index; block content comes from
 * the same per-block read path as gn_mem_get_into (same clamps, same FileBytes
 * accounting).
 *
 * Return code is the ABI result: 0 = the loop ran (read `result.status`),
 * -1 = bad handle, -2 = illegal argument, -101 = internal failure. A loop
 * outcome is never an error code: an internal failure is reported as
 * status 3 precisely so it cannot be mistaken for a short read, which the
 * oracle treats as success.
 *
 * len == 0 is served without touching `out` (count 0, status 0,
 * end_addr == start_offset). For len > 0, `out` must be non-NULL and 8-byte
 * aligned, and `out_result` non-NULL and 8-byte aligned; both are checked.
 * `start_offset` is a raw offset in `space_id` — negative values are legal in
 * unsigned spaces (high addresses), exactly as in GnMemBlockDesc.base_offset.
 */
typedef struct GnCrossReadResult {
    int64_t count;          /* 0, bytes produced (oracle numRead) */
    int32_t status;         /* 8, GN_CROSS_READ_* below */
    int32_t reserved[2];    /* 12, must be 0 on return */
    int64_t end_addr;       /* 24, address the loop stopped at */
} GnCrossReadResult;        /* sizeof 32, alignof 8; 4 bytes pad at 20 */

/* status values */
#define GN_CROSS_READ_OK           0  /* whole request served, or a short read
                                       * after some bytes (oracle returns) */
#define GN_CROSS_READ_NO_BYTES     1  /* count == 0 && len > 0: the oracle
                                       * throws MemoryAccessException with
                                       * "Unable to read bytes at " + end_addr */
#define GN_CROSS_READ_NOT_SERVED   2  /* the next run is mapped: no longer
                                       * re-run by the shell; reported as an
                                       * explicit failure until C5 (count may
                                       * be > 0) */
#define GN_CROSS_READ_INTERNAL     3  /* mirror/ABI failure, never a short read */
#define GN_CROSS_READ_UNINITIALIZED 4 /* the first unconsumed span is Uninitialized:
                                       * Java throws MemoryAccessException with
                                       * "Attempted to read from uninitialized
                                       * block"; count is the initialized prefix
                                       * already copied (may be 0) */

/* One cross-block read. end_addr on status 0/2 is the last chunk's start (or
 * the address the missing/uninitialized block would have started at), matching
 * the oracle's `addr` variable at loop exit. */
GN_API int32_t gn_mem_get_bytes_at(gn_handle bm, uint32_t space_id,
                                   int64_t start_offset, uint8_t *out,
                                   uint32_t len, GnCrossReadResult *out_result);

/* T1 LS-1 C2e (A5, append-only, ABI minor 5): cross-block setBytes(Address,
 * ...) loop — the write mirror of gn_mem_get_bytes_at above. Reuses
 * GnCrossReadResult verbatim (count = bytes actually written, status,
 * end_addr, reserved cleared); only the status vocabulary is new.
 *
 * status values */
#define GN_CROSS_WRITE_OK           0  /* whole request written, or a short
                                        * write after some bytes */
#define GN_CROSS_WRITE_NO_BYTES     1  /* count == 0 && len > 0: the oracle
                                        * throws MemoryAccessException with
                                        * "Address " + end_addr + " does not
                                        * exist in memory" */
#define GN_CROSS_WRITE_NOT_SERVED   2  /* the next run is not this path's to
                                        * write — a mapped block or span, an
                                        * Unrouted span, a kind 4/6 layer with
                                        * no FileBytes chain record, or a span
                                        * past a 2 GiB chain offset; reported
                                        * as an explicit failure until C5 (count
                                        * may be > 0: see the deviation note) */
#define GN_CROSS_WRITE_INTERNAL     3  /* a chain the manager cannot reach
                                        * right now (-13) or a mirror/ABI
                                        * failure; with GN_OK the written
                                        * prefix in count is real */
#define GN_CROSS_WRITE_UNINITIALIZED 4 /* a block-interior Uninitialized span:
                                        * Java throws MemoryAccessException
                                        * with "Attempted to write to an
                                        * uninitialized block"; count is the
                                        * writable prefix already written (may
                                        * be 0) */

/* One deliberate deviation from the oracle: Java's setBytes pre-scans the
 * whole range, so a missing or not-served second block means zero bytes are
 * written before it throws. This loop is single-pass (like the read loop):
 * the bytes of the earlier blocks are really on disk when it stops, `count`
 * reports that written prefix truthfully, and the shell must never re-run
 * the remainder after a partial write. Each block whose spans were all
 * written fires one GN_EV_MEM_BYTES_CHANGED event for exactly its bytes
 * (a refused block fires nothing); the shell dispatches those and must not
 * fire the whole range again.
 *
 * Return code is the loop outcome: 0 = the loop ran (read status; status 3
 * with a written prefix still returns 0), -1 = bad handle, -2 = illegal
 * argument (result NULL/misaligned, or src NULL with len > 0), -101 =
 * internal failure (mirror inconsistency or panic; writes nothing).
 * len == 0 is served without touching src (count 0, status 0,
 * end_addr == start_offset). src needs no alignment — a byte copy; only
 * out_result must be non-NULL and 8-byte aligned. */
GN_API int32_t gn_mem_put_bytes_at(gn_handle bm, uint32_t space_id,
                                   int64_t start_offset, const uint8_t *src,
                                   uint32_t len, GnCrossReadResult *out_result);

/* T1 LS-1 U4 (A12): block-structure operations (append-only, same ABI minor
 * 2; no new error codes, GN_ABI_VERSION stays 0x0001_0002).
 *
 * Java performs split / join / convertToInitialized / convertToUninitialized /
 * removeBlock as a fixed sequence (MemoryMapDB.java:957-1131, 1810-1841):
 * check the preconditions, rewrite the `Memory Blocks` row and the
 * `Sub Memory Blocks` rows, cut / append / create+fill / free the backing
 * chains, rebuild the in-memory block objects, then fire the change events.
 * These four entrances are that sequence split into plan, commit, abort and
 * the initializeBlocks() rebuild.
 *
 * gn_mem_struct_plan is a pure planner: it reads the current rows from the two
 * tables, refuses with the oracle's precondition messages and order, and
 * returns a read-only description of every mutation, event site and mirror
 * action the commit will perform. It never writes a row, never opens a chain
 * and never touches the block mirror; every refusal leaves the tables and the
 * mirror exactly as they were.
 *
 * The sub-block rows are authoritative. The two GnMemStructBlockReq values
 * are read only for their `block_id`; the planner re-reads that block's row and
 * its sub rows and requires the rows to tile the block (a gap, an overlap, an
 * empty row set or a wrong total is GN_MEM_BAD_ROW -14). A plan that needs
 * more fresh keys than the caller supplied is refused with
 * GN_E_BUFFER_TOO_SMALL (-9), `out.needed_keys` reports the total it needs and
 * `out.plan` is left untouched, so a caller can retry with a larger pool.
 *
 * gn_mem_struct_commit re-verifies that the rows the plan was built from are
 * still current (-2 when they moved), runs the chain operations (create+fill,
 * split, append), writes the rows, deletes the rows, reloads or detaches the
 * mirror image and finally frees the chains the structure dropped. A plan
 * commits at most once (-1 on a second commit); the plan stays registered
 * after a successful commit so the arrays gn_mem_struct_result points at stay
 * readable until gn_mem_struct_abort releases them. gn_mem_struct_abort
 * discards a plan without writing anything (idempotent: a second abort or an
 * unknown handle is -1).
 *
 * gn_mem_rebuild_from_tables is initializeBlocks(): it reloads every block
 * image from the two tables, detaches images whose block row is gone and
 * reports the number of block rows read. Call it after a commit whose
 * `rebuild` byte is 1 (split, convert, remove); a join does not rebuild.
 * `split` additionally reports the new block's key in `out_new_block` (-1 for
 * every other operation) because the new block id only exists after commit.
 *
 * Return codes reuse the existing ones only: 0 ok, -1 unknown/aborted plan or
 * a second commit, -2 illegal argument or a precondition refusal, -9 short
 * key pool, -14 rows that do not describe a block, plus the codes the table
 * and chain entrances themselves return.
 *
 * Mutations are data, not row bodies: `key_kind` says whether `key` is a
 * table key or an index into the caller's key pool; `block_id` is the parent
 * of a sub row (-1 while the parent block key is still fresh); `chain_id` is
 * -1 for rows whose chain the commit itself creates or that have none;
 * `fill` is the convertToInitialized byte. Events carry the site and order
 * only; U7 owns the real event ABI and must not be duplicated here.
 * ------------------------------------------------------------------ */

/* GnMemStructOp.kind */
#define GN_MEM_STRUCT_SPLIT            1
#define GN_MEM_STRUCT_JOIN             2
#define GN_MEM_STRUCT_TO_INITIALIZED   3
#define GN_MEM_STRUCT_TO_UNINITIALIZED 4
#define GN_MEM_STRUCT_REMOVE           5

/* GnMemStructMutation.op */
#define GN_MEM_STRUCT_MUT_PUT_BLOCK    1
#define GN_MEM_STRUCT_MUT_PUT_SUB      2
#define GN_MEM_STRUCT_MUT_DELETE_BLOCK 3
#define GN_MEM_STRUCT_MUT_DELETE_SUB   4

/* GnMemStructMutation.key_kind */
#define GN_MEM_STRUCT_KEY_EXISTING   0
#define GN_MEM_STRUCT_KEY_FRESH_BLOCK 1
#define GN_MEM_STRUCT_KEY_FRESH_SUB  2

/* GnMemStructMutation.table */
#define GN_MEM_STRUCT_TABLE_BLOCKS 1
#define GN_MEM_STRUCT_TABLE_SUBS   2

/* GnMemStructResult.mirror_action */
#define GN_MEM_STRUCT_MIRROR_NONE                 0
#define GN_MEM_STRUCT_MIRROR_RELOAD               1
#define GN_MEM_STRUCT_MIRROR_DETACH               2
#define GN_MEM_STRUCT_MIRROR_RELOAD_BOTH          3
#define GN_MEM_STRUCT_MIRROR_RELOAD_AND_DETACH_SECOND 4

/* GnMemStructEvent.kind (provisional sites; U7 owns the event ABI) */
#define GN_MEM_STRUCT_EVENT_SPLIT         1
#define GN_MEM_STRUCT_EVENT_JOINED        2
#define GN_MEM_STRUCT_EVENT_CHANGED       3
#define GN_MEM_STRUCT_EVENT_BYTES_CHANGED 4
#define GN_MEM_STRUCT_EVENT_REMOVED       5

/* The block_id a plan-time SPLIT event carries; the commit resolves it to the
 * fresh key and returns that key through gn_mem_struct_commit. */
#define GN_MEM_STRUCT_NEW_BLOCK (-1)

/* One structure operation, 32 bytes, 8-byte aligned. split_offset is read only
 * by SPLIT; other_block_id only by JOIN; initial_value only by
 * TO_INITIALIZED; space_flags bit 0 (OTHER overlay) only by SPLIT. */
typedef struct GnMemStructOp {
    uint32_t kind;          /* 0, GN_MEM_STRUCT_* */
    int32_t  block_id;      /* 4 */
    int32_t  other_block_id;/* 8, JOIN only, otherwise -1 */
    uint32_t _pad;          /* 12 */
    int64_t  split_offset;  /* 16, SPLIT only */
    uint8_t  initial_value; /* 24, TO_INITIALIZED only */
    uint8_t  space_flags;   /* 25, bit 0 = OTHER overlay */
    uint8_t  _pad2[6];      /* 26 */
} GnMemStructOp;            /* sizeof 32, alignof 8 */

/* One row the commit writes or deletes, 48 bytes, 8-byte aligned. */
typedef struct GnMemStructMutation {
    uint32_t op;            /* 0, GN_MEM_STRUCT_MUT_* */
    uint32_t key_kind;      /* 4, GN_MEM_STRUCT_KEY_* */
    uint32_t table;         /* 8, GN_MEM_STRUCT_TABLE_* */
    int32_t  block_id;      /* 12, parent of a sub row, -1 while fresh */
    int32_t  chain_id;      /* 16, backing chain or -1 */
    int32_t  reserved;      /* 20, 0 */
    int64_t  key;           /* 24, table key or fresh-key index */
    int64_t  byte_len;      /* 32 */
    uint8_t  fill;          /* 40, TO_INITIALIZED byte */
    uint8_t  reserved2[7];  /* 41 */
} GnMemStructMutation;      /* sizeof 48, alignof 8 */

/* One event site, 32 bytes, 8-byte aligned. */
typedef struct GnMemStructEvent {
    uint32_t kind;          /* 0, GN_MEM_STRUCT_EVENT_* */
    int32_t  block_id;      /* 4 */
    int32_t  other_block_id;/* 8 */
    int32_t  reserved;      /* 12, 0 */
    int64_t  start;         /* 16 */
    int64_t  length;        /* 24 */
} GnMemStructEvent;         /* sizeof 32, alignof 8 */

/* Plan result, 48 bytes, 8-byte aligned. `plan` is an opaque handle for
 * gn_mem_struct_commit / gn_mem_struct_abort. `mutations` / `events` stay
 * valid until abort; `state` is 0 for a fresh plan. */
typedef struct GnMemStructResult {
    uint64_t plan;                        /* 0 */
    const GnMemStructMutation *mutations; /* 8 */
    const GnMemStructEvent *events;       /* 16 */
    uint32_t mutation_count;              /* 24 */
    uint32_t event_count;                 /* 28 */
    uint8_t  mirror_action;               /* 32, GN_MEM_STRUCT_MIRROR_* */
    uint8_t  rebuild;                     /* 33, 1 = call rebuild_from_tables */
    uint8_t  state;                       /* 34, 0 */
    uint8_t  _pad[5];                     /* 35 */
    int32_t  new_block_id;                /* 40, -1 until commit resolves it */
    uint32_t needed_keys;                 /* 44 */
} GnMemStructResult;                      /* sizeof 48, alignof 8 */

/* Caller's view of one involved block. Only block_id is authoritative; the
 * row and sub payloads are ignored by the planner (it re-reads the tables). */
typedef struct GnMemStructBlockReq {
    int32_t block_id;                /* 0 */
    int32_t sub_count;               /* 4 */
    gn_mem_block_row_v3 row;         /* 8 */
    const gn_mem_sub_row_v3 *subs;   /* 80 */
    const int64_t *sub_keys;         /* 88 */
} GnMemStructBlockReq;               /* sizeof 96, alignof 8 */

/* The planning request. gbyte = 0 means the real Memory.GBYTE (1 GiB); a
 * smaller value is for tests that keep the trace readable. */
typedef struct GnMemStructPlanRequest {
    GnMemStructOp op;                        /* 0 */
    uint64_t blocks_table;                   /* 32 */
    uint64_t subs_table;                     /* 40 */
    const GnMemStructBlockReq *main;         /* 48 */
    const GnMemStructBlockReq *other;        /* 56, NULL unless JOIN */
    const int64_t *block_keys;               /* 64 */
    int32_t  block_key_count;                /* 72 */
    int32_t  sub_key_count;                  /* 76 */
    const int64_t *sub_keys;                 /* 80 */
    int64_t  gbyte;                          /* 88 */
} GnMemStructPlanRequest;                    /* sizeof 96, alignof 8 */

/* Pure plan; see the section comment. out must be non-NULL. */
GN_API int32_t gn_mem_struct_plan(gn_handle bm,
                                  const GnMemStructPlanRequest *request,
                                  GnMemStructResult *out);
/* Commit a plan once. out_new_block receives the split's new key, else -1. */
GN_API int32_t gn_mem_struct_commit(gn_handle bm, uint64_t plan,
                                    int32_t *out_new_block);
/* Discard a plan without writing. Second abort / unknown plan = -1. */
GN_API int32_t gn_mem_struct_abort(gn_handle bm, uint64_t plan);
/* initializeBlocks(): reload all images from the tables; out_blocks = rows. */
GN_API int32_t gn_mem_rebuild_from_tables(gn_handle bm, uint64_t blocks_table,
                                          uint64_t subs_table,
                                          int32_t *out_blocks);

/* ---------------- T1 LS-1 U5 (A14/A15): FileBytes layered write ---------- *
 * A FileBytes block writes through a second, sparse chain per layer: reads
 * still come from the original chain (originalBuffers[layer]), writes land in
 * the layered one and shadow the original per data node.  The shell owns both
 * chains and says which ones belong to which layer with the record below;
 * the kernel owns the per-node pre-fill that makes a layered write read back
 * as the whole block (Java does it in ChainedBuffer.initializeAllocatedBuffer).
 */

/* One layer of one FileBytes block.  Size 24, alignment 8, fields at
 * 0/4/8/16 (bytes 12..16 are implicit padding) — mirrored by Rust's
 * #[repr(C)] GnMemFileBytesChain.  `layer` is the 0-based layer index into the
 * image's FileBytes spans and must ascend strictly across the array, so one
 * record per layer and per original chain; `original_chain_id` came from the
 * image's span and `layered_chain_id` must differ from it; both chains must be
 * `layer_size` bytes long and every span of the layer must reach no further
 * than `layer_size` from its `chain_base`.  T1 LS-1 C2d: the same fit rule now
 * also applies to GN_MEM_KIND_FILE_BYTES_LIVE spans; a record is mandatory for
 * those spans on both the read and the write path. */
typedef struct gn_mem_file_bytes_chain {
  int32_t layer;             /* 0-based layer index, strictly ascending */
  int32_t original_chain_id; /* the chain the image's span already names */
  int32_t layered_chain_id;  /* the sparse chain writes go to */
  int64_t layer_size;        /* bytes; > 0, equal to both chain lengths */
} gn_mem_file_bytes_chain;   /* sizeof 24, alignof 8 */

/* Record the layered chains of one attached FileBytes block.  `count` == 0
 * clears the record and ignores `chains`; a negative count, a null or
 * unaligned array, an oversized count, a bad layer order, a chain id that is
 * negative or repeated, a layer size that is not positive, a block that is not
 * attached, a span that would run past `layer_size` and a chain that cannot be
 * opened or whose length differs are all -2 (GN_MEM_BAD_ROW).  Every refusal
 * leaves the record that was already accepted in place; an accepted record
 * keeps the layered chains referenced until it is cleared, replaced or the
 * block is detached/reloaded.  Returns GN_OK, -1 for a bad handle, -2 as
 * above. */
GN_API int32_t gn_mem_set_file_bytes_chains(
    gn_handle bm, int32_t block_id, const gn_mem_file_bytes_chain *chains,
    int32_t count);

/* C2h (LS-1): kernel-derived mirror sources.  Binds, for one manager, the
 * memory-block sub-block V3 table root, the FileBytes v0 table root, an
 * optional AddressMapDB snapshot (little-endian AMAP v1 blob; NULL/0 leaves
 * the address map unbound) and the Java rank-to-space-id pairing.  After a
 * successful bind the kernel derives the FileBytes layer records and the
 * mapped sub-block records itself when an image is committed (attach/reload),
 * replacing the shell's two pushes.  The special id array has exactly seven
 * entries in the order VARIABLE, REGISTER, STACK, EXTERNAL, HASH, NO_ADDRESS,
 * EXT_FROM (-1 for an absent space).  Returns GN_OK, -1 for a bad handle and
 * -2 for a malformed argument or snapshot; a refused bind leaves the previous
 * binding in place. */
GN_API int32_t gn_mem_bind_sources(
    gn_handle bm, int32_t subs_root, int32_t file_bytes_root,
    const uint8_t *addr_blob, int32_t addr_blob_len,
    const int32_t *space_ids, int32_t space_ids_len,
    const int32_t *special_ids, int32_t special_ids_len);

/* 1 when the attached block carries layered chain records, 0 when it carries
 * none (including an unattached block), -1 for a bad handle.  Probing never
 * changes the record. */
GN_API int32_t gn_mem_has_file_bytes_chains(gn_handle bm, int32_t block_id);

/* ---------------- U7 (A14/A15): memory-domain event detail ---------------- *
 * Append-only ABI addition (design §4.3): the enum above gained 11..17 and
 * this struct plus the export below were appended at the end of the header.
 * `gn_event` keeps its exact 48-byte layout; nothing above this block changed.
 *
 * `gn_event` can carry one address and one id, but the Java listeners for
 * blocks 11..17 take two (`start`/`end`, `oldStartAddr`/`newStart`,
 * `old`/`new` block). The full parameter set therefore travels beside the
 * queue, keyed by `gn_event.seq`: poll the events, then ask for each detail.
 *
 * `addr1`/`addr2` are addresses the Rust side encoded as
 * `(address_space_id << 48) | offset` — bit 63 is never set, and
 * `GN_EVENT_NO_KEY` (INT64_MIN) means "no address". Java decodes this
 * representation and must never recompute an address itself. `block_id_old`/
 * `block_id_new` are the two block ids of a SPLIT/JOINED event; `0` means the
 * column does not apply. All fields are native-endian, same as `gn_event`. */
typedef struct gn_mem_event_detail {
    int64_t seq;          /* the `gn_event.seq` this record belongs to */
    int64_t addr1;        /* start / oldStartAddr, or GN_EVENT_NO_KEY */
    int64_t addr2;        /* end / new start, or GN_EVENT_NO_KEY */
    int64_t block_id_old; /* SPLIT original / JOINED absorbed; 0 = n/a */
    int64_t block_id_new; /* SPLIT fresh / JOINED result; 0 = n/a */
    uint8_t reserved[8];  /* always zero */
} gn_mem_event_detail;    /* sizeof 48, alignof 8 */

/* Full parameters of the queued event with sequence `seq` (design §4.3).
 * Read-only: it never consumes the queue, changes no counter and may be called
 * repeatedly; an event without a detail (every 1..10 event), a sequence that
 * was never produced and one already dropped by gn_event_clear are all
 * GN_E_NO_SUCH_ELEMENT (-5). A NULL `out` is GN_E_ILLEGAL_ARG (-4); a bad
 * handle is the usual -1/-3/-100. Returns GN_OK and writes exactly one
 * gn_mem_event_detail on success. */
GN_API int32_t gn_mem_event_detail(gn_handle bm, int64_t seq,
                                   gn_mem_event_detail *out);

/* ---------------- LS-2 #10 (UC-C2, DA181): whole-table key reset --------- *
 * Append-only ABI addition: no existing declaration, struct or layout moves,
 * and GN_ABI_VERSION stays 0x0001_0002 - this export only widens the surface
 * by one function, like the blocks before it.
 *
 * Resets a long-key table's key high-water mark to INT64_MIN, the kernel
 * half of Java Table.deleteAll (which resets maximumKey to Long.MIN_VALUE
 * so the next getKey() is 0). The shell calls this after the rows are gone;
 * a single-row delete never lowers the mark and must not call it. A table
 * bound to a master record rewrites master column 7 (maxKey) to INT64_MIN
 * in the caller's current transaction, through the same single write point
 * a raising put uses, so an abort rolls the reset back and a rebind reloads
 * it; an unbound table clears only the engine cache. Field-key tables have
 * no numeric key space and report GN_E_ILLEGAL_ARG (-4); a bad or closed
 * handle reports the usual -100/-3. Emits no event. */
GN_API int32_t gn_table_clear_keys(gn_handle table);

/* ---------------- LS-2 E1 (DA182): code-domain events ------------------ *
 * Append-only ABI addition: types 18/19/20 join gn_event_type, and this
 * struct plus the four exports below sit at the end of the header. Nothing
 * above this block moves: gn_event and gn_mem_event_detail keep their exact
 * 48-byte layouts and 1..17 keep their values. GN_ABI_VERSION bumped to
 * 0x0001_0003 (major 1, minor 3) for this add-only block (DA182 §一.2), and
 * to 0x0001_0004 (major 1, minor 4) for the C2d wire-only FileBytes-live
 * sub kind 6 — that kind adds no struct or export.
 *
 * `addr1`/`addr2` use the LS-1 `(space << 48) | offset` encoding, or
 * GN_EVENT_NO_KEY when the fact names no address. `row_key` is NO_KEY when
 * the fact has no single row. `flags`: bit0 = range pre-extension, bit1 =
 * clearComments condition hit, bit2 = DataType.DEFAULT no-event marker. */
typedef struct gn_code_event_detail {
    int64_t seq;       /* offset  0: the gn_event.seq this record belongs to */
    int64_t addr1;     /* offset  8: encoded start, or GN_EVENT_NO_KEY */
    int64_t addr2;     /* offset 16: encoded inclusive end, or NO_KEY */
    int64_t table_num; /* offset 24: master table number */
    int64_t row_key;   /* offset 32: row key, or GN_EVENT_NO_KEY */
    uint64_t flags;    /* offset 40: fact flags (bit0/1/2 defined above) */
} gn_code_event_detail; /* sizeof 48, alignof 8 */

/* Commit one operation-level code fact; each call appends exactly one event
 * (type 18/19/20) to bm's queue and writes *err = 0 on success. The kernel
 * only records the fact: no table write, no cache change, no object. A NULL
 * `err`, or an address that is neither GN_EVENT_NO_KEY nor a valid LS-1
 * encoding, is GN_E_ILLEGAL_ARG (-4) and enqueues nothing; bad/closed handles
 * report -100/-3. All other failures use the existing error codes. */
GN_API int32_t gn_code_commit_block_added(
    gn_handle bm, int64_t table_num, int64_t key,
    int64_t addr1, int64_t addr2, uint64_t flags, int32_t *err);
GN_API int32_t gn_code_commit_range_removed(
    gn_handle bm, int64_t table_num, int64_t key,
    int64_t addr1, int64_t addr2, uint64_t flags, int32_t *err);
GN_API int32_t gn_code_commit_row_replaced(
    gn_handle bm, int64_t table_num, int64_t key,
    int64_t addr1, int64_t addr2, uint64_t flags, int32_t *err);

/* Read-only full parameters of the code event with sequence `seq`. It never
 * consumes the queue. An event with no code detail (every 1..17 event), an
 * unknown sequence and one dropped by gn_event_clear are
 * GN_E_NO_SUCH_ELEMENT (-5); NULL/unaligned `out` is GN_E_ILLEGAL_ARG (-4);
 * bad/closed handles report -100/-3. On success writes one 48-byte record. */
GN_API int32_t gn_code_event_detail(gn_handle bm, int64_t seq,
                                    gn_code_event_detail *out);
/* ---------------- T1 LS-1 C5a (A11): mapped sub-block kernel ABI -------- *
 * Append-only block. Every declaration and layout above this comment keeps
 * its exact value. Minor version bumped to 0x0001_0006: C5a adds only the
 * `gn_mem_mapped_*` entry points, the `GnMemMappedSub` record and the four
 * mapped error codes below; the existing `GnMemSub`/`gn_mem_*` surface is
 * unchanged. The read/write plans of `ffi_mem` still refuse mapped spans
 * with -12 until C5c wires those paths through these entry points.
 *
 * Mapped sub-code space (append-only, distinct from the global GN_E_*):
 *   -20 GN_MEM_MAPPED_UNSUPPORTED  no registration / no owner for this byte
 *                                  (the oracle's reverse-map null); -12 is
 *                                  still the old path's "mapped not served".
 *   -21 GN_MEM_MAPPED_CYCLE        mapped source chain resolves into itself.
 *   -22 GN_MEM_MAPPED_BAD_SCHEME   invalid `m:s` ratio or mapped kind/fields.
 *   -23 GN_MEM_MAPPED_OVERFLOW     addNoWrap overflow / source out of bounds. */
#define GN_MEM_MAPPED_UNSUPPORTED (-20)
#define GN_MEM_MAPPED_CYCLE       (-21)
#define GN_MEM_MAPPED_BAD_SCHEME  (-22)
#define GN_MEM_MAPPED_OVERFLOW    (-23)

/* `GnMemMappedSub::flags` bit 0: `sub_length` is expressed in bits rather
 * than bytes (bit-mapped records). All other bits are reserved. */
#define GN_MEM_MAPPED_FLAG_LENGTH_BITS 0x1u

/* A11 mapped sub-block registration, 64 bytes, 8-byte aligned. Field offsets
 * are fixed by the design (§3.2); `kind` is the persisted sub type (0 =
 * BitMapped, 1 = ByteMapped). For a byte-mapped record `mapping_scheme` is
 * the persisted `ByteMappingScheme` integer (0 canonical 1:1, 129 the
 * non-canonical 1:1, otherwise `(m << 7) | s`), `sub_length` is the view
 * length in bytes and `length_bits` is 0. For a bit-mapped record
 * `mapping_scheme` is 0 and `length_bits` (when nonzero) carries the bit
 * length; flags bit 0 says whether `sub_length` itself is in bits. */
typedef struct GnMemMappedSub {
    uint32_t kind;           /* offset  0: 0 = BitMapped, 1 = ByteMapped */
    uint32_t flags;          /* offset  4: GN_MEM_MAPPED_FLAG_LENGTH_BITS */
    int32_t  block_id;       /* offset  8: owning Java MemoryBlock id */
    int32_t  sub_index;      /* offset 12: sub-block index in the block list */
    int64_t  sub_offset;     /* offset 16: view offset inside the block */
    int64_t  sub_length;     /* offset 24: view length (bytes, or bits) */
    int64_t  source_base;    /* offset 32: mapped source range start offset */
    uint32_t source_space_id;/* offset 40: source address space id */
    uint32_t mapping_scheme; /* offset 44: persisted (m<<7)|s, or 0 */
    int64_t  length_bits;    /* offset 48: bit length when nonzero */
    uint64_t reserved;       /* offset 56: always zero */
} GnMemMappedSub;            /* sizeof 64, alignof 8 */

/* Encode a byte-mapping ratio `m:s`. Valid ranges are 1 <= m <= s <= 127;
 * any other ratio is GN_MEM_MAPPED_BAD_SCHEME (-22). Any 1:1 ratio is
 * normalized to the canonical 0 (129 decodes as 1:1 but is written as 0).
 * On success writes the packed scheme to `*out` and returns GN_OK; a NULL
 * `out` is GN_E_ILLEGAL_ARG (-4). */
GN_API int32_t gn_mem_mapped_scheme_encode(uint32_t m, uint32_t s,
                                           uint32_t *out);

/* Replace the per-block mapped registration mirror with `count` records.
 * Records are keyed by (block_id, sub_offset) and validated as a whole before
 * anything is stored: a rejected call leaves the previous registration in
 * place. `count == 0` clears the whole handle's mirror; a negative count,
 * NULL/misaligned array, bad kind, bad scheme or field cross-use are refused.
 * Returns GN_OK, a bad-handle code, GN_MEM_ILLEGAL_ARG (-2), or -22. The
 * records are cleared by every put_image/detach of their block. */
GN_API int32_t gn_mem_mapped_register(gn_handle bm,
                                     const GnMemMappedSub *subs,
                                     int32_t count);

/* Resolve the fully mapped source address of view byte `block_id:offset`.
 * On success writes `*out_addr`/`out_space` and returns GN_OK; failures
 * write nothing: -1 bad handle, -2 illegal arg, -20 unregistered/out of view,
 * -21 cycle, -23 address overflow or out-of-source-bounds. */
GN_API int32_t gn_mem_mapped_resolve(gn_handle bm, int32_t block_id,
                                    int64_t offset, int64_t *out_addr,
                                    uint32_t *out_space);

/* Reverse-map source byte `src_offset` (relative to the source range start)
 * into the view of `block_id`. `skip_back` mirrors the oracle's flag: when
 * nonzero, a skipped copy position is attributed to the preceding mapped
 * view byte. On success writes `*out_block_offset` (block-relative) and
 * returns GN_OK; a source byte with no view owner, an unregistered block and
 * a non-skipped skipped copy are -20, negative offsets are -2. */
GN_API int32_t gn_mem_mapped_unmap(gn_handle bm, int32_t block_id,
                                  int64_t src_offset, int32_t skip_back,
                                  int64_t *out_block_offset);

/* Read/write `len` view bytes of `block_id` at `offset` through the mapped
 * record. Reads clamp at the view end (a read starting there copies 0);
 * writes crossing the view end are -23. Success returns the byte count,
 * failures a negative code (-20 unregistered, -21 cycle, -22 scheme, -23
 * overflow/out-of-bounds, -2 illegal arg, -1 bad handle). */
GN_API int64_t gn_mem_mapped_get(gn_handle bm, int32_t block_id,
                                int64_t offset, uint8_t *dst, int64_t len);
GN_API int64_t gn_mem_mapped_put(gn_handle bm, int32_t block_id,
                                int64_t offset, const uint8_t *src,
                                int64_t len);

/* ---------------- T1 LS-1 C5b: mapped sub-block plan -------------------- *
 * Append-only export (RULINGS OQ-3; same inputs and split sizes as
 * `gn_mem_sub_block_plan`, which keeps its exact signature and behaviour).
 * Per segment at start offset `offset`:
 *   BYTE_MAPPED (1): `data2` is the C4 overlay encoder's encoded address
 *                    (1:1 scheme: `data2_base + offset`); a scheme that does
 *                    not decode or is not 1:1 returns GN_MEM_MAPPED_BAD_SCHEME
 *                    (-22) with `*out_count = 0` and writes no spec.
 *   BIT_MAPPED  (0): `data2 = data2_base + offset / 8` (integer division).
 *   BUFFER      (2): `data2 = 0`; UNINITIALIZED (3) and FILE_BYTES (4):
 *                    `data2 = data2_base` (legacy constant, OQ-13).
 * `data1` is passed through unchanged for every segment. All other failures
 * keep the legacy codes (-2, -9, -14). No ABI version bump in C5b. */
GN_API int32_t gn_mem_sub_block_plan_mapped(int64_t total_len, int64_t max_sub_block_size,
                                            uint8_t kind, int32_t data1, int64_t data2_base,
                                            gn_mem_sub_block_spec *out_specs, int32_t out_cap,
                                            int32_t *out_count);

/* T1 LS-1 C11 (A02): create one block row and its sub rows, register the
 * block's own range in the `Address Map` table, and publish exactly one
 * GN_EV_MEM_BLOCK_ADDED (11) fact. Append-only (DA192 precedent): no existing
 * struct, export or error code changes and `GN_ABI_VERSION` is not bumped.
 *
 * The row bodies are encoded with the same V3 codecs as
 * gn_mem_encode_block_row_v3 / gn_mem_encode_sub_row_v3, so a caller that
 * already holds a row sees byte-identical bodies. `subs[i].parent_id` is
 * ignored and rewritten to the final block key; `start_offset` is kept. Keys
 * come from the table allocator unless the caller supplies them (`block_key`
 * 0 and `sub_keys[j]` 0 both mean "allocate").
 *
 * `addr_map` is the gn_addr_map_open snapshot used to encode the block range
 * (`gn_addr_map_key_range`); `addr_map_table` is the `Address Map` table the
 * range's base rows are verified against. Base-row creation stays the shell's
 * `updateAddressMapForAllAddresses` duty: a range that needs a base row the
 * table does not have is refused with GN_E_ILLEGAL_ARG (-4) before any write,
 * never invented here.
 *
 * Order of work (a refusal never leaves a half-written block): argument check
 * (-4), key allocation, block row, sub rows, address-map range check, the
 * event, then the address-set projection. A failure after the first row write
 * removes the rows it wrote and the projection entry it added. */
GN_API int32_t gn_mem_struct_add_block(gn_handle bm,
                                       uint64_t blocks_table,
                                       uint64_t subs_table,
                                       uint64_t addr_map_table,
                                       gn_handle addr_map,
                                       const gn_mem_block_row_v3 *row,
                                       int32_t sub_count,
                                       const gn_mem_sub_row_v3 *subs,
                                       int64_t block_key,
                                       const int64_t *sub_keys,
                                       int32_t *out_block_id,
                                       int64_t *out_sub_keys);
#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* GHIDRA_NATIVE_DB_H */

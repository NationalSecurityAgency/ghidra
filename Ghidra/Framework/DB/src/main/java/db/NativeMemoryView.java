/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 * 
 *      http://www.apache.org/licenses/LICENSE-2.0
 * 
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package db;

import java.io.File;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

import ghidra.util.Msg;

/**
 * FFM (java.lang.foreign) client for the {@code gn_mem_*} kernel ABI: the sub-block
 * image of a memory block, and the block-relative read it serves.
 * <p>
 * Java owns the picture, the kernel owns the answer. {@code MemoryBlockDB} splits one
 * block into an ordered run of sub-blocks - a chain, a length and a within-block offset
 * each - and pushes that image down once with {@link #attach} or, after a structural
 * change, with {@link #reload}. A read is then one call: {@link #getInto} takes a
 * block-relative offset and length, resolves them into spans in the kernel and copies
 * each span from its own chain straight into the caller's buffer. Java never walks the
 * sub-block table on the read path again.
 * <p>
 * This class only forwards. Every byte-level decision (span resolution, the silent
 * clamp at the block end, which kinds are refused) is the kernel's, and the kernel must
 * reproduce the Java read path exactly. The manager handle is the full {@code u64} the
 * buffer manager publishes, not a projection of it, and the images live in the kernel
 * keyed by that handle and the Java block id: this class holds no image, allocates
 * nothing per block and owns no chain.
 * <p>
 * <b>Layout.</b> A sub-block crosses the ABI as one {@code GnMemSub}, {@code #[repr(C)]
 * { kind: u32, chain_id: i32, byte_len: i64, block_offset: u64, chain_base: u64 }} in
 * {@code native/ghidra-native/src/db/ffi_mem.rs}: 32 bytes, 8-byte aligned, with {@code
 * chain_id} at 4, {@code byte_len} at 8, {@code block_offset} at 16 and {@code
 * chain_base} at 24. ABI {@code 0x00010001} widened that entry from 24 bytes: {@code
 * chain_base} is the window a segment occupies inside its chain, which is what lets a
 * {@code FileBytes} segment say "my bytes start 41 bytes into this layer". The fields are
 * written here one at a time at those offsets rather than through a mapped struct
 * layout, so the two sides cannot silently disagree about a stride; {@code
 * NativeMemoryViewTest} asserts the arithmetic.
 * <p>
 * <b>Error codes.</b> The {@code gn_mem_*} entry points return {@code 0}, {@code -1}
 * (invalid handle), {@code -2} (illegal argument), {@code -12} (the request is not
 * served by this path: it touches a mapped sub-block, or a segment deeper than a
 * {@code ChainedBuffer} offset can reach) or {@code -13} (the kernel could not reach the
 * chain right now), plus the crate-wide {@code -101} when the kernel panicked or the
 * call did not happen at all.
 * That is a namespace of its own: the same values mean different things in the
 * buffer-manager table ({@code -1} is also {@code GN_E_IO}, {@code -2} is also
 * {@code GN_E_EOF}), so this class translates them itself ({@link #describe}) and never
 * runs the kernel text through a generic error mapping. {@link #getInto} returns the
 * count, which is why a refusal arrives as a negative count: a caller that only checks
 * for "short read" would read {@code -12} as a huge length, so every caller must test
 * the sign first.
 * <p>
 * <b>Lifetime.</b> The binding is loaded once per process and its {@link Arena} is
 * shared and never closed: the library stays mapped for the life of the process, like
 * {@link NativeChainedBackend}. The class has no switch of its own - the gate is the
 * caller's ({@code ghidra.db.nativeMem.enabled}, plus a non-zero manager handle), so
 * with the feature off nothing here is ever touched and the Java path is
 * bit-identical.
 * <p>
 * <b>Threads.</b> One instance is shared; the kernel text of a failed call is
 * thread-local, and {@link #lastError()} publishes the failure of the call that just
 * returned, so a caller must read it on the same thread immediately after the failing
 * call. The destination plane {@link #getInto} copies through is a per-thread scratch
 * arena, reused across calls, so a read allocates nothing per call and never holds two
 * locks.
 */
public final class NativeMemoryView {

	private static final String DLL_NAME = "ghidra_native.dll";
	private static final String BUILD_ID_RESOURCE = "/ghidra_native_build.properties";
	/** ABI major this tree was compiled against. */
	private static final int EXPECTED_MAJOR = 1;
	/**
	 * ABI minor this tree was compiled against. Minor 1 widened {@code GnMemSub} from 24
	 * to 32 bytes; minor 2 appended the U1-U7 memory ABI (row codec, address index,
	 * cross-block read, structure ops, FileBytes chains, event detail). Minor 3 appended
	 * the LS-2 E1 code-domain event ABI (types 18/19/20, GnCodeEventDetail, three
	 * commit exports and gn_code_event_detail; DA182). Minor 4 added the wire-only
	 * FileBytes-live sub kind 6 (C2d: written layers served from the layered chain). Minor 5
	 * appended the cross-block write export (C2e: gn_mem_put_bytes_at with GN_CROSS_WRITE_*
	 * statuses, reusing GnCrossReadResult). Minor 6 appended the mapped sub-block ABI (C5a-C5c:
	 * GnMemMappedSub, gn_mem_mapped_* exports, gn_mem_sub_block_plan_mapped, negative codes
	 * -20..-23; DA187 M-DEC-2).
	 * The version stays compared exactly, so a stale DLL is refused at load instead of
	 * decoding a shifted entry.
	 */
	private static final int EXPECTED_MINOR = 6;
	private static final int MAX_TEXT_BYTES = 4096;

	/** Success. */
	private static final int GN_OK = 0;
	/** The handle does not resolve to a live buffer manager. */
	public static final int GN_MEM_BAD_HANDLE = -1;
	/** An argument is illegal: null array, refused layout, unattached block. */
	public static final int GN_MEM_ILLEGAL_ARG = -2;
	/**
	 * The request is not served by this path: it touches a mapped sub-block, an
	 * unrouted tile, or a segment deeper than a {@code ChainedBuffer} offset can
	 * address (2 GiB). Java reads those ranges on its own path.
	 */
	public static final int GN_MEM_NOT_IN_BLOCK = -12;
	/**
	 * The kernel could not serve the read right now: the manager is closed, a chain
	 * the image names is expired or would not open, or a chain read failed after a
	 * prefix had been written. Same name as the kernel's {@code GN_MEM_UNAVAILABLE}.
	 */
	public static final int GN_MEM_UNAVAILABLE = -13;
	/** The kernel panicked, or the downcall did not reach it. */
	public static final int GN_MEM_INTERNAL = -101;
	/** A caller-supplied output buffer cannot hold the encoded body; retry larger. */
	public static final int GN_E_BUFFER_TOO_SMALL = -9;
	/** No such element (generic table ABI code), reused by the event-detail path. */
	public static final int GN_E_NO_SUCH_ELEMENT = -5;
	/** A persisted row body, kind or length is malformed. */
	public static final int GN_MEM_BAD_ROW = -14;
	/** Reserved for a future sub-block key rule. */
	public static final int GN_MEM_BAD_SUB_KEY = -15;
	/**
	 * The mapped surface cannot serve this request: the block is not registered in the
	 * mapped image, or the map lands past the source extent with nothing left to copy
	 * (C5a, DA187 M-DEC-5; the old path's "not served" stays {@link #GN_MEM_NOT_IN_BLOCK}).
	 */
	public static final int GN_MEM_MAPPED_UNSUPPORTED = -20;
	/** A mapped chain re-enters a block already on the resolution stack (M-DEC-7). */
	public static final int GN_MEM_MAPPED_CYCLE = -21;
	/** A mapping scheme (or sub-block kind) is illegal, or not 1:1 where 1:1 is required. */
	public static final int GN_MEM_MAPPED_BAD_SCHEME = -22;
	/** A mapped address leaves the mapped view or the source extent (addNoWrap overflow). */
	public static final int GN_MEM_MAPPED_OVERFLOW = -23;

	/**
	 * Sub-block kind for a span the shell could name no chain window for (for
	 * example a {@code FileBytes} sub-block whose record cannot be described
	 * by its chains: an invalid layer count or size, or a span outside the
	 * file). The image must tile the block, so the span still occupies one
	 * entry — but with this kind the kernel refuses it with
	 * {@link #GN_MEM_NOT_IN_BLOCK} and keeps it out of the initialized
	 * projection, instead of lending the true kind a forged window at chain
	 * offset 0 (J-M3). Wire-only: never persisted to the sub-block type
	 * column (the persisted values stay 0..4). Mirrors
	 * {@code SubKind::Unrouted} in the kernel.
	 */
	public static final int SUB_KIND_UNROUTED = 5;

	/**
	 * Sub-block kind for a {@code FileBytes} span whose storage layer has been written: its bytes
	 * now live in the layered chain, which the kernel reaches through that file's {@code
	 * GnMemFileBytesChain} record (the original chain id is the record key). The segment carries
	 * the offset of the span inside its storage layer as {@code chainBase}; reads go through
	 * {@code read_file_bytes_layer} and writes through {@code put_layered}. Mirrors {@code
	 * SubKind::FileBytesLive} in the kernel. Wire-only: never persisted to the sub-block type
	 * column (the persisted values stay 0..4).
	 */
	public static final int SUB_KIND_FILE_BYTES_LIVE = 6;

	/** Size of one {@code GnMemSub} as it crosses the ABI. */
	static final int SUB_BYTES = 32;
	/** Alignment of one {@code GnMemSub}: that of its widest member, an {@code i64}. */
	static final int SUB_ALIGN = 8;
	/** Offset of {@code kind} (a {@code u32}; the pad the 24-byte layout had is gone). */
	static final int SUB_KIND_OFFSET = 0;
	/** Offset of {@code chain_id}. */
	static final int SUB_CHAIN_ID_OFFSET = 4;
	/** Offset of {@code byte_len}. */
	static final int SUB_BYTE_LEN_OFFSET = 8;
	/** Offset of {@code block_offset}. */
	static final int SUB_BLOCK_OFFSET = 16;
	/** Offset of {@code chain_base}: where the span's window starts inside its chain. */
	static final int SUB_CHAIN_BASE_OFFSET = 24;

	/** Size of one {@code GnMemSpanKey} (DA123 projection push): two {@code i64}s. */
	static final int SPAN_KEY_BYTES = 16;
	/** Size of one {@code GnMemInitSeg} served by {@code gn_mem_initialized_iter}. */
	static final int SEG_BYTES = 48;
	/** Alignment of a {@code GnMemInitSeg} array: that of its {@code i64} members. */
	static final int SEG_ALIGN = 8;
	static final int SEG_KEY_LO_OFFSET = 0;
	static final int SEG_KEY_HI_OFFSET = 8;
	static final int SEG_OFF_LO_OFFSET = 16;
	static final int SEG_OFF_HI_OFFSET = 24;
	static final int SEG_SPACE_ID_OFFSET = 32;
	static final int SEG_PERM_OFFSET = 36;
	static final int SEG_BLOCK_ID_OFFSET = 40;
	/**
	 * Sanity ceiling on segments one fetch may materialize: far above any real
	 * block/span population, far below an allocation a corrupt DLL could talk
	 * this client into.
	 */
	static final int MAX_SEGMENTS = 1_000_000;

	/* ---- D1 shell-wiring: ABI minor-2 structure layouts (header ghidra_native_db.h) ---- */

	/** {@code GnMemBlockRowV3} (header :2020-2031): 72 bytes, 8-byte aligned. */
	static final int BLOCK_ROW_V3_BYTES = 72;
	static final int BLOCK_ROW_V3_ALIGN = 8;
	static final int BLOCK_ROW_V3_NAME_OFFSET = 0;
	static final int BLOCK_ROW_V3_NAME_LEN_OFFSET = 8;
	static final int BLOCK_ROW_V3_COMMENTS_OFFSET = 16;
	static final int BLOCK_ROW_V3_COMMENTS_LEN_OFFSET = 24;
	static final int BLOCK_ROW_V3_SOURCE_OFFSET = 32;
	static final int BLOCK_ROW_V3_SOURCE_LEN_OFFSET = 40;
	static final int BLOCK_ROW_V3_FLAGS_OFFSET = 44;
	static final int BLOCK_ROW_V3_START_ADDR_OFFSET = 48;
	static final int BLOCK_ROW_V3_LENGTH_OFFSET = 56;
	static final int BLOCK_ROW_V3_SEGMENT_OFFSET = 64;

	/** {@code GnMemSubRowV3} / {@code GnMemSubBlockSpec} (header :2033-2049): 48/8. */
	static final int SUB_ROW_V3_BYTES = 48;
	static final int SUB_ROW_V3_ALIGN = 8;
	static final int SUB_ROW_V3_PARENT_ID_OFFSET = 0;
	static final int SUB_ROW_V3_KIND_OFFSET = 8;
	static final int SUB_ROW_V3_LENGTH_OFFSET = 16;
	static final int SUB_ROW_V3_START_OFFSET_OFFSET = 24;
	static final int SUB_ROW_V3_DATA1_OFFSET = 32;
	static final int SUB_ROW_V3_DATA2_OFFSET = 40;
	static final int SUB_BLOCK_SPEC_BYTES = 48;
	static final int SUB_BLOCK_SPEC_ALIGN = 8;

	/** {@code GnMemBlockDesc} (header :2080-2087): 32 bytes, 8-byte aligned. */
	static final int BLOCK_DESC_BYTES = 32;
	static final int BLOCK_DESC_ALIGN = 8;
	static final int BLOCK_DESC_BLOCK_ID_OFFSET = 0;
	static final int BLOCK_DESC_SPACE_ID_OFFSET = 4;
	static final int BLOCK_DESC_BASE_OFFSET_OFFSET = 8;
	static final int BLOCK_DESC_LENGTH_OFFSET = 16;
	static final int BLOCK_DESC_PERM_OFFSET = 24;
	static final int BLOCK_DESC_FLAGS_OFFSET = 28;

	/** {@code GnMemAddrBlock} (header :2090-2101): 48 bytes, 8-byte aligned. */
	static final int ADDR_BLOCK_BYTES = 48;
	static final int ADDR_BLOCK_ALIGN = 8;
	static final int ADDR_BLOCK_FOUND_OFFSET = 0;
	static final int ADDR_BLOCK_SIGNED_SPACE_OFFSET = 1;
	static final int ADDR_BLOCK_RESERVED0_OFFSET = 2;
	static final int ADDR_BLOCK_BLOCK_ID_OFFSET = 4;
	static final int ADDR_BLOCK_SPACE_ID_OFFSET = 8;
	static final int ADDR_BLOCK_BASE_OFFSET_OFFSET = 16;
	static final int ADDR_BLOCK_LENGTH_OFFSET = 24;
	static final int ADDR_BLOCK_BLOCK_OFFSET_OFFSET = 32;
	static final int ADDR_BLOCK_PERM_OFFSET = 40;
	static final int ADDR_BLOCK_FLAGS_OFFSET = 44;

	/** {@code GnMemAddrRange} (header :2104-2111): 32 bytes, 8-byte aligned. */
	static final int ADDR_RANGE_BYTES = 32;
	static final int ADDR_RANGE_ALIGN = 8;
	static final int ADDR_RANGE_SPACE_ID_OFFSET = 0;
	static final int ADDR_RANGE_RESERVED_OFFSET = 4;
	static final int ADDR_RANGE_LO_OFFSET = 8;
	static final int ADDR_RANGE_HI_OFFSET = 16;
	static final int ADDR_RANGE_BLOCK_COUNT_OFFSET = 24;
	static final int ADDR_RANGE_RESERVED1_OFFSET = 28;

	/** {@code GnCrossReadResult} (header :2149-2154): 32 bytes, 8-byte aligned. */
	static final int CROSS_READ_RESULT_BYTES = 32;
	static final int CROSS_READ_RESULT_ALIGN = 8;
	static final int CROSS_READ_RESULT_COUNT_OFFSET = 0;
	static final int CROSS_READ_RESULT_STATUS_OFFSET = 8;
	static final int CROSS_READ_RESULT_RESERVED_OFFSET = 12;
	static final int CROSS_READ_RESULT_END_ADDR_OFFSET = 24;

	/** {@code GnCrossReadResult.status} (header :2157-2164). */
	public static final int GN_CROSS_READ_OK = 0;
	/** {@code count == 0 && len > 0}: the oracle throws {@code MemoryAccessException}. */
	public static final int GN_CROSS_READ_NO_BYTES = 1;
	/** The next run is mapped: reported to the caller as an explicit failure. */
	public static final int GN_CROSS_READ_NOT_SERVED = 2;
	/** Mirror or ABI failure; never a short read. */
	public static final int GN_CROSS_READ_INTERNAL = 3;
	/**
	 * The first unconsumed span is Uninitialized: the oracle throws
	 * {@code MemoryAccessException("Attempted to read from uninitialized block")};
	 * {@code count} is the initialized prefix already copied.
	 */
	public static final int GN_CROSS_READ_UNINITIALIZED = 4;

	/** {@code GnCrossReadResult.status} for writes (header :2206-2228). */
	public static final int GN_CROSS_WRITE_OK = 0;
	/** {@code count == 0 && len > 0}: the oracle throws {@code MemoryAccessException}. */
	public static final int GN_CROSS_WRITE_NO_BYTES = 1;
	/** The next run is not this path's to write: explicit failure until C5. */
	public static final int GN_CROSS_WRITE_NOT_SERVED = 2;
	/** Mirror or ABI failure; with OK the written prefix in count is real. */
	public static final int GN_CROSS_WRITE_INTERNAL = 3;
	/**
	 * A block-interior Uninitialized span: the oracle throws
	 * {@code MemoryAccessException("Attempted to write to an uninitialized block")};
	 * {@code count} is the writable prefix already written.
	 */
	public static final int GN_CROSS_WRITE_UNINITIALIZED = 4;

	/** {@code GnMemStructOp} (header :2272-2281): 32 bytes, 8-byte aligned. */
	static final int STRUCT_OP_BYTES = 32;
	static final int STRUCT_OP_ALIGN = 8;
	static final int STRUCT_OP_KIND_OFFSET = 0;
	static final int STRUCT_OP_BLOCK_ID_OFFSET = 4;
	static final int STRUCT_OP_OTHER_BLOCK_ID_OFFSET = 8;
	static final int STRUCT_OP_SPLIT_OFFSET_OFFSET = 16;
	static final int STRUCT_OP_INITIAL_VALUE_OFFSET = 24;
	static final int STRUCT_OP_SPACE_FLAGS_OFFSET = 25;

	/** {@code GnMemStructMutation} (header :2284-2295): 48 bytes, 8-byte aligned. */
	static final int STRUCT_MUTATION_BYTES = 48;
	static final int STRUCT_MUTATION_ALIGN = 8;
	static final int STRUCT_MUTATION_OP_OFFSET = 0;
	static final int STRUCT_MUTATION_KEY_KIND_OFFSET = 4;
	static final int STRUCT_MUTATION_TABLE_OFFSET = 8;
	static final int STRUCT_MUTATION_BLOCK_ID_OFFSET = 12;
	static final int STRUCT_MUTATION_CHAIN_ID_OFFSET = 16;
	static final int STRUCT_MUTATION_KEY_OFFSET = 24;
	static final int STRUCT_MUTATION_BYTE_LEN_OFFSET = 32;
	static final int STRUCT_MUTATION_FILL_OFFSET = 40;

	/** {@code GnMemStructEvent} (header :2298-2305): 32 bytes, 8-byte aligned. */
	static final int STRUCT_EVENT_BYTES = 32;
	static final int STRUCT_EVENT_ALIGN = 8;
	static final int STRUCT_EVENT_KIND_OFFSET = 0;
	static final int STRUCT_EVENT_BLOCK_ID_OFFSET = 4;
	static final int STRUCT_EVENT_OTHER_BLOCK_ID_OFFSET = 8;
	static final int STRUCT_EVENT_START_OFFSET = 16;
	static final int STRUCT_EVENT_LENGTH_OFFSET = 24;

	/** {@code GnMemStructResult} (header :2310-2322): 48 bytes, 8-byte aligned. */
	static final int STRUCT_RESULT_BYTES = 48;
	static final int STRUCT_RESULT_ALIGN = 8;
	static final int STRUCT_RESULT_PLAN_OFFSET = 0;
	static final int STRUCT_RESULT_MUTATIONS_OFFSET = 8;
	static final int STRUCT_RESULT_EVENTS_OFFSET = 16;
	static final int STRUCT_RESULT_MUTATION_COUNT_OFFSET = 24;
	static final int STRUCT_RESULT_EVENT_COUNT_OFFSET = 28;
	static final int STRUCT_RESULT_MIRROR_ACTION_OFFSET = 32;
	static final int STRUCT_RESULT_REBUILD_OFFSET = 33;
	static final int STRUCT_RESULT_STATE_OFFSET = 34;
	static final int STRUCT_RESULT_NEW_BLOCK_ID_OFFSET = 40;
	static final int STRUCT_RESULT_NEEDED_KEYS_OFFSET = 44;

	/** {@code GnMemStructBlockReq} (header :2326-2332): 96 bytes, 8-byte aligned. */
	static final int STRUCT_BLOCK_REQ_BYTES = 96;
	static final int STRUCT_BLOCK_REQ_ALIGN = 8;
	static final int STRUCT_BLOCK_REQ_BLOCK_ID_OFFSET = 0;
	static final int STRUCT_BLOCK_REQ_SUB_COUNT_OFFSET = 4;
	static final int STRUCT_BLOCK_REQ_ROW_OFFSET = 8;
	static final int STRUCT_BLOCK_REQ_SUBS_OFFSET = 80;
	static final int STRUCT_BLOCK_REQ_SUB_KEYS_OFFSET = 88;

	/** {@code GnMemStructPlanRequest} (header :2336-2347): 96 bytes, 8-byte aligned. */
	static final int STRUCT_PLAN_REQUEST_BYTES = 96;
	static final int STRUCT_PLAN_REQUEST_ALIGN = 8;
	static final int STRUCT_PLAN_REQUEST_OP_OFFSET = 0;
	static final int STRUCT_PLAN_REQUEST_BLOCKS_TABLE_OFFSET = 32;
	static final int STRUCT_PLAN_REQUEST_SUBS_TABLE_OFFSET = 40;
	static final int STRUCT_PLAN_REQUEST_MAIN_OFFSET = 48;
	static final int STRUCT_PLAN_REQUEST_OTHER_OFFSET = 56;
	static final int STRUCT_PLAN_REQUEST_BLOCK_KEYS_OFFSET = 64;
	static final int STRUCT_PLAN_REQUEST_BLOCK_KEY_COUNT_OFFSET = 72;
	static final int STRUCT_PLAN_REQUEST_SUB_KEY_COUNT_OFFSET = 76;
	static final int STRUCT_PLAN_REQUEST_SUB_KEYS_OFFSET = 80;
	static final int STRUCT_PLAN_REQUEST_GBYTE_OFFSET = 88;

	/** {@code GnMemStructOp.kind} (header :2229-2234). */
	public static final int GN_MEM_STRUCT_SPLIT = 1;
	public static final int GN_MEM_STRUCT_JOIN = 2;
	public static final int GN_MEM_STRUCT_TO_INITIALIZED = 3;
	public static final int GN_MEM_STRUCT_TO_UNINITIALIZED = 4;
	public static final int GN_MEM_STRUCT_REMOVE = 5;

	/** {@code GnMemStructResult.mirror_action} (header :2251-2256). */
	public static final int GN_MEM_STRUCT_MIRROR_NONE = 0;
	public static final int GN_MEM_STRUCT_MIRROR_RELOAD = 1;
	public static final int GN_MEM_STRUCT_MIRROR_DETACH = 2;
	public static final int GN_MEM_STRUCT_MIRROR_RELOAD_BOTH = 3;
	public static final int GN_MEM_STRUCT_MIRROR_RELOAD_AND_DETACH_SECOND = 4;

	/** {@code gn_mem_file_bytes_chain} (header :2380-2385): 24 bytes, 8-byte aligned. */
	static final int FILE_BYTES_CHAIN_BYTES = 24;
	static final int FILE_BYTES_CHAIN_ALIGN = 8;
	static final int FILE_BYTES_CHAIN_LAYER_OFFSET = 0;
	static final int FILE_BYTES_CHAIN_ORIGINAL_CHAIN_ID_OFFSET = 4;
	static final int FILE_BYTES_CHAIN_LAYERED_CHAIN_ID_OFFSET = 8;
	static final int FILE_BYTES_CHAIN_LAYER_SIZE_OFFSET = 16;

	/** {@code GnMemMappedSub} (header :2619-2631): 64 bytes, 8-byte aligned. */
	static final int MAPPED_SUB_BYTES = 64;
	static final int MAPPED_SUB_ALIGN = 8;
	static final int MAPPED_SUB_KIND_OFFSET = 0;
	static final int MAPPED_SUB_FLAGS_OFFSET = 4;
	static final int MAPPED_SUB_BLOCK_ID_OFFSET = 8;
	static final int MAPPED_SUB_SUB_INDEX_OFFSET = 12;
	static final int MAPPED_SUB_SUB_OFFSET_OFFSET = 16;
	static final int MAPPED_SUB_SUB_LENGTH_OFFSET = 24;
	static final int MAPPED_SUB_SOURCE_BASE_OFFSET = 32;
	static final int MAPPED_SUB_SOURCE_SPACE_ID_OFFSET = 40;
	static final int MAPPED_SUB_MAPPING_SCHEME_OFFSET = 44;
	static final int MAPPED_SUB_LENGTH_BITS_OFFSET = 48;
	static final int MAPPED_SUB_RESERVED_OFFSET = 56;
	/** {@code GnMemMappedSub.kind}: {@code 0 = BitMapped}, {@code 1 = ByteMapped}. */
	public static final int MAPPED_KIND_BIT_MAPPED = 0;
	public static final int MAPPED_KIND_BYTE_MAPPED = 1;
	/** {@code GN_MEM_MAPPED_FLAG_LENGTH_BITS}: {@code sub_length} counts bits. */
	public static final int MAPPED_FLAG_LENGTH_BITS = 1;

	/** First allocation of a scratch destination plane, in bytes. */
	private static final int SCRATCH_BYTES = 256;

	/* ---- U7 event queue / detail ABI (header ghidra_native_db.h :1915-1982, :2416-2439) ---- */

	/** {@code gn_event}: 48 bytes, 8-byte aligned; offsets per header :1915-1917. */
	static final int GN_EVENT_BYTES = 48;
	static final int GN_EVENT_ALIGN = 8;
	static final int EVENT_SEQ_OFFSET = 0;
	static final int EVENT_TYPE_OFFSET = 8;
	static final int EVENT_LEN_OFFSET = 12;
	static final int EVENT_TABLE_NUM_OFFSET = 16;
	static final int EVENT_KEY_OFFSET = 24;
	static final int EVENT_TXN_OFFSET = 32;
	static final int EVENT_DEPTH_OFFSET = 40;
	static final int EVENT_VISIBLE_OFFSET = 44;

	/** {@code GnMemEventDetail} (header :2422-2429): 48 bytes, 8-byte aligned. */
	static final int DETAIL_BYTES = 48;
	static final int DETAIL_ALIGN = 8;
	static final int DETAIL_SEQ_OFFSET = 0;
	static final int DETAIL_ADDR1_OFFSET = 8;
	static final int DETAIL_ADDR2_OFFSET = 16;
	static final int DETAIL_BLOCK_ID_OLD_OFFSET = 24;
	static final int DETAIL_BLOCK_ID_NEW_OFFSET = 32;

	/** Sentinel packed address meaning "no address" (header :1921, :2418). */
	public static final long GN_EVENT_NO_KEY = Long.MIN_VALUE;

	/** Event types dispatched by the memory shell (header :1905-1917). */
	public static final int GN_EV_RESTORED = 9;
	public static final int GN_EV_MEM_BLOCK_ADDED = 11;
	public static final int GN_EV_MEM_BLOCK_REMOVED = 12;
	public static final int GN_EV_MEM_BLOCK_CHANGED = 13;
	public static final int GN_EV_MEM_BLOCK_MOVED = 14;
	public static final int GN_EV_MEM_BLOCK_SPLIT = 15;
	public static final int GN_EV_MEM_BLOCKS_JOINED = 16;
	public static final int GN_EV_MEM_BYTES_CHANGED = 17;

	/** Code-change fact kinds owned by the kernel (#17/#18, DA180; header :2480). */
	public static final int GN_EV_CODE_BLOCK_ADDED = 18;
	public static final int GN_EV_CODE_RANGE_REMOVED = 19;
	public static final int GN_EV_CODE_ROW_REPLACED = 20;

	/** {@code gn_code_event_detail} (header :2469-2476): 48 bytes, 8-byte aligned. */
	static final int CODE_DETAIL_BYTES = 48;
	static final int CODE_DETAIL_ALIGN = 8;
	static final int CODE_DETAIL_SEQ_OFFSET = 0;
	static final int CODE_DETAIL_ADDR1_OFFSET = 8;
	static final int CODE_DETAIL_ADDR2_OFFSET = 16;
	static final int CODE_DETAIL_TABLE_NUM_OFFSET = 24;
	static final int CODE_DETAIL_ROW_KEY_OFFSET = 32;
	static final int CODE_DETAIL_FLAGS_OFFSET = 40;

	/** One queued event as read from {@code gn_event_poll}. */
	public record EventRecord(long seq, int type, int len, long tableNum, long key,
			long txn, int depth, int visible) {}

	/**
	 * Decode one raw 48-byte {@code GnEvent} into its record.
	 * @param buf segment holding the raw event
	 * @param offset byte offset of the event inside {@code buf}
	 * @return the event record
	 */
	private static EventRecord decodeEvent(MemorySegment buf, long offset) {
		return new EventRecord(
			buf.get(ValueLayout.JAVA_LONG, offset + EVENT_SEQ_OFFSET),
			buf.get(ValueLayout.JAVA_INT, offset + EVENT_TYPE_OFFSET),
			buf.get(ValueLayout.JAVA_INT, offset + EVENT_LEN_OFFSET),
			buf.get(ValueLayout.JAVA_LONG, offset + EVENT_TABLE_NUM_OFFSET),
			buf.get(ValueLayout.JAVA_LONG, offset + EVENT_KEY_OFFSET),
			buf.get(ValueLayout.JAVA_LONG, offset + EVENT_TXN_OFFSET),
			buf.get(ValueLayout.JAVA_INT, offset + EVENT_DEPTH_OFFSET),
			buf.get(ValueLayout.JAVA_INT, offset + EVENT_VISIBLE_OFFSET));
	}

	/**
	 * Representation-level decode of one packed event address: a space id in the high
	 * 16 bits and a 48-bit offset. No block or space semantics are inferred here.
	 * @param packed the packed address as carried in {@code detail.addr1/addr2}
	 * @return the space id and offset; bit 63 is simply part of the high field
	 */
	public record DecodedEventAddress(long spaceId, long offset) {}

	private static final long EVENT_OFFSET_MASK = 0x0000_FFFF_FFFF_FFFFL;

	/**
	 * Full parameters of one memory event, keyed by {@code gn_event.seq}. Addresses
	 * are kept packed; use {@link #decodeEventAddress(long)} to split them.
	 */
	public record EventDetail(long seq, long addr1, long addr2, long blockIdOld,
			long blockIdNew) {}

	/**
	 * Full parameters of one code event (kind 18/19/20) as read from
	 * {@code gn_code_event_detail}. Addresses stay packed; use
	 * {@link #decodeEventAddress(long)} to split them.
	 */
	public record CodeEventDetail(long seq, long addr1, long addr2, long tableNum,
			long rowKey, long flags) {}

	private static volatile NativeMemoryView instance;
	private static volatile boolean loadAttempted;

	private final String dllPath;
	private final int abi;
	private final MethodHandle memAttach;
	private final MethodHandle memReload;
	private final MethodHandle memDetach;
	private final MethodHandle memGetInto;
	private final MethodHandle memPutInto;
	private final MethodHandle memFileBytesHits;
	private final MethodHandle memSetBlockAddr;
	private final MethodHandle memSetSpanKeys;
	private final MethodHandle memInitGeneration;
	private final MethodHandle memInitIter;

	private final MethodHandle memEncodeBlockRowV3;
	private final MethodHandle memDecodeBlockRowV3;
	private final MethodHandle memEncodeSubRowV3;
	private final MethodHandle memDecodeSubRowV3;
	private final MethodHandle memSubBlockPlan;
	private final MethodHandle memSubBlockCommit;
	private final MethodHandle memSubBlockUpdateColumns;
	private final MethodHandle memSetAddrIndex;
	private final MethodHandle memFindBlock;
	private final MethodHandle memAddrSetRanges;
	private final MethodHandle memAddrIndexGeneration;
	private final MethodHandle memInvalidateCache;
	private final MethodHandle memGetBytesAt;
	private final MethodHandle memPutBytesAt;
	private final MethodHandle memStructPlan;
	private final MethodHandle memStructCommit;
	private final MethodHandle memStructAbort;
	private final MethodHandle memStructAddBlock;
	private final MethodHandle addrMapOpen;
	private final MethodHandle addrMapClose;
	private final MethodHandle memRebuildFromTables;
	private final MethodHandle memSetFileBytesChains;
	private final MethodHandle memHasFileBytesChains;
	private final MethodHandle memMappedSchemeEncode;
	private final MethodHandle memMappedRegister;
	private final MethodHandle memMappedResolve;
	private final MethodHandle memMappedUnmap;
	private final MethodHandle memMappedGet;
	private final MethodHandle memMappedPut;

	private final MethodHandle eventCountH;
	private final MethodHandle eventPoll;
	private final MethodHandle eventClear;
	private final MethodHandle eventsSetEnabled;
	private final MethodHandle eventsEnabled;
	private final MethodHandle eventSuppressedCount;
	private final MethodHandle memEventDetailH;
	private final MethodHandle codeCommitBlockAddedH;
	private final MethodHandle codeCommitRangeRemovedH;
	private final MethodHandle codeCommitRowReplacedH;
	private final MethodHandle codeEventDetailH;

	private final MethodHandle lastErrorH;
	private final ThreadLocal<Scratch> scratch = ThreadLocal.withInitial(Scratch::new);

	private volatile int lastErrorCode;
	private volatile String lastErrorText = "";

	private NativeMemoryView(String dllPath, int abi, SymbolLookup symbols)
			throws IllegalStateException {
		this.dllPath = dllPath;
		this.abi = abi;
		this.memAttach = NativeDll.bind(symbols, "gn_mem_attach", FunctionDescriptor.of(
			ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG, ValueLayout.JAVA_INT,
			ValueLayout.ADDRESS, ValueLayout.JAVA_INT));
		this.memReload = NativeDll.bind(symbols, "gn_mem_reload", FunctionDescriptor.of(
			ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG, ValueLayout.JAVA_INT,
			ValueLayout.ADDRESS, ValueLayout.JAVA_INT));
		this.memDetach = NativeDll.bind(symbols, "gn_mem_detach", FunctionDescriptor.of(
			ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG, ValueLayout.JAVA_INT));
		this.memGetInto = NativeDll.bind(symbols, "gn_mem_get_into", FunctionDescriptor.of(
			ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG, ValueLayout.JAVA_INT,
			ValueLayout.JAVA_LONG, ValueLayout.ADDRESS, ValueLayout.JAVA_LONG));
		this.memPutInto = NativeDll.bind(symbols, "gn_mem_put_into", FunctionDescriptor.of(
			ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG, ValueLayout.JAVA_INT,
			ValueLayout.JAVA_LONG, ValueLayout.ADDRESS, ValueLayout.JAVA_LONG));
		this.memFileBytesHits = NativeDll.bind(symbols, "gn_mem_file_bytes_hits",
			FunctionDescriptor.of(ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG));
		this.memSetBlockAddr = NativeDll.bind(symbols, "gn_mem_set_block_addr",
			FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
				ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
				ValueLayout.JAVA_INT));
		this.memSetSpanKeys = NativeDll.bind(symbols, "gn_mem_set_span_keys",
			FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
				ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_INT));
		this.memInitGeneration = NativeDll.bind(symbols, "gn_mem_initialized_generation",
			FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
				ValueLayout.ADDRESS));
		this.memInitIter = NativeDll.bind(symbols, "gn_mem_initialized_iter",
			FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
				ValueLayout.ADDRESS, ValueLayout.JAVA_INT, ValueLayout.ADDRESS,
				ValueLayout.ADDRESS));

		/* D1 shell wiring: ABI minor-2 exports (header ghidra_native_db.h :2051-2404). */
		this.memEncodeBlockRowV3 = NativeDll.bind(symbols, "gn_mem_encode_block_row_v3",
			FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS,
				ValueLayout.ADDRESS, ValueLayout.JAVA_INT, ValueLayout.ADDRESS));
		this.memDecodeBlockRowV3 = NativeDll.bind(symbols, "gn_mem_decode_block_row_v3",
			FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS,
				ValueLayout.JAVA_INT, ValueLayout.ADDRESS));
		this.memEncodeSubRowV3 = NativeDll.bind(symbols, "gn_mem_encode_sub_row_v3",
			FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS,
				ValueLayout.ADDRESS, ValueLayout.JAVA_INT, ValueLayout.ADDRESS));
		this.memDecodeSubRowV3 = NativeDll.bind(symbols, "gn_mem_decode_sub_row_v3",
			FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS,
				ValueLayout.JAVA_INT, ValueLayout.ADDRESS));
		this.memSubBlockPlan = NativeDll.bind(symbols, "gn_mem_sub_block_plan",
			FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
				ValueLayout.JAVA_LONG, ValueLayout.JAVA_BYTE, ValueLayout.JAVA_INT,
				ValueLayout.JAVA_LONG, ValueLayout.ADDRESS, ValueLayout.JAVA_INT,
				ValueLayout.ADDRESS));
		this.memSubBlockCommit = NativeDll.bind(symbols, "gn_mem_sub_block_commit",
			FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
				ValueLayout.JAVA_LONG, ValueLayout.ADDRESS, ValueLayout.JAVA_INT,
				ValueLayout.ADDRESS, ValueLayout.ADDRESS));
		this.memSubBlockUpdateColumns = NativeDll.bind(symbols,
			"gn_mem_sub_block_update_columns",
			FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
				ValueLayout.JAVA_LONG, ValueLayout.ADDRESS, ValueLayout.ADDRESS));
		this.memSetAddrIndex = NativeDll.bind(symbols, "gn_mem_set_addr_index",
			FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
				ValueLayout.ADDRESS, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT));
		this.memFindBlock = NativeDll.bind(symbols, "gn_mem_find_block",
			FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
				ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG, ValueLayout.ADDRESS));
		this.memAddrSetRanges = NativeDll.bind(symbols, "gn_mem_addr_set_ranges",
			FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
				ValueLayout.ADDRESS, ValueLayout.JAVA_INT, ValueLayout.ADDRESS,
				ValueLayout.ADDRESS));
		this.memAddrIndexGeneration = NativeDll.bind(symbols,
			"gn_mem_addr_index_generation",
			FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
				ValueLayout.ADDRESS));
		this.memInvalidateCache = NativeDll.bind(symbols, "gn_mem_invalidate_cache",
			FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
				ValueLayout.JAVA_INT));
		this.memGetBytesAt = NativeDll.bind(symbols, "gn_mem_get_bytes_at",
			FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
				ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG, ValueLayout.ADDRESS,
				ValueLayout.JAVA_INT, ValueLayout.ADDRESS));
		this.memPutBytesAt = NativeDll.bind(symbols, "gn_mem_put_bytes_at",
			FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
				ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG, ValueLayout.ADDRESS,
				ValueLayout.JAVA_INT, ValueLayout.ADDRESS));
		this.memStructPlan = NativeDll.bind(symbols, "gn_mem_struct_plan",
			FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
				ValueLayout.ADDRESS, ValueLayout.ADDRESS));
		this.memStructCommit = NativeDll.bind(symbols, "gn_mem_struct_commit",
			FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
				ValueLayout.JAVA_LONG, ValueLayout.ADDRESS));
		this.memStructAbort = NativeDll.bind(symbols, "gn_mem_struct_abort",
			FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
				ValueLayout.JAVA_LONG));
		this.memStructAddBlock = NativeDll.bind(symbols, "gn_mem_struct_add_block",
			FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
				ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG,
				ValueLayout.JAVA_LONG, ValueLayout.ADDRESS, ValueLayout.JAVA_INT,
				ValueLayout.ADDRESS, ValueLayout.JAVA_LONG, ValueLayout.ADDRESS,
				ValueLayout.ADDRESS, ValueLayout.ADDRESS));
		// C11 opens the address-map snapshot the block row's start key was encoded with for
		// the duration of one add. Opening it here instead of reusing the address-map client
		// keeps the call alive whenever the kernel itself is loaded, which is the only
		// precondition the add has beyond the row tables.
		this.addrMapOpen = NativeDll.bind(symbols, "gn_addr_map_open",
			FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS,
				ValueLayout.JAVA_INT, ValueLayout.ADDRESS));
		this.addrMapClose = NativeDll.bind(symbols, "gn_addr_map_close",
			FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG));
		this.memRebuildFromTables = NativeDll.bind(symbols, "gn_mem_rebuild_from_tables",
			FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
				ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG, ValueLayout.ADDRESS));
		this.memSetFileBytesChains = NativeDll.bind(symbols,
			"gn_mem_set_file_bytes_chains",
			FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
				ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_INT));
		this.memHasFileBytesChains = NativeDll.bind(symbols,
			"gn_mem_has_file_bytes_chains",
			FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
				ValueLayout.JAVA_INT));

		/* C5 mapped sub-block records (header :2587-2697). */
		this.memMappedSchemeEncode = NativeDll.bind(symbols, "gn_mem_mapped_scheme_encode",
			FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT,
				ValueLayout.JAVA_INT, ValueLayout.ADDRESS));
		this.memMappedRegister = NativeDll.bind(symbols, "gn_mem_mapped_register",
			FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
				ValueLayout.ADDRESS, ValueLayout.JAVA_INT));
		this.memMappedResolve = NativeDll.bind(symbols, "gn_mem_mapped_resolve",
			FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
				ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG, ValueLayout.ADDRESS,
				ValueLayout.ADDRESS));
		this.memMappedUnmap = NativeDll.bind(symbols, "gn_mem_mapped_unmap",
			FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
				ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG, ValueLayout.JAVA_INT,
				ValueLayout.ADDRESS));
		this.memMappedGet = NativeDll.bind(symbols, "gn_mem_mapped_get",
			FunctionDescriptor.of(ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG,
				ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG, ValueLayout.ADDRESS,
				ValueLayout.JAVA_LONG));
		this.memMappedPut = NativeDll.bind(symbols, "gn_mem_mapped_put",
			FunctionDescriptor.of(ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG,
				ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG, ValueLayout.ADDRESS,
				ValueLayout.JAVA_LONG));

		/* U7 event queue: header :1961-1982; uint8_t maps to JAVA_BYTE. */
		this.eventCountH = NativeDll.bind(symbols, "gn_event_count",
			FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
				ValueLayout.ADDRESS, ValueLayout.JAVA_BYTE));
		this.eventPoll = NativeDll.bind(symbols, "gn_event_poll",
			FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
				ValueLayout.ADDRESS, ValueLayout.JAVA_INT, ValueLayout.ADDRESS,
				ValueLayout.JAVA_BYTE));
		this.eventClear = NativeDll.bind(symbols, "gn_event_clear",
			FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG));
		this.eventsSetEnabled = NativeDll.bind(symbols, "gn_events_set_enabled",
			FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
				ValueLayout.JAVA_BYTE));
		this.eventsEnabled = NativeDll.bind(symbols, "gn_events_enabled",
			FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
				ValueLayout.ADDRESS));
		this.eventSuppressedCount = NativeDll.bind(symbols, "gn_event_suppressed_count",
			FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
				ValueLayout.ADDRESS));
		this.memEventDetailH = NativeDll.bind(symbols, "gn_mem_event_detail",
			FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
				ValueLayout.JAVA_LONG, ValueLayout.ADDRESS));
		this.codeCommitBlockAddedH = NativeDll.bind(symbols, "gn_code_commit_block_added",
			FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
				ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG,
				ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG, ValueLayout.ADDRESS));
		this.codeCommitRangeRemovedH = NativeDll.bind(symbols, "gn_code_commit_range_removed",
			FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
				ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG,
				ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG, ValueLayout.ADDRESS));
		this.codeCommitRowReplacedH = NativeDll.bind(symbols, "gn_code_commit_row_replaced",
			FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
				ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG,
				ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG, ValueLayout.ADDRESS));
		this.codeEventDetailH = NativeDll.bind(symbols, "gn_code_event_detail",
			FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
				ValueLayout.JAVA_LONG, ValueLayout.ADDRESS));

		this.lastErrorH = NativeDll.bind(symbols, "gn_last_error",
			FunctionDescriptor.of(ValueLayout.ADDRESS));
	}

	/* ==================== loading ==================== */

	/**
	 * Returns the process-wide client, or null when the kernel DLL with the {@code
	 * gn_mem_*} symbols is unavailable, is not the build this tree was compiled against,
	 * or speaks another ABI version (major or minor).
	 * <p>
	 * A null result is not an error: it means "stay on the Java path". The attempt is
	 * made once and its outcome remembered, so a missing DLL costs one failed load per
	 * process, never one per block.
	 * @return the client, or null
	 */
	public static NativeMemoryView tryLoad() {
		if (!loadAttempted) {
			synchronized (NativeMemoryView.class) {
				if (!loadAttempted) {
					instance = load();
					loadAttempted = true;
				}
			}
		}
		return instance;
	}

	private static NativeMemoryView load() {
		Arena arena = null;
		try {
			File dll = NativeDll.locate(DLL_NAME);
			if (dll == null || !NativeDll.verifyBuildId(dll, BUILD_ID_RESOURCE)) {
				Msg.debug(NativeMemoryView.class,
					"L1 native memory view: no usable DLL, staying on the Java path");
				return null;
			}
			arena = Arena.ofShared();
			SymbolLookup symbols = SymbolLookup.libraryLookup(dll.toPath(), arena);
			MethodHandle abiH = NativeDll.bind(symbols, "gn_abi_version",
				FunctionDescriptor.of(ValueLayout.JAVA_INT));
			int abi = (int) abiH.invokeExact();
			int major = abi >>> 16;
			int minor = abi & 0xffff;
			if (major != EXPECTED_MAJOR || minor != EXPECTED_MINOR) {
				Msg.debug(NativeMemoryView.class, "L1 native memory view: ABI 0x" +
					Integer.toHexString(abi) + " is not 0x" + Integer.toHexString(
						(EXPECTED_MAJOR << 16) | EXPECTED_MINOR) + " in " + dll);
				arena.close();
				return null;
			}
			NativeMemoryView view = new NativeMemoryView(dll.getAbsolutePath(), abi, symbols);
			Msg.info(NativeMemoryView.class, "L1 native memory view ACTIVE dll=" +
				dll.getAbsolutePath() + " abi=0x" + Integer.toHexString(abi));
			return view;
		}
		catch (Throwable t) {
			Msg.debug(NativeMemoryView.class, "L1 native memory view load failed: " + t);
			closeQuietly(arena);
			return null;
		}
	}

	private static void closeQuietly(Arena arena) {
		if (arena == null) {
			return;
		}
		try {
			arena.close();
		}
		catch (Throwable ignored) {
			// already failing
		}
	}

	/* ==================== image lifecycle ==================== */

	/**
	 * One sub-block as it crosses the ABI, i.e. one {@code GnMemSub}.
	 * @param kind wire sub-block kind: {@code 0} BitMapped, {@code 1} ByteMapped,
	 *   {@code 2} Buffer, {@code 3} Uninitialized, {@code 4} FileBytes (untouched layer),
	 *   {@code 5} ({@link #SUB_KIND_UNROUTED}) for a span with no chain window, or
	 *   {@code 6} ({@link #SUB_KIND_FILE_BYTES_LIVE}) for a written FileBytes layer
	 * @param chainId first node id of the {@code ChainedBuffer} that serves the span, or
	 *   {@code -1} for a span that has no chain
	 * @param byteLen span length in bytes, positive
	 * @param blockOffset block-relative offset of the span's first byte; the spans of
	 *   one image must start at 0, be contiguous and not overlap
	 * @param chainBase offset inside {@code chainId} of the span's first byte: {@code 0}
	 *   for a Buffer or Uninitialized span, the {@code fileBytesOffset} for a FileBytes
	 *   segment (each layer's segment restarts at its own offset), the mapped block's
	 *   offset for a mapped span
	 */
	public record SubSpec(int kind, int chainId, long byteLen, long blockOffset,
			long chainBase) {

		/**
		 * A span whose window starts at the chain's first byte, which is every Buffer,
		 * Uninitialized and mapped span: {@code chainBase} is {@code 0}.
		 * @param kind persisted sub-block type
		 * @param chainId chain holding the bytes, or {@code -1}
		 * @param byteLen span length in bytes
		 * @param blockOffset block-relative offset of the span
		 */
		public SubSpec(int kind, int chainId, long byteLen, long blockOffset) {
			this(kind, chainId, byteLen, blockOffset, 0L);
		}
	}

	/**
	 * One initialized segment as served by {@link #initializedSegments(long)}:
	 * the image of one {@code GnMemInitSeg}. The key range is opaque to the
	 * kernel -- Java computed it with its single address-map implementation
	 * when the block's image was pushed (DA123 route C); the offset range is
	 * the same span in space coordinates.
	 * @param keyLo first long key of the span (inclusive)
	 * @param keyHi one past the last long key of the span (exclusive)
	 * @param offLo space offset of the span's first byte
	 * @param offHi space offset one past the span's last byte
	 * @param spaceId address-space id of the block
	 * @param perm block permissions packed {@code read=1 | write=2 | execute=4}
	 * @param blockId Java memory-block id the span belongs to
	 */
	public record InitSegment(long keyLo, long keyHi, long offLo, long offHi,
			int spaceId, int perm, int blockId) {
	}

	/** {@code GnMemBlockDesc} (header :2077-2089): 32 bytes, 8-byte aligned. */
	public record AddrBlockDesc(int blockId, int spaceId, long baseOffset, long length,
			int perm, int flags) {
	}

	/** {@code GnMemAddrBlock} (header :2091-2102): 48 bytes, 8-byte aligned. */
	public record AddrBlockHit(boolean found, boolean signedSpace, int blockId, int spaceId,
			long baseOffset, long length, long blockOffset, int perm, int flags) {
	}

	/** {@code GnMemAddrRange} (header :2105-2112): 32 bytes, 8-byte aligned. */
	public record AddrRange(int spaceId, long lo, long hi, int blockCount) {
	}

	/** {@code GnCrossReadResult} (header :2149-2164): count, loop outcome, end address. */
	public record CrossReadResult(long count, int status, long endAddr) {
	}

	/** {@code gn_mem_file_bytes_chain} (header :2380-2385): 24 bytes, 8-byte aligned. */
	public record FileBytesChain(int layer, int originalChainId, int layeredChainId,
			long layerSize) {
	}

	/**
	 * One mapped sub-block record as it crosses the ABI ({@code GnMemMappedSub},
	 * header :2619-2631): 64 bytes, 8-byte aligned.
	 * @param kind {@link #MAPPED_KIND_BIT_MAPPED} or {@link #MAPPED_KIND_BYTE_MAPPED}
	 * @param flags {@link #MAPPED_FLAG_LENGTH_BITS} or 0
	 * @param blockId Java memory-block id owning the mapped sub-block
	 * @param subIndex index of the sub-block in the owning block's sub-block list
	 * @param subOffset block-relative offset of the mapped sub-block
	 * @param subLength mapped view length in bytes
	 * @param sourceBase source address offset the sub-block maps from
	 * @param sourceSpaceId source address-space id
	 * @param mappingScheme persisted byte-mapping scheme, 0 for a bit-mapped sub-block
	 * @param lengthBits bit-mapped view length in bits, 0 for a byte-mapped sub-block
	 */
	public record MappedSub(int kind, int flags, int blockId, int subIndex, long subOffset,
			long subLength, long sourceBase, int sourceSpaceId, int mappingScheme,
			long lengthBits) {
	}

	/**
	 * Push the image of {@code blockId}, replacing any image already attached for it.
	 * @param manager native manager handle ({@code BufferMgr.getNativeHandle()})
	 * @param blockId Java memory-block id
	 * @param subs the block's complete sub-block list, in any order
	 * @return true when the kernel accepted the image; on false see {@link #lastError()}
	 */
	public boolean attach(long manager, int blockId, SubSpec[] subs) {
		return putImage(true, manager, blockId, subs);
	}

	/**
	 * Rebuild the image of {@code blockId} after a structural change ({@code split},
	 * {@code join}, {@code convert}, {@code initialize}). A full replace rather than a
	 * patch: the pushed layout is the authority, and a rebuild cannot drift from it. A
	 * refused reload leaves the previous image in place.
	 * @param manager native manager handle
	 * @param blockId Java memory-block id
	 * @param subs the block's complete sub-block list, in any order
	 * @return true when the kernel accepted the image; on false see {@link #lastError()}
	 */
	public boolean reload(long manager, int blockId, SubSpec[] subs) {
		return putImage(false, manager, blockId, subs);
	}

	private boolean putImage(boolean attach, long manager, int blockId, SubSpec[] subs) {
		if (subs == null) {
			failLocally(GN_MEM_ILLEGAL_ARG);
			return false;
		}
		for (SubSpec sub : subs) {
			if (sub == null) {
				failLocally(GN_MEM_ILLEGAL_ARG);
				return false;
			}
		}
		try (Arena arena = Arena.ofConfined()) {
			MemorySegment array = encode(arena, subs);
			int status = attach ? callAttach(manager, blockId, array, subs.length)
					: callReload(manager, blockId, array, subs.length);
			if (status != GN_OK) {
				failFromKernel(status);
				return false;
			}
			succeed();
			return true;
		}
		catch (IllegalStateException e) {
			Msg.debug(NativeMemoryView.class, "gn_mem_attach failed: " + e);
			failLocally(GN_MEM_INTERNAL);
			return false;
		}
	}

	/**
	 * Drop the image of {@code blockId}; reads of it then report {@code -2}. Idempotent,
	 * because the block tree is torn down in arbitrary order and a missing image already
	 * means "reads fall back to Java".
	 * @param manager native manager handle
	 * @param blockId Java memory-block id
	 * @return true when the kernel accepted the request; on false see
	 *   {@link #lastError()}
	 */
	public boolean detach(long manager, int blockId) {
		try {
			int status = callDetach(manager, blockId);
			if (status != GN_OK) {
				failFromKernel(status);
				return false;
			}
			succeed();
			return true;
		}
		catch (IllegalStateException e) {
			Msg.debug(NativeMemoryView.class, "gn_mem_detach failed: " + e);
			failLocally(GN_MEM_INTERNAL);
			return false;
		}
	}

	/* ==================== U5 FileBytes layer records ==================== */

	/**
	 * Records the layered chains of one attached FileBytes block (U5). The kernel reads a
	 * FileBytes span from the chain its image names (the original) and writes it into the
	 * layered chain, prefilling newly allocated nodes from the original; this call only says
	 * which existing chains belong to which layer and never computes that prefill in Java.
	 * <p>
	 * The record is mirror state: attach, reload and detach drop it, so the shell must push
	 * it again after either. The kernel validates the array (strictly ascending layers,
	 * non-negative and distinct chain ids, positive layer sizes equal to both chain lengths,
	 * block attached, every matching span inside its layer) and answers {@code -2} for a
	 * violation, leaving the previously accepted record in place. An empty array clears it.
	 * @param manager native manager handle
	 * @param blockId Java memory-block id
	 * @param chains the layer records in strictly ascending layer order, or an empty array
	 *   to clear
	 * @return true when the kernel accepted the records; on false see {@link #lastError()}
	 */
	public boolean setFileBytesChains(long manager, int blockId, FileBytesChain[] chains) {
		if (chains == null) {
			failLocally(GN_MEM_ILLEGAL_ARG);
			return false;
		}
		for (FileBytesChain chain : chains) {
			if (chain == null) {
				failLocally(GN_MEM_ILLEGAL_ARG);
				return false;
			}
		}
		try (Arena arena = Arena.ofConfined()) {
			int count = chains.length;
			MemorySegment array = count == 0 ? MemorySegment.NULL
					: arena.allocate((long) count * FILE_BYTES_CHAIN_BYTES,
						FILE_BYTES_CHAIN_ALIGN);
			for (int i = 0; i < count; i++) {
				FileBytesChain chain = chains[i];
				long at = (long) i * FILE_BYTES_CHAIN_BYTES;
				array.set(ValueLayout.JAVA_INT_UNALIGNED,
					at + FILE_BYTES_CHAIN_LAYER_OFFSET, chain.layer());
				array.set(ValueLayout.JAVA_INT_UNALIGNED,
					at + FILE_BYTES_CHAIN_ORIGINAL_CHAIN_ID_OFFSET, chain.originalChainId());
				array.set(ValueLayout.JAVA_INT_UNALIGNED,
					at + FILE_BYTES_CHAIN_LAYERED_CHAIN_ID_OFFSET, chain.layeredChainId());
				array.set(ValueLayout.JAVA_LONG_UNALIGNED,
					at + FILE_BYTES_CHAIN_LAYER_SIZE_OFFSET, chain.layerSize());
			}
			int status = (int) memSetFileBytesChains.invokeExact(manager, blockId, array, count);
			if (status != GN_OK) {
				failFromKernel(status);
				return false;
			}
			succeed();
			return true;
		}
		catch (Throwable t) {
			throw new IllegalStateException("gn_mem_set_file_bytes_chains: " + t, t);
		}
	}

	/**
	 * Whether the attached block currently carries FileBytes layer records (U5). A probe,
	 * not a guarantee: a span whose layer has no record stays on the Java path.
	 * @param manager native manager handle
	 * @param blockId Java memory-block id
	 * @return 1 when records are present, 0 when none (including an unattached block), or
	 *   {@code -1} when the call failed (see {@link #lastError()})
	 */
	public int hasFileBytesChains(long manager, int blockId) {
		try {
			int status = (int) memHasFileBytesChains.invokeExact(manager, blockId);
			if (status < 0) {
				failFromKernel(status);
				return status;
			}
			succeed();
			return status;
		}
		catch (Throwable t) {
			throw new IllegalStateException("gn_mem_has_file_bytes_chains: " + t, t);
		}
	}

	/* ==================== C5 mapped sub-block records ==================== */

	/**
	 * Records the mapped sub-blocks of the attached block (C5). The kernel resolves reads
	 * and writes of a mapped span through these records: a mapped span without a covering
	 * record is refused with {@code -12} (unserved), a re-entering chain with {@code -21},
	 * an illegal scheme or kind with {@code -22}, and an address leaving the source extent
	 * with {@code -23}.
	 * <p>
	 * The records are mirror state: every attach, reload and detach of the block drops
	 * them, so the shell must push them again after every successful image push. The
	 * kernel validates the whole array and answers {@code -2} for a violation, leaving the
	 * previously accepted records in place. An empty array clears the whole handle's
	 * records, not one block's, so the shell must not call this with no sub-blocks.
	 * @param manager native manager handle
	 * @param subs the mapped sub-block records, all belonging to attached blocks
	 * @return true when the kernel accepted the records; on false see {@link #lastError()}
	 */
	public boolean setMappedSubs(long manager, MappedSub[] subs) {
		if (subs == null) {
			failLocally(GN_MEM_ILLEGAL_ARG);
			return false;
		}
		for (MappedSub sub : subs) {
			if (sub == null) {
				failLocally(GN_MEM_ILLEGAL_ARG);
				return false;
			}
		}
		try (Arena arena = Arena.ofConfined()) {
			int count = subs.length;
			MemorySegment array = count == 0 ? MemorySegment.NULL
					: arena.allocate((long) count * MAPPED_SUB_BYTES, MAPPED_SUB_ALIGN);
			for (int i = 0; i < count; i++) {
				MappedSub sub = subs[i];
				long at = (long) i * MAPPED_SUB_BYTES;
				array.set(ValueLayout.JAVA_INT_UNALIGNED, at + MAPPED_SUB_KIND_OFFSET,
					sub.kind());
				array.set(ValueLayout.JAVA_INT_UNALIGNED, at + MAPPED_SUB_FLAGS_OFFSET,
					sub.flags());
				array.set(ValueLayout.JAVA_INT_UNALIGNED, at + MAPPED_SUB_BLOCK_ID_OFFSET,
					sub.blockId());
				array.set(ValueLayout.JAVA_INT_UNALIGNED, at + MAPPED_SUB_SUB_INDEX_OFFSET,
					sub.subIndex());
				array.set(ValueLayout.JAVA_LONG_UNALIGNED, at + MAPPED_SUB_SUB_OFFSET_OFFSET,
					sub.subOffset());
				array.set(ValueLayout.JAVA_LONG_UNALIGNED, at + MAPPED_SUB_SUB_LENGTH_OFFSET,
					sub.subLength());
				array.set(ValueLayout.JAVA_LONG_UNALIGNED, at + MAPPED_SUB_SOURCE_BASE_OFFSET,
					sub.sourceBase());
				array.set(ValueLayout.JAVA_INT_UNALIGNED,
					at + MAPPED_SUB_SOURCE_SPACE_ID_OFFSET, sub.sourceSpaceId());
				array.set(ValueLayout.JAVA_INT_UNALIGNED,
					at + MAPPED_SUB_MAPPING_SCHEME_OFFSET, sub.mappingScheme());
				array.set(ValueLayout.JAVA_LONG_UNALIGNED,
					at + MAPPED_SUB_LENGTH_BITS_OFFSET, sub.lengthBits());
				array.set(ValueLayout.JAVA_LONG_UNALIGNED, at + MAPPED_SUB_RESERVED_OFFSET,
					0L);
			}
			int status = (int) memMappedRegister.invokeExact(manager, array, count);
			if (status != GN_OK) {
				failFromKernel(status);
				return false;
			}
			succeed();
			return true;
		}
		catch (Throwable t) {
			throw new IllegalStateException("gn_mem_mapped_register: " + t, t);
		}
	}

	/* ==================== reads ==================== */

	/**
	 * Read {@code len} bytes at block-relative {@code offset} into {@code dst} at
	 * {@code dstOff}, resolving the sub-block spans in the kernel.
	 * <p>
	 * The block end clamps silently, like the Java path's own {@code Math.min}: a
	 * request that overruns returns the tail length, a request that starts at or past
	 * the end returns {@code 0}, and neither is an error. A {@code Buffer} or {@code
	 * FileBytes} span is served from its own chain; an image that cannot serve the
	 * range at all (a mapped span anywhere in it, a segment past 2 GiB, an unattached
	 * block, a stale chain) returns a negative code instead.
	 * @param manager native manager handle
	 * @param blockId Java memory-block id
	 * @param offset block-relative offset of the first byte
	 * @param dst destination array
	 * @param dstOff index in {@code dst} to start at
	 * @param len number of bytes asked for
	 * @return the number of bytes written, or a negative mem code
	 */
	public int getInto(long manager, int blockId, long offset, byte[] dst, int dstOff, int len) {
		if (dstOff < 0 || len < 0) {
			failLocally(GN_MEM_ILLEGAL_ARG);
			return GN_MEM_ILLEGAL_ARG;
		}
		if (len == 0) {
			// A zero-length read is legal with a null destination: the kernel accepts a
			// NULL out exactly when len == 0, never forms a slice from it and never
			// writes, so no plane is allocated here and dst is never touched. The
			// downcall still runs, because the kernel gates the handle and the block
			// before the length, so a dead handle (-1) or an unattached block (-2) keeps
			// its own answer instead of being masked by a local short-circuit.
			return zeroLength(manager, blockId, offset);
		}
		if (dst == null || dstOff > dst.length || len > dst.length - dstOff) {
			failLocally(GN_MEM_ILLEGAL_ARG);
			return GN_MEM_ILLEGAL_ARG;
		}
		try {
			// The kernel copies in machine words and refuses anything else, so the plane
			// is explicitly 8-byte aligned rather than left to the arena's default.
			MemorySegment out = scratch().outAtLeast(len);
			long count = callGetInto(manager, blockId, offset, out, len);
			if (count < 0) {
				failFromKernel((int) count);
				return (int) count;
			}
			if (count > len) {
				// A count past the request would be a contract violation, and copying it
				// would read past the plane; refuse instead of trusting it.
				Msg.debug(NativeMemoryView.class, "gn_mem_get_into returned " + count +
					" bytes for a request of " + len);
				failLocally(GN_MEM_INTERNAL);
				return GN_MEM_INTERNAL;
			}
			if (count > 0) {
				MemorySegment.copy(out, 0L, MemorySegment.ofArray(dst), dstOff, count);
			}
			succeed();
			return (int) count;
		}
		catch (IllegalStateException e) {
			Msg.debug(NativeMemoryView.class, "gn_mem_get_into failed: " + e);
			failLocally(GN_MEM_INTERNAL);
			return GN_MEM_INTERNAL;
		}
	}

	/**
	 * Write {@code len} bytes from {@code src} at {@code srcOff} into the block-relative
	 * {@code offset}, resolving the sub-block spans in the kernel.  This is the write
	 * mirror of {@link #getInto}: the block end clamps silently, a write that straddles
	 * a seam lands in each span's own chain, and a span the kernel must not write
	 * ({@code FileBytes}, {@code Uninitialized}, mapped) is refused with
	 * {@link #GN_MEM_NOT_IN_BLOCK} before anything is stored — the kernel remembers one
	 * chain per span, and for {@code FileBytes} bytes that chain is the original rather
	 * than the layered one the shell writes, so refusing is the only honest answer
	 * until the image can name both chains (T5).
	 * @param manager native manager handle
	 * @param blockId Java memory-block id
	 * @param offset block-relative offset of the first byte
	 * @param src source array
	 * @param srcOff index in {@code src} to start at
	 * @param len number of bytes asked for
	 * @return the number of bytes stored, or a negative mem code
	 */
	public int putInto(long manager, int blockId, long offset, byte[] src, int srcOff, int len) {
		if (srcOff < 0 || len < 0) {
			failLocally(GN_MEM_ILLEGAL_ARG);
			return GN_MEM_ILLEGAL_ARG;
		}
		if (len == 0) {
			// Same shape as the getInto zero arm: no plane, no dereference, but the call
			// still runs so the kernel's handle and block gates decide the answer.
			return zeroLengthPut(manager, blockId, offset);
		}
		if (src == null || srcOff > src.length || len > src.length - srcOff) {
			failLocally(GN_MEM_ILLEGAL_ARG);
			return GN_MEM_ILLEGAL_ARG;
		}
		try {
			MemorySegment in = scratch().outAtLeast(len);
			MemorySegment.copy(MemorySegment.ofArray(src), srcOff, in, 0L, len);
			long count = callPutInto(manager, blockId, offset, in, len);
			if (count < 0) {
				failFromKernel((int) count);
				return (int) count;
			}
			if (count > len) {
				// A count past the request would be a contract violation; refuse instead
				// of trusting it. Nothing was copied back, so the caller's byte[] is intact.
				Msg.debug(NativeMemoryView.class, "gn_mem_put_into returned " + count +
					" bytes for a request of " + len);
				failLocally(GN_MEM_INTERNAL);
				return GN_MEM_INTERNAL;
			}
			succeed();
			return (int) count;
		}
		catch (IllegalStateException e) {
			Msg.debug(NativeMemoryView.class, "gn_mem_put_into failed: " + e);
			failLocally(GN_MEM_INTERNAL);
			return GN_MEM_INTERNAL;
		}
	}

	/**
	 * The {@code len == 0} arm of {@link #putInto}: no plane is allocated and the source is
	 * never dereferenced, but the call is still made so the kernel's handle and block gates
	 * decide the answer.
	 * @param manager native manager handle
	 * @param blockId Java block id
	 * @param offset block-relative offset of the (empty) range
	 * @return {@code 0}, or the kernel's code when the handle or the block is refused
	 */
	private int zeroLengthPut(long manager, int blockId, long offset) {
		try {
			long count = callPutInto(manager, blockId, offset, MemorySegment.NULL, 0L);
			if (count < 0) {
				failFromKernel((int) count);
				return (int) count;
			}
			succeed();
			return 0;
		}
		catch (IllegalStateException e) {
			Msg.debug(NativeMemoryView.class, "gn_mem_put_into failed: " + e);
			failLocally(GN_MEM_INTERNAL);
			return GN_MEM_INTERNAL;
		}
	}

	/**
	 * The {@code len == 0} arm of {@link #getInto}: no plane is allocated and the
	 * destination is never dereferenced, but the call is still made so the kernel's
	 * handle and block gates decide the answer.
	 * @param manager native manager handle
	 * @param blockId Java block id
	 * @param offset block-relative offset of the (empty) range
	 * @return {@code 0}, or the kernel's code when the handle or the block is refused
	 */
	private int zeroLength(long manager, int blockId, long offset) {
		try {
			long count = callGetInto(manager, blockId, offset, MemorySegment.NULL, 0L);
			if (count < 0) {
				failFromKernel((int) count);
				return (int) count;
			}
			succeed();
			return 0;
		}
		catch (IllegalStateException e) {
			Msg.debug(NativeMemoryView.class, "gn_mem_get_into failed: " + e);
			failLocally(GN_MEM_INTERNAL);
			return GN_MEM_INTERNAL;
		}
	}

	/**
	 * Bytes that reads of this handle took from {@code FileBytes} sub-blocks: the M1
	 * coverage counter. Since ABI {@code 0x00010001} the kernel serves those bytes, so
	 * this is what the Java side compares with its own path to prove the kernel returns
	 * the same content, not a count of a hole. Cumulative for the life of the manager,
	 * and {@code 0} for a handle that is gone, because this is a query and not an
	 * operation.
	 * @param manager native manager handle
	 * @return the number of bytes a read took from {@code FileBytes} spans
	 */
	public long fileBytesHits(long manager) {
		try {
			long hits = callFileBytesHits(manager);
			succeed();
			return hits;
		}
		catch (IllegalStateException e) {
			Msg.debug(NativeMemoryView.class, "gn_mem_file_bytes_hits failed: " + e);
			failLocally(GN_MEM_INTERNAL);
			return 0L;
		}
	}

	/* ==================== initialized projection (DA123 route C) ==================== */

	/**
	 * Push one attached block's address facts: the space it lives in, the
	 * space offset of its first byte, and its permissions packed
	 * {@code read=1 | write=2 | execute=4}. Together with
	 * {@link #setSpanKeys(long, int, long[])} this enrols the block's
	 * Buffer/FileBytes spans in the {@link #initializedSegments(long)}
	 * projection; the kernel derives nothing, it only stores what Java --
	 * the single owner of address semantics -- computed.
	 * @param manager native manager handle
	 * @param blockId an attached block id
	 * @param spaceId {@code block.getStartAddress().getAddressSpace().getSpaceID()}
	 * @param baseOffset {@code block.getStartAddress().getOffset()}
	 * @param perm packed permissions, {@code 0..7}
	 * @return true when the kernel accepted the facts; on false see {@link #lastError()}
	 */
	public boolean setBlockAddr(long manager, int blockId, int spaceId, long baseOffset,
			int perm) {
		try {
			int status = (int) memSetBlockAddr.invokeExact(manager, blockId, spaceId,
				baseOffset, perm);
			if (status != GN_OK) {
				failFromKernel(status);
				return false;
			}
			succeed();
			return true;
		}
		catch (Throwable t) {
			throw new IllegalStateException("gn_mem_set_block_addr: " + t, t);
		}
	}

	/**
	 * Push one attached block's per-span key ranges, interleaved
	 * {@code [keyLo0, keyHi0, keyLo1, keyHi1, ...]} aligned with the
	 * sub-block image in block-offset order (the order pushed by
	 * {@link #attach}/{@link #reload}). Each pair is
	 * {@code [getKey(firstByte), getKey(lastByte) + 1)} as computed by
	 * Java's address map. A reload clears the pushed ranges; until they
	 * are pushed again the block is absent from the projection rather
	 * than served stale.
	 * @param manager native manager handle
	 * @param blockId an attached block id
	 * @param spanKeys interleaved lo/hi key range per span
	 * @return true when the kernel accepted the ranges; on false see {@link #lastError()}
	 */
	public boolean setSpanKeys(long manager, int blockId, long[] spanKeys) {
		if (spanKeys == null || (spanKeys.length & 1) != 0) {
			failLocally(GN_MEM_ILLEGAL_ARG);
			return false;
		}
		try (Arena arena = Arena.ofConfined()) {
			int count = spanKeys.length / 2;
			MemorySegment array = count == 0 ? MemorySegment.NULL
					: arena.allocate((long) count * SPAN_KEY_BYTES, SEG_ALIGN);
			for (int i = 0; i < count; i++) {
				long at = (long) i * SPAN_KEY_BYTES;
				array.set(ValueLayout.JAVA_LONG_UNALIGNED, at, spanKeys[2 * i]);
				array.set(ValueLayout.JAVA_LONG_UNALIGNED, at + 8, spanKeys[2 * i + 1]);
			}
			int status = (int) memSetSpanKeys.invokeExact(manager, blockId, array, count);
			if (status != GN_OK) {
				failFromKernel(status);
				return false;
			}
			succeed();
			return true;
		}
		catch (Throwable t) {
			throw new IllegalStateException("gn_mem_set_span_keys: " + t, t);
		}
	}

	/**
	 * The mirror's mutation generation: it moves on every attach, reload,
	 * detach and projection push, and is unchanged between them. Compare
	 * it around a count/fetch pair (as {@link #initializedSegments(long)}
	 * does) to know the projection did not move mid-read.
	 * @param manager native manager handle
	 * @return the generation, or {@code -1} when the call failed (see {@link #lastError()})
	 */
	public long initializedGeneration(long manager) {
		try (Arena arena = Arena.ofConfined()) {
			MemorySegment out = arena.allocate(ValueLayout.JAVA_LONG);
			int status = (int) memInitGeneration.invokeExact(manager, out);
			if (status != GN_OK) {
				failFromKernel(status);
				return -1L;
			}
			succeed();
			return out.get(ValueLayout.JAVA_LONG, 0L);
		}
		catch (Throwable t) {
			throw new IllegalStateException("gn_mem_initialized_generation: " + t, t);
		}
	}

	/**
	 * All initialized segments of this manager's mirror -- the Buffer and
	 * FileBytes spans of every block carrying both address facts and span
	 * keys -- sorted by key range, or an empty list when the projection
	 * kept moving across three attempts (check {@link #lastError()}), the
	 * handle is invalid, or nothing is enrolled. The fetch is generation-
	 * guarded: count and copy happen under one generation reading, and a
	 * mismatch retries instead of handing back a torn set.
	 * @param manager native manager handle
	 * @return the segments, never null
	 */
	public java.util.List<InitSegment> initializedSegments(long manager) {
		for (int attempt = 0; attempt < 3; attempt++) {
			long genBefore = initializedGeneration(manager);
			if (genBefore < 0) {
				return java.util.List.of();
			}
			try (Arena arena = Arena.ofConfined()) {
				MemorySegment totalSeg = arena.allocate(ValueLayout.JAVA_INT);
				MemorySegment writtenSeg = arena.allocate(ValueLayout.JAVA_INT);
				int status = (int) memInitIter.invokeExact(manager, MemorySegment.NULL, 0,
					totalSeg, writtenSeg);
				if (status != GN_OK) {
					failFromKernel(status);
					return java.util.List.of();
				}
				int total = totalSeg.get(ValueLayout.JAVA_INT, 0L);
				if (total < 0 || total > MAX_SEGMENTS) {
					Msg.debug(NativeMemoryView.class,
						"gn_mem_initialized_iter reported an implausible total: " + total);
					failLocally(GN_MEM_INTERNAL);
					return java.util.List.of();
				}
				if (total == 0) {
					if (initializedGeneration(manager) == genBefore) {
						succeed();
						return java.util.List.of();
					}
					continue;
				}
				MemorySegment array =
					arena.allocate((long) total * SEG_BYTES, SEG_ALIGN);
				status = (int) memInitIter.invokeExact(manager, array, total, totalSeg,
					writtenSeg);
				if (status != GN_OK) {
					failFromKernel(status);
					return java.util.List.of();
				}
				int written = writtenSeg.get(ValueLayout.JAVA_INT, 0L);
				if (written != total) {
					continue; // the set moved under us; retry whole
				}
				if (initializedGeneration(manager) != genBefore) {
					continue;
				}
				java.util.List<InitSegment> segments = new java.util.ArrayList<>(total);
				for (int i = 0; i < total; i++) {
					long at = (long) i * SEG_BYTES;
					segments.add(new InitSegment(
						array.get(ValueLayout.JAVA_LONG_UNALIGNED, at + SEG_KEY_LO_OFFSET),
						array.get(ValueLayout.JAVA_LONG_UNALIGNED, at + SEG_KEY_HI_OFFSET),
						array.get(ValueLayout.JAVA_LONG_UNALIGNED, at + SEG_OFF_LO_OFFSET),
						array.get(ValueLayout.JAVA_LONG_UNALIGNED, at + SEG_OFF_HI_OFFSET),
						array.get(ValueLayout.JAVA_INT_UNALIGNED, at + SEG_SPACE_ID_OFFSET),
						array.get(ValueLayout.JAVA_BYTE, at + SEG_PERM_OFFSET),
						array.get(ValueLayout.JAVA_INT_UNALIGNED, at + SEG_BLOCK_ID_OFFSET)));
				}
				succeed();
				return segments;
			}
			catch (Throwable t) {
				throw new IllegalStateException("gn_mem_initialized_iter: " + t, t);
			}
		}
		Msg.debug(NativeMemoryView.class,
			"initialized projection kept moving; returning empty");
		failLocally(GN_MEM_INTERNAL);
		return java.util.List.of();
	}

	/* ==================== U2 address index ==================== */

	/**
	 * Replace the whole address index of this manager atomically: the block descriptors
	 * are copied out of the window before the call returns. Any invalid descriptor
	 * (zero length, unknown flag bit, ordering, overlap) rejects the push and leaves
	 * the previous index and its generation untouched.
	 * @param manager native manager handle
	 * @param blocks block descriptors in any order; the kernel requires strictly
	 *   ascending, non-overlapping (space_id, base_offset) order
	 * @param generationHint reserved; pass {@code 0}
	 * @return true when the kernel accepted the index; on false see {@link #lastError()}
	 */
	public boolean setAddrIndex(long manager, AddrBlockDesc[] blocks, int generationHint) {
		if (blocks == null) {
			failLocally(GN_MEM_ILLEGAL_ARG);
			return false;
		}
		for (AddrBlockDesc desc : blocks) {
			if (desc == null) {
				failLocally(GN_MEM_ILLEGAL_ARG);
				return false;
			}
		}
		try (Arena arena = Arena.ofConfined()) {
			int count = blocks.length;
			MemorySegment array = count == 0 ? MemorySegment.NULL
					: arena.allocate((long) count * BLOCK_DESC_BYTES, BLOCK_DESC_ALIGN);
			for (int i = 0; i < count; i++) {
				AddrBlockDesc desc = blocks[i];
				long at = (long) i * BLOCK_DESC_BYTES;
				array.set(ValueLayout.JAVA_INT_UNALIGNED, at + BLOCK_DESC_BLOCK_ID_OFFSET,
					desc.blockId());
				array.set(ValueLayout.JAVA_INT_UNALIGNED, at + BLOCK_DESC_SPACE_ID_OFFSET,
					desc.spaceId());
				array.set(ValueLayout.JAVA_LONG_UNALIGNED, at + BLOCK_DESC_BASE_OFFSET_OFFSET,
					desc.baseOffset());
				array.set(ValueLayout.JAVA_LONG_UNALIGNED, at + BLOCK_DESC_LENGTH_OFFSET,
					desc.length());
				array.set(ValueLayout.JAVA_INT_UNALIGNED, at + BLOCK_DESC_PERM_OFFSET,
					desc.perm());
				array.set(ValueLayout.JAVA_INT_UNALIGNED, at + BLOCK_DESC_FLAGS_OFFSET,
					desc.flags());
			}
			int status = (int) memSetAddrIndex.invokeExact(manager, array, count,
				generationHint);
			if (status != GN_OK) {
				failFromKernel(status);
				return false;
			}
			succeed();
			return true;
		}
		catch (Throwable t) {
			throw new IllegalStateException("gn_mem_set_addr_index: " + t, t);
		}
	}

	/**
	 * Pure address to block lookup against the pushed address index. A miss
	 * ({@code found=false, blockId=-1}) is success, not an error.
	 * @param manager native manager handle
	 * @param spaceId address-space id of the query
	 * @param offset offset of the query inside the space
	 * @return the kernel answer, or null when the call failed (see {@link #lastError()})
	 */
	public AddrBlockHit findBlock(long manager, int spaceId, long offset) {
		try (Arena arena = Arena.ofConfined()) {
			MemorySegment out = arena.allocate(ADDR_BLOCK_BYTES, ADDR_BLOCK_ALIGN);
			int status = (int) memFindBlock.invokeExact(manager, spaceId, offset, out);
			if (status != GN_OK) {
				failFromKernel(status);
				return null;
			}
			succeed();
			return new AddrBlockHit(
				out.get(ValueLayout.JAVA_BYTE, ADDR_BLOCK_FOUND_OFFSET) != 0,
				out.get(ValueLayout.JAVA_BYTE, ADDR_BLOCK_SIGNED_SPACE_OFFSET) != 0,
				out.get(ValueLayout.JAVA_INT_UNALIGNED, ADDR_BLOCK_BLOCK_ID_OFFSET),
				out.get(ValueLayout.JAVA_INT_UNALIGNED, ADDR_BLOCK_SPACE_ID_OFFSET),
				out.get(ValueLayout.JAVA_LONG_UNALIGNED, ADDR_BLOCK_BASE_OFFSET_OFFSET),
				out.get(ValueLayout.JAVA_LONG_UNALIGNED, ADDR_BLOCK_LENGTH_OFFSET),
				out.get(ValueLayout.JAVA_LONG_UNALIGNED, ADDR_BLOCK_BLOCK_OFFSET_OFFSET),
				out.get(ValueLayout.JAVA_INT_UNALIGNED, ADDR_BLOCK_PERM_OFFSET),
				out.get(ValueLayout.JAVA_INT_UNALIGNED, ADDR_BLOCK_FLAGS_OFFSET));
		}
		catch (Throwable t) {
			throw new IllegalStateException("gn_mem_find_block: " + t, t);
		}
	}

	/**
	 * Read-only coalesced {@code allAddrSet} snapshot of this manager's address index.
	 * Test/evidence only: the product path keeps Java's {@code allAddrSet} identity.
	 * @param manager native manager handle
	 * @return the ranges, or null when the call failed (see {@link #lastError()})
	 */
	public AddrRange[] addrSetRanges(long manager) {
		try (Arena arena = Arena.ofConfined()) {
			MemorySegment total = arena.allocate(ValueLayout.JAVA_INT);
			MemorySegment written = arena.allocate(ValueLayout.JAVA_INT);
			int status = (int) memAddrSetRanges.invokeExact(manager, MemorySegment.NULL, 0,
				total, written);
			if (status != GN_OK) {
				failFromKernel(status);
				return null;
			}
			int n = total.get(ValueLayout.JAVA_INT, 0);
			if (n <= 0) {
				succeed();
				return new AddrRange[0];
			}
			MemorySegment out = arena.allocate((long) n * ADDR_RANGE_BYTES, ADDR_RANGE_ALIGN);
			status = (int) memAddrSetRanges.invokeExact(manager, out, n, total, written);
			if (status != GN_OK) {
				failFromKernel(status);
				return null;
			}
			int m = written.get(ValueLayout.JAVA_INT, 0);
			if (m < 0 || m > n) {
				failLocally(GN_MEM_INTERNAL);
				return null;
			}
			AddrRange[] ranges = new AddrRange[m];
			for (int i = 0; i < m; i++) {
				long at = (long) i * ADDR_RANGE_BYTES;
				ranges[i] = new AddrRange(
					out.get(ValueLayout.JAVA_INT_UNALIGNED, at + ADDR_RANGE_SPACE_ID_OFFSET),
					out.get(ValueLayout.JAVA_LONG_UNALIGNED, at + ADDR_RANGE_LO_OFFSET),
					out.get(ValueLayout.JAVA_LONG_UNALIGNED, at + ADDR_RANGE_HI_OFFSET),
					out.get(ValueLayout.JAVA_INT_UNALIGNED, at + ADDR_RANGE_BLOCK_COUNT_OFFSET));
			}
			succeed();
			return ranges;
		}
		catch (Throwable t) {
			throw new IllegalStateException("gn_mem_addr_set_ranges: " + t, t);
		}
	}

	/**
	 * Monotonic address-index generation of this manager, moving on every index push
	 * and every invalidation. Compare it around a count/fetch pair to detect a torn view.
	 * @param manager native manager handle
	 * @return the generation, or {@code -1} when the call failed (see {@link #lastError()})
	 */
	public long addrIndexGeneration(long manager) {
		try (Arena arena = Arena.ofConfined()) {
			MemorySegment out = arena.allocate(ValueLayout.JAVA_LONG);
			int status = (int) memAddrIndexGeneration.invokeExact(manager, out);
			if (status != GN_OK) {
				failFromKernel(status);
				return -1L;
			}
			succeed();
			return out.get(ValueLayout.JAVA_LONG, 0L);
		}
		catch (Throwable t) {
			throw new IllegalStateException("gn_mem_addr_index_generation: " + t, t);
		}
	}

	/**
	 * The single invalidation entrance of the address index: clears the pushed block
	 * table and coalesced ranges and moves the generation. {@code all} is ignored by the
	 * kernel (0 also clears everything) and is passed through for documentation only.
	 * @param manager native manager handle
	 * @param all caller's request bit, ignored by the kernel
	 * @return true when the kernel accepted; on false see {@link #lastError()}
	 */
	public boolean invalidateCache(long manager, int all) {
		try {
			int status = (int) memInvalidateCache.invokeExact(manager, all);
			if (status != GN_OK) {
				failFromKernel(status);
				return false;
			}
			succeed();
			return true;
		}
		catch (Throwable t) {
			throw new IllegalStateException("gn_mem_invalidate_cache: " + t, t);
		}
	}

	/** ==================== U3 cross-block read ==================== */

	/**
	 * Read across blocks in one downcall, the kernel's mirror of the
	 * {@code MemoryMapDB.getBytes} address walk: from {@code startOffset} in space
	 * {@code spaceId}, the kernel resolves address -> block -> next address until
	 * {@code size} bytes are served, an address gap or an uninitialized block is
	 * reached, or a mapped span is met. {@code status} carries the loop outcome
	 * ({@link #GN_CROSS_READ_OK} and friends); {@code endAddr} is the address the
	 * loop stopped at.
	 * @param manager native manager handle
	 * @param spaceId address-space id
	 * @param startOffset first address offset
	 * @param dst destination array; may be null only when {@code size == 0}
	 * @param dstOff index in {@code dst} to start at
	 * @param size number of bytes asked for
	 * @return the loop result, or null on an ABI failure (see {@link #lastError()})
	 */
	public CrossReadResult getBytesAt(long manager, int spaceId, long startOffset,
			byte[] dst, int dstOff, int size) {
		if (size < 0 || dstOff < 0 || (size > 0 && (dst == null || dstOff > dst.length ||
			size > dst.length - dstOff))) {
			failLocally(GN_MEM_ILLEGAL_ARG);
			return null;
		}
		try (Arena arena = Arena.ofConfined()) {
			MemorySegment out = MemorySegment.NULL;
			if (size > 0) {
				out = scratch().outAtLeast(size);
			}
			MemorySegment result =
				arena.allocate(CROSS_READ_RESULT_BYTES, CROSS_READ_RESULT_ALIGN);
			int status = (int) memGetBytesAt.invokeExact(manager, spaceId, startOffset, out,
				size, result);
			if (status != GN_OK) {
				failFromKernel(status);
				return null;
			}
			long count = result.get(ValueLayout.JAVA_LONG, CROSS_READ_RESULT_COUNT_OFFSET);
			int loopStatus = result.get(ValueLayout.JAVA_INT, CROSS_READ_RESULT_STATUS_OFFSET);
			long endAddr = result.get(ValueLayout.JAVA_LONG, CROSS_READ_RESULT_END_ADDR_OFFSET);
			if (count < 0 || count > size) {
				Msg.debug(NativeMemoryView.class,
					"gn_mem_get_bytes_at returned count " + count + " for a request of " + size);
				failLocally(GN_MEM_INTERNAL);
				return null;
			}
			if (count > 0) {
				MemorySegment.copy(out, 0L, MemorySegment.ofArray(dst), dstOff, count);
			}
			succeed();
			return new CrossReadResult(count, loopStatus, endAddr);
		}
		catch (Throwable t) {
			Msg.debug(NativeMemoryView.class, "gn_mem_get_bytes_at failed: " + t);
			failLocally(GN_MEM_INTERNAL);
			return null;
		}
	}

	/** ==================== C2e cross-block write ==================== */

	/**
	 * Write across blocks in one downcall, the kernel's mirror of the
	 * {@code MemoryMapDB.setBytes} address walk: from {@code startOffset} in space
	 * {@code spaceId}, the kernel resolves address -> block -> next address until
	 * {@code size} bytes are written, an address gap, an uninitialized block, or a
	 * mapped span is met. {@code status} carries the loop outcome
	 * ({@link #GN_CROSS_WRITE_OK} and friends); {@code endAddr} is the address the
	 * loop stopped at, and {@code count} is the prefix actually written.
	 * @param manager native manager handle
	 * @param spaceId address-space id
	 * @param startOffset first address offset
	 * @param src source array; may be null only when {@code size == 0}
	 * @param srcOff index in {@code src} to start at
	 * @param size number of bytes to write
	 * @return the loop result, or null on an ABI failure (see {@link #lastError()})
	 */
	public CrossReadResult putBytesAt(long manager, int spaceId, long startOffset,
			byte[] src, int srcOff, int size) {
		if (size < 0 || srcOff < 0 || (size > 0 && (src == null || srcOff > src.length ||
			size > src.length - srcOff))) {
			failLocally(GN_MEM_ILLEGAL_ARG);
			return null;
		}
		try (Arena arena = Arena.ofConfined()) {
			MemorySegment in = MemorySegment.NULL;
			if (size > 0) {
				in = scratch().outAtLeast(size);
				MemorySegment.copy(MemorySegment.ofArray(src), srcOff, in, 0L, size);
			}
			MemorySegment result =
				arena.allocate(CROSS_READ_RESULT_BYTES, CROSS_READ_RESULT_ALIGN);
			int status = (int) memPutBytesAt.invokeExact(manager, spaceId, startOffset, in,
				size, result);
			if (status != GN_OK) {
				failFromKernel(status);
				return null;
			}
			long count = result.get(ValueLayout.JAVA_LONG, CROSS_READ_RESULT_COUNT_OFFSET);
			int loopStatus = result.get(ValueLayout.JAVA_INT, CROSS_READ_RESULT_STATUS_OFFSET);
			long endAddr = result.get(ValueLayout.JAVA_LONG, CROSS_READ_RESULT_END_ADDR_OFFSET);
			if (count < 0 || count > size) {
				Msg.debug(NativeMemoryView.class,
					"gn_mem_put_bytes_at returned count " + count + " for a request of " + size);
				failLocally(GN_MEM_INTERNAL);
				return null;
			}
			succeed();
			return new CrossReadResult(count, loopStatus, endAddr);
		}
		catch (Throwable t) {
			Msg.debug(NativeMemoryView.class, "gn_mem_put_bytes_at failed: " + t);
			failLocally(GN_MEM_INTERNAL);
			return null;
		}
	}

	/* ==================== U7 event detail (read-only by seq) ==================== */

	/**
	 * Number of queued events, without consuming any. {@code visibleOnly} selects only
	 * the events that passed the events-enabled gate.
	 * @param manager native manager handle
	 * @param outCount single-element array receiving the count
	 * @param visibleOnly whether to count only visible events
	 * @return {@code 0}, or the kernel code (see {@link #lastError()})
	 */
	public int eventCount(long manager, int[] outCount, boolean visibleOnly) {
		if (outCount == null || outCount.length == 0) {
			failLocally(GN_MEM_ILLEGAL_ARG);
			return GN_MEM_ILLEGAL_ARG;
		}
		try (Arena arena = Arena.ofConfined()) {
			MemorySegment countPtr = arena.allocate(ValueLayout.JAVA_INT);
			int status = (int) eventCountH.invokeExact(manager, countPtr,
				(byte) (visibleOnly ? 1 : 0));
			if (status != GN_OK) {
				failFromKernel(status);
				return status;
			}
			outCount[0] = countPtr.get(ValueLayout.JAVA_INT, 0);
			succeed();
			return GN_OK;
		}
		catch (Throwable t) {
			Msg.debug(NativeMemoryView.class, "gn_event_count failed: " + t);
			failLocally(GN_MEM_INTERNAL);
			return GN_MEM_INTERNAL;
		}
	}

	/**
	 * Whether the events-enabled gate is open. Query only; no queue mutation.
	 * @param manager native manager handle
	 * @param outEnabled single-element array receiving 1 (open) or 0 (closed)
	 * @return {@code 0}, or the kernel code (see {@link #lastError()})
	 */
	public int eventsEnabled(long manager, int[] outEnabled) {
		if (outEnabled == null || outEnabled.length == 0) {
			failLocally(GN_MEM_ILLEGAL_ARG);
			return GN_MEM_ILLEGAL_ARG;
		}
		try (Arena arena = Arena.ofConfined()) {
			MemorySegment flag = arena.allocate(ValueLayout.JAVA_BYTE);
			int status = (int) eventsEnabled.invokeExact(manager, flag);
			if (status != GN_OK) {
				failFromKernel(status);
				return status;
			}
			outEnabled[0] = flag.get(ValueLayout.JAVA_BYTE, 0) & 0xff;
			succeed();
			return GN_OK;
		}
		catch (Throwable t) {
			Msg.debug(NativeMemoryView.class, "gn_events_enabled failed: " + t);
			failLocally(GN_MEM_INTERNAL);
			return GN_MEM_INTERNAL;
		}
	}

	/**
	 * Cumulative number of events enqueued while the gate was closed. This counter
	 * survives {@code gn_event_clear}; it is a read-only query.
	 * @param manager native manager handle
	 * @param outCount single-element array receiving the count
	 * @return {@code 0}, or the kernel code (see {@link #lastError()})
	 */
	public int eventSuppressedCount(long manager, long[] outCount) {
		if (outCount == null || outCount.length == 0) {
			failLocally(GN_MEM_ILLEGAL_ARG);
			return GN_MEM_ILLEGAL_ARG;
		}
		try (Arena arena = Arena.ofConfined()) {
			MemorySegment countPtr = arena.allocate(ValueLayout.JAVA_LONG);
			int status = (int) eventSuppressedCount.invokeExact(manager, countPtr);
			if (status != GN_OK) {
				failFromKernel(status);
				return status;
			}
			outCount[0] = countPtr.get(ValueLayout.JAVA_LONG, 0);
			succeed();
			return GN_OK;
		}
		catch (Throwable t) {
			Msg.debug(NativeMemoryView.class, "gn_event_suppressed_count failed: " + t);
			failLocally(GN_MEM_INTERNAL);
			return GN_MEM_INTERNAL;
		}
	}

	/* ---- queue mutators: bound here for unit 8; not called by unit 7's tests ---- */

	private int eventClear(long manager) {
		try {
			int status = (int) eventClear.invokeExact(manager);
			if (status != GN_OK) {
				failFromKernel(status);
				return status;
			}
			succeed();
			return GN_OK;
		}
		catch (Throwable t) {
			Msg.debug(NativeMemoryView.class, "gn_event_clear failed: " + t);
			failLocally(GN_MEM_INTERNAL);
			return GN_MEM_INTERNAL;
		}
	}

	/**
	 * Open or close the kernel event gate. Closing only makes later events invisible;
	 * opening appends one {@code GN_EV_RESTORED} event to the queue. Exposed for the
	 * memory shell's tests, which drive the kernel gate independently of the product's
	 * {@code Program.setEventsEnabled}.
	 * @param manager native manager handle
	 * @param enabled true to open the gate
	 * @return {@code 0}, or the kernel code (see {@link #lastError()})
	 */
	public int eventsSetEnabled(long manager, boolean enabled) {
		try {
			int status = (int) eventsSetEnabled.invokeExact(manager, (byte) (enabled ? 1 : 0));
			if (status != GN_OK) {
				failFromKernel(status);
				return status;
			}
			succeed();
			return GN_OK;
		}
		catch (Throwable t) {
			Msg.debug(NativeMemoryView.class, "gn_events_set_enabled failed: " + t);
			failLocally(GN_MEM_INTERNAL);
			return GN_MEM_INTERNAL;
		}
	}

	/**
	 * Read up to {@code cap} queued events in production order, consuming exactly the
	 * ones written. {@code dst} must hold {@code cap} {@link #GN_EVENT_BYTES}-byte
	 * entries. Kept package-private for unit 8's dispatcher; unit 7 is bind-only.
	 * @param manager native manager handle
	 * @param dst destination segment (may be NULL when {@code cap == 0})
	 * @param cap maximum number of events to take
	 * @param outWritten single-element array receiving the number copied
	 * @param visibleOnly whether to take only visible events
	 * @return {@code 0}, or the kernel code (see {@link #lastError()})
	 */
	int eventPoll(long manager, MemorySegment dst, int cap, int[] outWritten,
			boolean visibleOnly) {
		if (dst == null || outWritten == null || outWritten.length == 0 || cap < 0) {
			failLocally(GN_MEM_ILLEGAL_ARG);
			return GN_MEM_ILLEGAL_ARG;
		}
		try (Arena arena = Arena.ofConfined()) {
			MemorySegment writtenPtr = arena.allocate(ValueLayout.JAVA_INT);
			int status = (int) eventPoll.invokeExact(manager, dst, cap, writtenPtr,
				(byte) (visibleOnly ? 1 : 0));
			if (status != GN_OK) {
				failFromKernel(status);
				return status;
			}
			outWritten[0] = writtenPtr.get(ValueLayout.JAVA_INT, 0);
			succeed();
			return GN_OK;
		}
		catch (Throwable t) {
			Msg.debug(NativeMemoryView.class, "gn_event_poll failed: " + t);
			failLocally(GN_MEM_INTERNAL);
			return GN_MEM_INTERNAL;
		}
	}

	/**
	 * Take up to {@code cap} queued events in production order, consuming exactly the
	 * ones returned. When {@code visibleOnly} is true, events that did not pass the
	 * events-enabled gate stay queued and are not returned.
	 * @param manager native manager handle
	 * @param cap maximum number of events to take
	 * @param visibleOnly whether to take only visible events
	 * @return the events taken; an empty list when none, or when {@code cap == 0};
	 *         null when the kernel call failed
	 */
	public List<EventRecord> pollEvents(long manager, int cap, boolean visibleOnly) {
		if (cap < 0) {
			failLocally(GN_MEM_ILLEGAL_ARG);
			return null;
		}
		if (cap == 0) {
			return new ArrayList<>();
		}
		try (Arena arena = Arena.ofConfined()) {
			MemorySegment buf = arena.allocate((long) cap * GN_EVENT_BYTES, GN_EVENT_ALIGN);
			int[] written = new int[1];
			int status = eventPoll(manager, buf, cap, written, visibleOnly);
			if (status != GN_OK) {
				return null;
			}
			List<EventRecord> events = new ArrayList<>(written[0]);
			for (int i = 0; i < written[0]; i++) {
				events.add(decodeEvent(buf, (long) i * GN_EVENT_BYTES));
			}
			return events;
		}
		catch (Throwable t) {
			Msg.debug(NativeMemoryView.class, "gn_event_poll decode failed: " + t);
			failLocally(GN_MEM_INTERNAL);
			return null;
		}
	}

	/**
	 * Representation-level address decode. A packed event address is
	 * {@code (spaceId << 48) | offset} with bit 63 never set in a real address and
	 * {@link #GN_EVENT_NO_KEY} meaning "no address"; this method only splits the bits,
	 * it never resolves a space or computes a block.
	 * @param packed the packed address carried in a detail record
	 * @return the decoded space id and 48-bit offset
	 */
	public static DecodedEventAddress decodeEventAddress(long packed) {
		return new DecodedEventAddress(packed >>> 48, packed & EVENT_OFFSET_MASK);
	}

	/** @return the space-id field of {@code packed}, see {@link #decodeEventAddress(long)} */
	public static long eventAddressSpace(long packed) {
		return packed >>> 48;
	}

	/** @return the 48-bit offset field of {@code packed}, see {@link #decodeEventAddress(long)} */
	public static long eventAddressOffset(long packed) {
		return packed & EVENT_OFFSET_MASK;
	}

	/** @return true when {@code packed} is the no-address sentinel */
	public static boolean isEventNoAddress(long packed) {
		return packed == GN_EVENT_NO_KEY;
	}

	/**
	 * Read the full parameters of the memory event with sequence {@code seq}. This is a
	 * query: it never consumes the queue, changes no counter and may be repeated. A seq
	 * with no detail (including a never-produced or cleared seq) is not a failure: it
	 * returns {@code null} and reports {@link #GN_E_NO_SUCH_ELEMENT} through
	 * {@code outErr} (and {@link #lastErrorCode()}).
	 * @param manager native manager handle
	 * @param seq the {@code gn_event.seq} to look up
	 * @param outErr single-element array receiving the return code
	 * @return the detail, or null when this seq has no detail
	 */
	public EventDetail memEventDetail(long manager, long seq, int[] outErr) {
		if (outErr == null || outErr.length == 0) {
			failLocally(GN_MEM_ILLEGAL_ARG);
			return null;
		}
		try (Arena arena = Arena.ofConfined()) {
			MemorySegment detail = arena.allocate(DETAIL_BYTES, DETAIL_ALIGN);
			int status = (int) memEventDetailH.invokeExact(manager, seq, detail);
			outErr[0] = status;
			if (status == GN_E_NO_SUCH_ELEMENT) {
				failFromKernel(status);
				return null;
			}
			if (status != GN_OK) {
				failFromKernel(status);
				return null;
			}
			succeed();
			return new EventDetail(
				detail.get(ValueLayout.JAVA_LONG, DETAIL_SEQ_OFFSET),
				detail.get(ValueLayout.JAVA_LONG, DETAIL_ADDR1_OFFSET),
				detail.get(ValueLayout.JAVA_LONG, DETAIL_ADDR2_OFFSET),
				detail.get(ValueLayout.JAVA_LONG, DETAIL_BLOCK_ID_OLD_OFFSET),
				detail.get(ValueLayout.JAVA_LONG, DETAIL_BLOCK_ID_NEW_OFFSET));
		}
		catch (Throwable t) {
			Msg.debug(NativeMemoryView.class, "gn_mem_event_detail failed: " + t);
			failLocally(GN_MEM_INTERNAL);
			outErr[0] = GN_MEM_INTERNAL;
			return null;
		}
	}

	/* ==================== LS-2 E1 (DA182): code-change facts ==================== */

	/**
	 * Commit one operation-level code fact (kind 18) to the kernel event queue. The
	 * kernel only records the fact and appends one event; it never writes a table.
	 * @param manager native manager handle
	 * @param tableNum table number of the table the fact relates to
	 * @param key record key, or {@link #GN_EVENT_NO_KEY}
	 * @param addr1 packed start address
	 * @param addr2 packed end address
	 * @param flags GnCodeEventDetail flags
	 * @param outErr single-element array receiving the kernel/out error code
	 * @return {@code 0}, or the kernel code (see {@link #lastError()})
	 */
	public int commitCodeBlockAdded(long manager, long tableNum, long key, long addr1,
			long addr2, long flags, int[] outErr) {
		return commitCodeFact(codeCommitBlockAddedH, "gn_code_commit_block_added", manager,
			tableNum, key, addr1, addr2, flags, outErr);
	}

	/**
	 * Commit one operation-level code fact (kind 19) to the kernel event queue.
	 * @param manager native manager handle
	 * @param tableNum table number of the table the fact relates to
	 * @param key record key, or {@link #GN_EVENT_NO_KEY}
	 * @param addr1 packed start address
	 * @param addr2 packed end address
	 * @param flags GnCodeEventDetail flags
	 * @param outErr single-element array receiving the kernel/out error code
	 * @return {@code 0}, or the kernel code (see {@link #lastError()})
	 */
	public int commitCodeRangeRemoved(long manager, long tableNum, long key, long addr1,
			long addr2, long flags, int[] outErr) {
		return commitCodeFact(codeCommitRangeRemovedH, "gn_code_commit_range_removed", manager,
			tableNum, key, addr1, addr2, flags, outErr);
	}

	/**
	 * Commit one operation-level code fact (kind 20) to the kernel event queue.
	 * @param manager native manager handle
	 * @param tableNum table number of the table the fact relates to
	 * @param key record key, or {@link #GN_EVENT_NO_KEY}
	 * @param addr1 packed start address
	 * @param addr2 packed end address
	 * @param flags GnCodeEventDetail flags
	 * @param outErr single-element array receiving the kernel/out error code
	 * @return {@code 0}, or the kernel code (see {@link #lastError()})
	 */
	public int commitCodeRowReplaced(long manager, long tableNum, long key, long addr1,
			long addr2, long flags, int[] outErr) {
		return commitCodeFact(codeCommitRowReplacedH, "gn_code_commit_row_replaced", manager,
			tableNum, key, addr1, addr2, flags, outErr);
	}

	private int commitCodeFact(MethodHandle handle, String symbol, long manager, long tableNum,
			long key, long addr1, long addr2, long flags, int[] outErr) {
		if (outErr == null || outErr.length == 0) {
			failLocally(GN_MEM_ILLEGAL_ARG);
			return GN_MEM_ILLEGAL_ARG;
		}
		try (Arena arena = Arena.ofConfined()) {
			MemorySegment errPtr = arena.allocate(ValueLayout.JAVA_INT);
			int status = (int) handle.invokeExact(manager, tableNum, key, addr1, addr2, flags,
				errPtr);
			if (status != GN_OK) {
				failFromKernel(status);
				outErr[0] = status;
				return status;
			}
			outErr[0] = errPtr.get(ValueLayout.JAVA_INT, 0);
			succeed();
			return GN_OK;
		}
		catch (Throwable t) {
			Msg.debug(NativeMemoryView.class, symbol + " failed: " + t);
			failLocally(GN_MEM_INTERNAL);
			outErr[0] = GN_MEM_INTERNAL;
			return GN_MEM_INTERNAL;
		}
	}

	/**
	 * Read the full parameters of the code event with sequence {@code seq}. A seq with
	 * no detail returns {@code null} and reports {@link #GN_E_NO_SUCH_ELEMENT}.
	 * @param manager native manager handle
	 * @param seq the {@code gn_event.seq} to look up
	 * @param outErr single-element array receiving the return code
	 * @return the detail, or null when this seq has no code detail
	 */
	public CodeEventDetail codeEventDetail(long manager, long seq, int[] outErr) {
		if (outErr == null || outErr.length == 0) {
			failLocally(GN_MEM_ILLEGAL_ARG);
			return null;
		}
		try (Arena arena = Arena.ofConfined()) {
			MemorySegment detail = arena.allocate(CODE_DETAIL_BYTES, CODE_DETAIL_ALIGN);
			int status = (int) codeEventDetailH.invokeExact(manager, seq, detail);
			outErr[0] = status;
			if (status == GN_E_NO_SUCH_ELEMENT) {
				failFromKernel(status);
				return null;
			}
			if (status != GN_OK) {
				failFromKernel(status);
				return null;
			}
			succeed();
			return new CodeEventDetail(
				detail.get(ValueLayout.JAVA_LONG, CODE_DETAIL_SEQ_OFFSET),
				detail.get(ValueLayout.JAVA_LONG, CODE_DETAIL_ADDR1_OFFSET),
				detail.get(ValueLayout.JAVA_LONG, CODE_DETAIL_ADDR2_OFFSET),
				detail.get(ValueLayout.JAVA_LONG, CODE_DETAIL_TABLE_NUM_OFFSET),
				detail.get(ValueLayout.JAVA_LONG, CODE_DETAIL_ROW_KEY_OFFSET),
				detail.get(ValueLayout.JAVA_LONG, CODE_DETAIL_FLAGS_OFFSET));
		}
		catch (Throwable t) {
			Msg.debug(NativeMemoryView.class, "gn_code_event_detail failed: " + t);
			failLocally(GN_MEM_INTERNAL);
			outErr[0] = GN_MEM_INTERNAL;
			return null;
		}
	}

	/**
	 * Package-private table number, bridged here because the code manager lives in
	 * another package. The returned number is the persisted table number used by
	 * code-event facts.
	 * @param table table to number
	 * @return the table number, or -1 when {@code table} is null
	 */
	public static long tableNumber(Table table) {
		return table == null ? -1 : table.getTableNum();
	}

	/* ==================== U1 (A02) V3 row codec ==================== */

	/** Decoded {@code GnMemBlockRowV3}: the seven V3 {@code Memory Blocks} columns. */
	public record DecodedBlockRow(String name, String comments, String source, int flags,
			long startAddr, long length, int segment) {
	}

	/** Decoded {@code GnMemSubRowV3}: the six V3 {@code Sub Memory Blocks} columns. */
	public record DecodedSubRow(long parentId, int kind, long length, long startOffset,
			int data1, long data2) {
	}

	/**
	 * Encode one V3 {@code Memory Blocks} row body through the kernel
	 * ({@code gn_mem_encode_block_row_v3}, header :2051-2053).  The shell hands over
	 * the seven column values as they are; the kernel owns the byte layout (UTF-8
	 * strings with BE4 length, SQL NULL as -1, flags u8, BE8 start/length, BE4
	 * segment).  A {@code GN_E_BUFFER_TOO_SMALL} (-9) answer names the required
	 * capacity in {@code out_len}, so the retry uses that answer instead of a size
	 * computed in the shell.
	 * @param name block name, or null for SQL NULL
	 * @param comments comments, or null for SQL NULL
	 * @param source source name, or null for SQL NULL
	 * @param flags flags byte
	 * @param startAddr start address key
	 * @param length block length
	 * @param segment segment id
	 * @return the row body, or null when the kernel refused it ({@link #lastError()})
	 */
	public byte[] encodeBlockRowV3(String name, String comments, String source, int flags,
			long startAddr, long length, int segment) {
		byte[] nb = name == null ? null : name.getBytes(StandardCharsets.UTF_8);
		byte[] cb = comments == null ? null : comments.getBytes(StandardCharsets.UTF_8);
		byte[] sb = source == null ? null : source.getBytes(StandardCharsets.UTF_8);
		try (Arena arena = Arena.ofConfined()) {
			MemorySegment row = arena.allocate(BLOCK_ROW_V3_BYTES, BLOCK_ROW_V3_ALIGN);
			putBlockRow(arena, row, nb, cb, sb, flags, startAddr, length, segment);
			MemorySegment lenOut = arena.allocate(ValueLayout.JAVA_INT, 4);
			int cap = 64;
			for (int attempt = 0; attempt < 2; attempt++) {
				MemorySegment out = arena.allocate(cap, 8);
				int rc = callEncodeBlockRow(row, out, cap, lenOut);
				if (rc == GN_OK) {
					int n = lenOut.get(ValueLayout.JAVA_INT, 0);
					byte[] body = out.asSlice(0, n).toArray(ValueLayout.JAVA_BYTE);
					succeed();
					return body;
				}
				if (rc == GN_E_BUFFER_TOO_SMALL && attempt == 0) {
					int need = lenOut.get(ValueLayout.JAVA_INT, 0);
					if (need > cap) {
						cap = need;
						continue;
					}
				}
				failFromKernel(rc);
				return null;
			}
			failLocally(GN_MEM_INTERNAL);
			return null;
		}
		catch (IllegalStateException e) {
			Msg.debug(NativeMemoryView.class, "gn_mem_encode_block_row_v3 failed: " + e);
			failLocally(GN_MEM_INTERNAL);
			return null;
		}
	}

	/**
	 * Decode a V3 {@code Memory Blocks} row body through the kernel
	 * ({@code gn_mem_decode_block_row_v3}, header :2054-2055).  A malformed body is
	 * refused with {@code -14} ({@code GN_MEM_BAD_ROW}) in {@link #lastErrorCode()};
	 * the strings are read through the kernel's pointers while the caller's body
	 * plane is still alive.  The row key is not part of the body and is never read.
	 * @param body row body bytes
	 * @return the decoded row, or null on failure
	 */
	public DecodedBlockRow decodeBlockRowV3(byte[] body) {
		if (body == null) {
			failLocally(GN_MEM_ILLEGAL_ARG);
			return null;
		}
		try (Arena arena = Arena.ofConfined()) {
			MemorySegment in = arena.allocate(Math.max(1, body.length), 8);
			MemorySegment.copy(body, 0, in, ValueLayout.JAVA_BYTE, 0, body.length);
			MemorySegment out = arena.allocate(BLOCK_ROW_V3_BYTES, BLOCK_ROW_V3_ALIGN);
			int rc = callDecodeBlockRow(in, body.length, out);
			if (rc != GN_OK) {
				failFromKernel(rc);
				return null;
			}
			DecodedBlockRow decoded = new DecodedBlockRow(
				outString(out, BLOCK_ROW_V3_NAME_OFFSET, BLOCK_ROW_V3_NAME_LEN_OFFSET),
				outString(out, BLOCK_ROW_V3_COMMENTS_OFFSET,
					BLOCK_ROW_V3_COMMENTS_LEN_OFFSET),
				outString(out, BLOCK_ROW_V3_SOURCE_OFFSET,
					BLOCK_ROW_V3_SOURCE_LEN_OFFSET),
				out.get(ValueLayout.JAVA_BYTE, BLOCK_ROW_V3_FLAGS_OFFSET) & 0xff,
				out.get(ValueLayout.JAVA_LONG, BLOCK_ROW_V3_START_ADDR_OFFSET),
				out.get(ValueLayout.JAVA_LONG, BLOCK_ROW_V3_LENGTH_OFFSET),
				out.get(ValueLayout.JAVA_INT, BLOCK_ROW_V3_SEGMENT_OFFSET));
			succeed();
			return decoded;
		}
		catch (IllegalStateException e) {
			Msg.debug(NativeMemoryView.class, "gn_mem_decode_block_row_v3 failed: " + e);
			failLocally(GN_MEM_INTERNAL);
			return null;
		}
	}

	/**
	 * Encode one V3 {@code Sub Memory Blocks} row body through the kernel
	 * ({@code gn_mem_encode_sub_row_v3}, header :2056-2058).  The fixed 37-byte body
	 * layout is the kernel's; the shell only supplies the six column values.
	 * @param parentId parent block id
	 * @param kind sub-block type
	 * @param length sub-block length
	 * @param startOffset sub-block starting offset
	 * @param data1 first data column
	 * @param data2 second data column
	 * @return the row body, or null when the kernel refused it ({@link #lastError()})
	 */
	public byte[] encodeSubRowV3(long parentId, int kind, long length, long startOffset,
			int data1, long data2) {
		try (Arena arena = Arena.ofConfined()) {
			MemorySegment row = arena.allocate(SUB_ROW_V3_BYTES, SUB_ROW_V3_ALIGN);
			putSubRow(row, 0, parentId, kind, length, startOffset, data1, data2);
			MemorySegment lenOut = arena.allocate(ValueLayout.JAVA_INT, 4);
			int cap = 64;
			for (int attempt = 0; attempt < 2; attempt++) {
				MemorySegment out = arena.allocate(cap, 8);
				int rc = callEncodeSubRow(row, out, cap, lenOut);
				if (rc == GN_OK) {
					int n = lenOut.get(ValueLayout.JAVA_INT, 0);
					byte[] body = out.asSlice(0, n).toArray(ValueLayout.JAVA_BYTE);
					succeed();
					return body;
				}
				if (rc == GN_E_BUFFER_TOO_SMALL && attempt == 0) {
					int need = lenOut.get(ValueLayout.JAVA_INT, 0);
					if (need > cap) {
						cap = need;
						continue;
					}
				}
				failFromKernel(rc);
				return null;
			}
			failLocally(GN_MEM_INTERNAL);
			return null;
		}
		catch (IllegalStateException e) {
			Msg.debug(NativeMemoryView.class, "gn_mem_encode_sub_row_v3 failed: " + e);
			failLocally(GN_MEM_INTERNAL);
			return null;
		}
	}

	/**
	 * Decode a V3 {@code Sub Memory Blocks} row body through the kernel
	 * ({@code gn_mem_decode_sub_row_v3}, header :2059-2060).
	 * @param body row body bytes
	 * @return the decoded row, or null on failure ({@link #lastErrorCode()})
	 */
	public DecodedSubRow decodeSubRowV3(byte[] body) {
		if (body == null) {
			failLocally(GN_MEM_ILLEGAL_ARG);
			return null;
		}
		try (Arena arena = Arena.ofConfined()) {
			MemorySegment in = arena.allocate(Math.max(1, body.length), 8);
			MemorySegment.copy(body, 0, in, ValueLayout.JAVA_BYTE, 0, body.length);
			MemorySegment out = arena.allocate(SUB_ROW_V3_BYTES, SUB_ROW_V3_ALIGN);
			int rc = callDecodeSubRow(in, body.length, out);
			if (rc != GN_OK) {
				failFromKernel(rc);
				return null;
			}
			DecodedSubRow decoded = new DecodedSubRow(
				out.get(ValueLayout.JAVA_LONG, SUB_ROW_V3_PARENT_ID_OFFSET),
				out.get(ValueLayout.JAVA_BYTE, SUB_ROW_V3_KIND_OFFSET) & 0xff,
				out.get(ValueLayout.JAVA_LONG, SUB_ROW_V3_LENGTH_OFFSET),
				out.get(ValueLayout.JAVA_LONG, SUB_ROW_V3_START_OFFSET_OFFSET),
				out.get(ValueLayout.JAVA_INT, SUB_ROW_V3_DATA1_OFFSET),
				out.get(ValueLayout.JAVA_LONG, SUB_ROW_V3_DATA2_OFFSET));
			succeed();
			return decoded;
		}
		catch (IllegalStateException e) {
			Msg.debug(NativeMemoryView.class, "gn_mem_decode_sub_row_v3 failed: " + e);
			failLocally(GN_MEM_INTERNAL);
			return null;
		}
	}

	/* ==================== U1 row codec: record body glue ==================== */

	/**
	 * The record body exactly as the table stores it (schema field layout through
	 * {@link DBRecordCodec}); the shell hands this body to the kernel codec instead
	 * of interpreting it.
	 * @param schema the table's record schema
	 * @param record the record to flatten
	 * @return flat record body
	 * @throws java.io.IOException if the record cannot be encoded
	 */
	public static byte[] recordBody(Schema schema, DBRecord record) throws java.io.IOException {
		return DBRecordCodec.encode(schema, record);
	}

	/**
	 * Build a {@code DBRecord} from a row body the kernel produced.  The columns come
	 * from the kernel's bytes, never from a shell-side encoder.
	 * @param schema the table's record schema
	 * @param key row key (not part of the body)
	 * @param body kernel-produced row body
	 * @return the decoded record
	 * @throws java.io.IOException if the body does not decode for the schema
	 */
	public static DBRecord recordFromBody(Schema schema, long key, byte[] body)
			throws java.io.IOException {
		return DBRecordCodec.decode(schema, key, body);
	}

	/**
	 * Put one string (UTF-8 bytes, BE4 length, NULL as -1) at the given struct
	 * offsets.  The kernel reads the pointer while the arena is alive.
	 */
	private static void putUtf8(Arena arena, MemorySegment struct, long ptrOff, long lenOff,
			byte[] bytes) {
		if (bytes == null) {
			struct.set(ValueLayout.ADDRESS, ptrOff, MemorySegment.NULL);
			struct.set(ValueLayout.JAVA_INT, lenOff, -1);
			return;
		}
		MemorySegment seg = arena.allocate(Math.max(1, bytes.length), 1);
		if (bytes.length > 0) {
			MemorySegment.copy(bytes, 0, seg, ValueLayout.JAVA_BYTE, 0, bytes.length);
		}
		struct.set(ValueLayout.ADDRESS, ptrOff, seg);
		struct.set(ValueLayout.JAVA_INT, lenOff, bytes.length);
	}

	/**
	 * Fill one {@code gn_mem_block_row_v3} at offset 0 of {@code row} (header :2040-2051).
	 * The strings stay in the arena; the kernel copies the row before it returns.
	 */
	private static void putBlockRow(Arena arena, MemorySegment row, byte[] name, byte[] comments,
			byte[] source, int flags, long startAddr, long length, int segment) {
		putUtf8(arena, row, BLOCK_ROW_V3_NAME_OFFSET, BLOCK_ROW_V3_NAME_LEN_OFFSET, name);
		putUtf8(arena, row, BLOCK_ROW_V3_COMMENTS_OFFSET, BLOCK_ROW_V3_COMMENTS_LEN_OFFSET,
			comments);
		putUtf8(arena, row, BLOCK_ROW_V3_SOURCE_OFFSET, BLOCK_ROW_V3_SOURCE_LEN_OFFSET, source);
		row.set(ValueLayout.JAVA_BYTE, BLOCK_ROW_V3_FLAGS_OFFSET, (byte) flags);
		row.set(ValueLayout.JAVA_LONG, BLOCK_ROW_V3_START_ADDR_OFFSET, startAddr);
		row.set(ValueLayout.JAVA_LONG, BLOCK_ROW_V3_LENGTH_OFFSET, length);
		row.set(ValueLayout.JAVA_INT, BLOCK_ROW_V3_SEGMENT_OFFSET, segment);
	}

	/**
	 * Fill one {@code gn_mem_sub_row_v3} at {@code at} bytes into {@code rows}
	 * (header :2053-2060), so a single segment can carry an array of them.
	 */
	private static void putSubRow(MemorySegment rows, long at, long parentId, int kind,
			long length, long startOffset, int data1, long data2) {
		rows.set(ValueLayout.JAVA_LONG, at + SUB_ROW_V3_PARENT_ID_OFFSET, parentId);
		rows.set(ValueLayout.JAVA_BYTE, at + SUB_ROW_V3_KIND_OFFSET, (byte) kind);
		rows.set(ValueLayout.JAVA_LONG, at + SUB_ROW_V3_LENGTH_OFFSET, length);
		rows.set(ValueLayout.JAVA_LONG, at + SUB_ROW_V3_START_OFFSET_OFFSET, startOffset);
		rows.set(ValueLayout.JAVA_INT, at + SUB_ROW_V3_DATA1_OFFSET, data1);
		rows.set(ValueLayout.JAVA_LONG, at + SUB_ROW_V3_DATA2_OFFSET, data2);
	}

	/**
	 * Read a string the kernel's decode pointed at inside the caller's body plane.
	 * A negative length is SQL NULL; a zero length is the empty string.
	 */
	private static String outString(MemorySegment row, long ptrOff, long lenOff) {
		int len = row.get(ValueLayout.JAVA_INT, lenOff);
		if (len < 0) {
			return null;
		}
		if (len == 0) {
			return "";
		}
		MemorySegment ptr = row.get(ValueLayout.ADDRESS, ptrOff);
		if (ptr == null || ptr.address() == 0) {
			return null;
		}
		return new String(ptr.reinterpret(len).toArray(ValueLayout.JAVA_BYTE),
			StandardCharsets.UTF_8);
	}

	private int callEncodeBlockRow(MemorySegment row, MemorySegment out, int cap,
			MemorySegment lenOut) {
		try {
			return (int) memEncodeBlockRowV3.invokeExact(row, out, cap, lenOut);
		}
		catch (Throwable t) {
			throw new IllegalStateException("gn_mem_encode_block_row_v3: " + t, t);
		}
	}

	private int callDecodeBlockRow(MemorySegment body, int bodyLen, MemorySegment out) {
		try {
			return (int) memDecodeBlockRowV3.invokeExact(body, bodyLen, out);
		}
		catch (Throwable t) {
			throw new IllegalStateException("gn_mem_decode_block_row_v3: " + t, t);
		}
	}

	private int callEncodeSubRow(MemorySegment row, MemorySegment out, int cap,
			MemorySegment lenOut) {
		try {
			return (int) memEncodeSubRowV3.invokeExact(row, out, cap, lenOut);
		}
		catch (Throwable t) {
			throw new IllegalStateException("gn_mem_encode_sub_row_v3: " + t, t);
		}
	}

	private int callDecodeSubRow(MemorySegment body, int bodyLen, MemorySegment out) {
		try {
			return (int) memDecodeSubRowV3.invokeExact(body, bodyLen, out);
		}
		catch (Throwable t) {
			throw new IllegalStateException("gn_mem_decode_sub_row_v3: " + t, t);
		}
	}

	private int callStructAddBlock(long manager, long blocksTable, long subsTable,
			long addrMapTable, long addrMap, MemorySegment row, int subCount,
			MemorySegment subRows, MemorySegment blockOut, MemorySegment keyOut) {
		try {
			return (int) memStructAddBlock.invokeExact(manager, blocksTable, subsTable,
				addrMapTable, addrMap, row, subCount, subRows, 0L, MemorySegment.NULL, blockOut,
				keyOut);
		}
		catch (Throwable t) {
			throw new IllegalStateException("gn_mem_struct_add_block: " + t, t);
		}
	}

	private int callAddrMapOpen(MemorySegment blob, int length, MemorySegment out) {
		try {
			return (int) addrMapOpen.invokeExact(blob, length, out);
		}
		catch (Throwable t) {
			throw new IllegalStateException("gn_addr_map_open: " + t, t);
		}
	}

	private void callAddrMapClose(long handle) {
		try {
			int status = (int) addrMapClose.invokeExact(handle);
			if (status != GN_OK) {
				Msg.debug(NativeMemoryView.class, "gn_addr_map_close returned " + status);
			}
		}
		catch (Throwable t) {
			throw new IllegalStateException("gn_addr_map_close: " + t, t);
		}
	}
	/* ==================== diagnostics ==================== */

	/**
	 * Text of the last failure of this client: the mem translation of the code, plus
	 * the kernel's own reason when the kernel was the one that refused. Empty after a
	 * successful call.
	 * @return the last failure text, never null
	 */
	public String lastError() {
		return lastErrorText;
	}

	/**
	 * Code of the last failure of this client, {@code 0} after a success. The mem codes
	 * are a namespace of their own, see {@link #describe(int)}.
	 * @return the last code
	 */
	public int lastErrorCode() {
		return lastErrorCode;
	}

	/**
	 * Translate one {@code gn_mem_*} code. Deliberately not the buffer-manager table:
	 * {@code -3} there means "closed", {@code -1} means {@code GN_E_IO}, and neither
	 * meaning exists in this ABI, so reusing that mapping would name the wrong failure.
	 * @param code a return value of one of the mem entry points
	 * @return a description of what that code means here
	 */
	public static String describe(int code) {
		switch (code) {
			case GN_OK:
				return "ok";
			case GN_MEM_BAD_HANDLE:
				return "invalid native handle";
			case GN_MEM_ILLEGAL_ARG:
				return "illegal argument";
			case GN_MEM_NOT_IN_BLOCK:
				return "bytes are not served by this image";
			case GN_MEM_UNAVAILABLE:
				return "mem: the kernel could not serve this read " +
					"(manager closed, chain expired, or a chain read failed)";
			case GN_E_BUFFER_TOO_SMALL:
				return "output buffer too small (retry with the reported size)";
			case GN_MEM_BAD_ROW:
				return "malformed memory row body, kind, or length";
			case GN_MEM_BAD_SUB_KEY:
				return "invalid sub-block key";
			case GN_MEM_MAPPED_UNSUPPORTED:
				return "mapped sub-block is not served by this image";
			case GN_MEM_MAPPED_CYCLE:
				return "mapped sub-block chain re-enters a block on the resolution stack";
			case GN_MEM_MAPPED_BAD_SCHEME:
				return "illegal mapped sub-block scheme or kind";
			case GN_MEM_MAPPED_OVERFLOW:
				return "mapped address leaves the mapped view or its source extent";
			case GN_E_NO_SUCH_ELEMENT:
				return "no such element";
			case GN_MEM_INTERNAL:
				return "native memory call failed";
			default:
				return "unknown mem error " + code;
		}
	}

	String dllPath() {
		return dllPath;
	}

	int abiVersion() {
		return abi;
	}

	private void succeed() {
		lastErrorCode = GN_OK;
		lastErrorText = "";
	}

	private void failLocally(int code) {
		lastErrorCode = code;
		lastErrorText = describe(code);
	}

	private void failFromKernel(int code) {
		lastErrorCode = code;
		String kernel = kernelText();
		lastErrorText = kernel.isEmpty() ? describe(code) : describe(code) + ": " + kernel;
	}

	/** Thread-local kernel message; empty when the kernel recorded nothing. */
	private String kernelText() {
		try {
			MemorySegment p = (MemorySegment) lastErrorH.invokeExact();
			if (p == null || p.address() == 0) {
				return "";
			}
			MemorySegment msg = p.reinterpret(MAX_TEXT_BYTES);
			int n = 0;
			while (n < MAX_TEXT_BYTES && msg.get(ValueLayout.JAVA_BYTE, n) != 0) {
				n++;
			}
			return new String(msg.asSlice(0, n).toArray(ValueLayout.JAVA_BYTE),
				StandardCharsets.UTF_8);
		}
		catch (Throwable t) {
			return "";
		}
	}

	/* ==================== encoding ==================== */

	/**
	 * Encode {@code subs} as a {@code GnMemSub[count]} in one confined arena, field by
	 * field at the offsets the kernel struct has. The arena is alive only for the call,
	 * because the kernel copies the image out of it before it returns.
	 * @param arena arena the segment is allocated in
	 * @param subs the spans, already known to be non-null
	 * @return the array, or {@link MemorySegment#NULL} for an empty image
	 */
	private static MemorySegment encode(Arena arena, SubSpec[] subs) {
		int count = subs.length;
		if (count == 0) {
			// A zero-length block: legal, and the kernel ignores the pointer when the
			// count is 0.
			return MemorySegment.NULL;
		}
		MemorySegment array = arena.allocate((long) count * SUB_BYTES, SUB_ALIGN);
		for (int i = 0; i < count; i++) {
			SubSpec sub = subs[i];
			long at = (long) i * SUB_BYTES;
			// `kind` is a u32 on the kernel side and sits where the 24-byte layout kept
			// its u8 plus pad, so nothing between it and `chain_id` needs writing: the
			// arena hands out zeroed memory, and chain_id lands on 4 without a pad field.
			array.set(ValueLayout.JAVA_INT_UNALIGNED, at + SUB_KIND_OFFSET, sub.kind());
			array.set(ValueLayout.JAVA_INT_UNALIGNED, at + SUB_CHAIN_ID_OFFSET, sub.chainId());
			array.set(ValueLayout.JAVA_LONG_UNALIGNED, at + SUB_BYTE_LEN_OFFSET, sub.byteLen());
			array.set(ValueLayout.JAVA_LONG_UNALIGNED, at + SUB_BLOCK_OFFSET, sub.blockOffset());
			array.set(ValueLayout.JAVA_LONG_UNALIGNED, at + SUB_CHAIN_BASE_OFFSET,
				sub.chainBase());
		}
		return array;
	}

	/* ==================== U4 structure operations ==================== */

	/**
	 * Package-private table projection handle, bridged here because the memory-map
	 * adapter lives in another package. A zero handle means the table has no native
	 * projection and the caller must stay on the Java path.
	 * @param table table to project
	 * @return native table handle, or 0
	 * @throws java.io.IOException if the table cannot produce a handle
	 */
	public static long nativeTableHandle(Table table) throws java.io.IOException {
		return table == null ? 0 : table.nativeProjectionHandle();
	}

	/**
	 * One structure operation (header {@code GnMemStructOp}).
	 * @param kind {@code GN_MEM_STRUCT_*}
	 * @param blockId main block id
	 * @param otherBlockId second block id for JOIN, else -1
	 * @param splitOffset split offset for SPLIT
	 * @param initialValue fill byte for TO_INITIALIZED
	 * @param spaceFlags bit 0 = OTHER overlay block (SPLIT)
	 */
	public record StructOp(int kind, int blockId, int otherBlockId, long splitOffset,
			byte initialValue, int spaceFlags) {
	}

	/**
	 * Result of {@code gn_mem_struct_plan}. {@code status} is 0 on success; a
	 * refused plan has {@code plan == 0} and, for -9, {@code neededKeys} reports the
	 * total fresh-key pool needed for a retry.
	 */
	public record StructPlan(int status, long plan, int mirrorAction, boolean rebuild, int state,
			int newBlockId, int neededKeys) {
		/** @return true when the kernel produced a plan */
		public boolean ok() {
			return status == GN_OK;
		}
	}

	/** Result of {@code gn_mem_struct_commit}. */
	public record StructCommit(int status, int newBlockId) {
		/** @return true when the commit succeeded */
		public boolean ok() {
			return status == GN_OK;
		}
	}

	/**
	 * Pure structure planner. Reads rows from the two tables, never writes. A
	 * short fresh-key pool returns {@code -9} with {@code neededKeys}; retry with a
	 * larger consecutive pool at the same base.
	 * @param manager native manager handle
	 * @param op the operation
	 * @param blocksTable native block-table projection handle
	 * @param subsTable native sub-block-table projection handle
	 * @param blockKeyBase first fresh block key, ignored when count is 0
	 * @param blockKeyCount number of fresh block keys supplied
	 * @param subKeyBase first fresh sub-block key, ignored when count is 0
	 * @param subKeyCount number of fresh sub-block keys supplied
	 * @param gbyte granularity, 0 means the kernel default (1 GiB)
	 * @return the plan outcome; failures are described by {@link #lastError()}
	 */
	public StructPlan structPlan(long manager, StructOp op, long blocksTable, long subsTable,
			long blockKeyBase, int blockKeyCount, long subKeyBase, int subKeyCount, long gbyte) {
		if (op == null || blockKeyCount < 0 || subKeyCount < 0 ||
			(blockKeyCount > 0 && (blockKeyBase < 0 ||
				blockKeyBase > Long.MAX_VALUE - (blockKeyCount - 1)))) {
			failLocally(GN_MEM_ILLEGAL_ARG);
			return new StructPlan(GN_MEM_ILLEGAL_ARG, 0, 0, false, 0, -1, 0);
		}
		if (subKeyCount > 0 && (subKeyBase < 0 ||
			subKeyBase > Long.MAX_VALUE - (subKeyCount - 1))) {
			failLocally(GN_MEM_ILLEGAL_ARG);
			return new StructPlan(GN_MEM_ILLEGAL_ARG, 0, 0, false, 0, -1, 0);
		}
		try (Arena arena = Arena.ofConfined()) {
			MemorySegment request =
				arena.allocate(STRUCT_PLAN_REQUEST_BYTES, STRUCT_PLAN_REQUEST_ALIGN);
			request.set(ValueLayout.JAVA_INT_UNALIGNED,
				STRUCT_PLAN_REQUEST_OP_OFFSET + STRUCT_OP_KIND_OFFSET, op.kind());
			request.set(ValueLayout.JAVA_INT_UNALIGNED,
				STRUCT_PLAN_REQUEST_OP_OFFSET + STRUCT_OP_BLOCK_ID_OFFSET, op.blockId());
			request.set(ValueLayout.JAVA_INT_UNALIGNED,
				STRUCT_PLAN_REQUEST_OP_OFFSET + STRUCT_OP_OTHER_BLOCK_ID_OFFSET,
				op.otherBlockId());
			request.set(ValueLayout.JAVA_LONG_UNALIGNED,
				STRUCT_PLAN_REQUEST_OP_OFFSET + STRUCT_OP_SPLIT_OFFSET_OFFSET, op.splitOffset());
			request.set(ValueLayout.JAVA_BYTE,
				STRUCT_PLAN_REQUEST_OP_OFFSET + STRUCT_OP_INITIAL_VALUE_OFFSET, op.initialValue());
			request.set(ValueLayout.JAVA_BYTE,
				STRUCT_PLAN_REQUEST_OP_OFFSET + STRUCT_OP_SPACE_FLAGS_OFFSET,
				(byte) op.spaceFlags());
			request.set(ValueLayout.JAVA_LONG, STRUCT_PLAN_REQUEST_BLOCKS_TABLE_OFFSET,
				blocksTable);
			request.set(ValueLayout.JAVA_LONG, STRUCT_PLAN_REQUEST_SUBS_TABLE_OFFSET, subsTable);
			request.set(ValueLayout.ADDRESS, STRUCT_PLAN_REQUEST_MAIN_OFFSET, MemorySegment.NULL);
			request.set(ValueLayout.ADDRESS, STRUCT_PLAN_REQUEST_OTHER_OFFSET, MemorySegment.NULL);
			MemorySegment blockKeys = keyPool(arena, blockKeyBase, blockKeyCount);
			MemorySegment subKeys = keyPool(arena, subKeyBase, subKeyCount);
			request.set(ValueLayout.ADDRESS, STRUCT_PLAN_REQUEST_BLOCK_KEYS_OFFSET, blockKeys);
			request.set(ValueLayout.JAVA_INT, STRUCT_PLAN_REQUEST_BLOCK_KEY_COUNT_OFFSET,
				blockKeyCount);
			request.set(ValueLayout.JAVA_INT, STRUCT_PLAN_REQUEST_SUB_KEY_COUNT_OFFSET,
				subKeyCount);
			request.set(ValueLayout.ADDRESS, STRUCT_PLAN_REQUEST_SUB_KEYS_OFFSET, subKeys);
			request.set(ValueLayout.JAVA_LONG, STRUCT_PLAN_REQUEST_GBYTE_OFFSET, gbyte);
			MemorySegment result = arena.allocate(STRUCT_RESULT_BYTES, STRUCT_RESULT_ALIGN);
			int status = (int) memStructPlan.invokeExact(manager, request, result);
			int needed = result.get(ValueLayout.JAVA_INT_UNALIGNED,
				STRUCT_RESULT_NEEDED_KEYS_OFFSET);
			if (status != GN_OK) {
				failFromKernel(status);
				return new StructPlan(status, 0, 0, false, 0, -1, needed);
			}
			StructPlan plan = new StructPlan(status,
				result.get(ValueLayout.JAVA_LONG_UNALIGNED, STRUCT_RESULT_PLAN_OFFSET),
				result.get(ValueLayout.JAVA_BYTE, STRUCT_RESULT_MIRROR_ACTION_OFFSET),
				result.get(ValueLayout.JAVA_BYTE, STRUCT_RESULT_REBUILD_OFFSET) != 0,
				result.get(ValueLayout.JAVA_BYTE, STRUCT_RESULT_STATE_OFFSET),
				result.get(ValueLayout.JAVA_INT_UNALIGNED, STRUCT_RESULT_NEW_BLOCK_ID_OFFSET),
				needed);
			succeed();
			return plan;
		}
		catch (Throwable t) {
			Msg.debug(NativeMemoryView.class, "gn_mem_struct_plan failed: " + t);
			failLocally(GN_MEM_INTERNAL);
			return new StructPlan(GN_MEM_INTERNAL, 0, 0, false, 0, -1, 0);
		}
	}

	private static MemorySegment keyPool(Arena arena, long base, int count) {
		if (count == 0) {
			return MemorySegment.NULL;
		}
		MemorySegment keys = arena.allocate((long) count * Long.BYTES, Long.BYTES);
		for (int i = 0; i < count; i++) {
			keys.setAtIndex(ValueLayout.JAVA_LONG_UNALIGNED, i, base + i);
		}
		return keys;
	}

	/**
	 * Commit a plan once. The plan remains registered until {@link #structAbort}.
	 * @param manager native manager handle
	 * @param plan plan handle from {@link #structPlan}
	 * @return status and the new split block key (-1 for other operations)
	 */
	public StructCommit structCommit(long manager, long plan) {
		if (plan == 0) {
			failLocally(GN_MEM_ILLEGAL_ARG);
			return new StructCommit(GN_MEM_ILLEGAL_ARG, -1);
		}
		try (Arena arena = Arena.ofConfined()) {
			MemorySegment newBlock = arena.allocate(ValueLayout.JAVA_INT);
			int status = (int) memStructCommit.invokeExact(manager, plan, newBlock);
			if (status != GN_OK) {
				failFromKernel(status);
				return new StructCommit(status, -1);
			}
			int id = newBlock.get(ValueLayout.JAVA_INT, 0);
			succeed();
			return new StructCommit(status, id);
		}
		catch (Throwable t) {
			Msg.debug(NativeMemoryView.class, "gn_mem_struct_commit failed: " + t);
			failLocally(GN_MEM_INTERNAL);
			return new StructCommit(GN_MEM_INTERNAL, -1);
		}
	}

	/**
	 * Discard a plan without writing. A second abort or an unknown plan is -1.
	 * @param manager native manager handle
	 * @param plan plan handle
	 * @return the kernel status
	 */
	public int structAbort(long manager, long plan) {
		try {
			int status = (int) memStructAbort.invokeExact(manager, plan);
			if (status != GN_OK) {
				failFromKernel(status);
				return status;
			}
			succeed();
			return GN_OK;
		}
		catch (Throwable t) {
			Msg.debug(NativeMemoryView.class, "gn_mem_struct_abort failed: " + t);
			failLocally(GN_MEM_INTERNAL);
			return GN_MEM_INTERNAL;
		}
	}

	/**
	 * Result of {@link #addBlockNative}. {@code status} is {@code 0} when the kernel wrote
	 * the block row and every sub row; a refusal wrote nothing (the kernel rolls a partial
	 * write back) and reports {@code blockId == -1} with an empty {@code subKeys}.
	 * @param status kernel status code
	 * @param blockId the key the block row was written with, {@code -1} on refusal
	 * @param subKeys the keys the sub rows were written with, empty on refusal
	 */
	public record AddBlock(int status, int blockId, long[] subKeys) {
		/** @return true when the kernel wrote the block row and all its sub rows */
		public boolean ok() {
			return status == GN_OK;
		}
	}

	/**
	 * Write one V3 {@code Memory Blocks} row and its {@code Sub Memory Blocks} rows with a
	 * single kernel call ({@code gn_mem_struct_add_block}, header :2739-2750). The kernel
	 * allocates both keys, rewrites each sub row's {@code parent_id} to the final block key,
	 * verifies the block's own {@code Address Map} key range, publishes exactly one
	 * {@code GN_EV_MEM_BLOCK_ADDED} (11) fact and adds the range to the address-index
	 * projection; a failure removes everything it wrote.
	 * <p>
	 * Base rows stay the shell's duty: {@code updateAddressMapForAllAddresses} must have run
	 * before this call, or the kernel refuses with {@code -4} instead of inventing a base.
	 * The caller keeps the object cache, the {@code SubMemoryBlock} list and the
	 * Buffer/FileBytes chains.
	 *
	 * @param manager native buffer manager handle
	 * @param blocksTable native {@code Memory Blocks} projection handle
	 * @param subsTable native {@code Sub Memory Blocks} projection handle
	 * @param addrMapTable native {@code Address Map} projection handle
	 * @param addrMapSnapshot the address-map snapshot the row's start key was encoded with
	 * @param name block name, or null for SQL NULL
	 * @param comments comments, or null for SQL NULL
	 * @param source source name, or null for SQL NULL
	 * @param flags block flags
	 * @param startAddr block start address key
	 * @param length block length
	 * @param segment segment id
	 * @param subs the sub rows; {@code parentId} is ignored and rewritten by the kernel
	 * @return the keys the kernel used, or the refusal in {@code status}
	 */
	public AddBlock addBlockNative(long manager, long blocksTable, long subsTable,
			long addrMapTable, byte[] addrMapSnapshot, String name, String comments,
			String source, int flags, long startAddr, long length, int segment,
			DecodedSubRow[] subs) {
		if (manager == 0 || blocksTable == 0 || subsTable == 0 || addrMapTable == 0
				|| addrMapSnapshot == null || addrMapSnapshot.length == 0 || subs == null) {
			failLocally(GN_MEM_ILLEGAL_ARG);
			return new AddBlock(GN_MEM_ILLEGAL_ARG, -1, new long[0]);
		}
		byte[] nb = name == null ? null : name.getBytes(StandardCharsets.UTF_8);
		byte[] cb = comments == null ? null : comments.getBytes(StandardCharsets.UTF_8);
		byte[] sb = source == null ? null : source.getBytes(StandardCharsets.UTF_8);
		try (Arena arena = Arena.ofConfined()) {
			MemorySegment blob = arena.allocate(addrMapSnapshot.length, 1);
			MemorySegment.copy(addrMapSnapshot, 0, blob, ValueLayout.JAVA_BYTE, 0,
				addrMapSnapshot.length);
			MemorySegment mapOut = arena.allocate(ValueLayout.JAVA_LONG);
			int rc = callAddrMapOpen(blob, addrMapSnapshot.length, mapOut);
			if (rc != GN_OK) {
				failFromKernel(rc);
				return new AddBlock(rc, -1, new long[0]);
			}
			long addrMap = mapOut.get(ValueLayout.JAVA_LONG, 0);
			try {
				MemorySegment row = arena.allocate(BLOCK_ROW_V3_BYTES, BLOCK_ROW_V3_ALIGN);
				putBlockRow(arena, row, nb, cb, sb, flags, startAddr, length, segment);
				MemorySegment subRows = allocateSubRows(arena, subs);
				MemorySegment blockOut = arena.allocate(ValueLayout.JAVA_INT);
				MemorySegment keyOut = arena.allocate((long) Math.max(1, subs.length) * Long.BYTES,
					Long.BYTES);
				int status = callStructAddBlock(manager, blocksTable, subsTable, addrMapTable,
					addrMap, row, subs.length, subRows, blockOut, keyOut);
				if (status != GN_OK) {
					failFromKernel(status);
					return new AddBlock(status, -1, new long[0]);
				}
				int blockId = blockOut.get(ValueLayout.JAVA_INT, 0);
				long[] keys = new long[subs.length];
				for (int i = 0; i < keys.length; i++) {
					keys[i] = keyOut.get(ValueLayout.JAVA_LONG_UNALIGNED, (long) i * Long.BYTES);
				}
				succeed();
				return new AddBlock(status, blockId, keys);
			}
			finally {
				closeAddrMap(addrMap);
			}
		}
		catch (IllegalStateException e) {
			Msg.debug(NativeMemoryView.class, "gn_mem_struct_add_block failed: " + e);
			failLocally(GN_MEM_INTERNAL);
			return new AddBlock(GN_MEM_INTERNAL, -1, new long[0]);
		}
	}

	/** Encode the sub rows of one {@link #addBlockNative} call into a plain array. */
	private static MemorySegment allocateSubRows(Arena arena, DecodedSubRow[] subs) {
		if (subs.length == 0) {
			return MemorySegment.NULL;
		}
		MemorySegment rows = arena.allocate((long) subs.length * SUB_ROW_V3_BYTES,
			SUB_ROW_V3_ALIGN);
		for (int i = 0; i < subs.length; i++) {
			DecodedSubRow sub = subs[i];
			putSubRow(rows, (long) i * SUB_ROW_V3_BYTES, 0, sub.kind(), sub.length(),
				sub.startOffset(), sub.data1(), sub.data2());
		}
		return rows;
	}

	/** Release the snapshot handle of one {@link #addBlockNative}; never masks the add. */
	private void closeAddrMap(long handle) {
		try {
			callAddrMapClose(handle);
		}
		catch (IllegalStateException e) {
			Msg.debug(NativeMemoryView.class, "gn_addr_map_close failed: " + e);
		}
	}

	/**
	 * Rebuild every block image from the two tables and detach images whose block
	 * row is gone. Call after a commit whose result has {@code rebuild == true}.
	 * @param manager native manager handle
	 * @param blocksTable native block-table projection handle
	 * @param subsTable native sub-block-table projection handle
	 * @param outBlocks single-element array receiving the block row count
	 * @return the kernel status
	 */
	public int rebuildFromTables(long manager, long blocksTable, long subsTable,
			int[] outBlocks) {
		if (outBlocks == null || outBlocks.length == 0) {
			failLocally(GN_MEM_ILLEGAL_ARG);
			return GN_MEM_ILLEGAL_ARG;
		}
		try (Arena arena = Arena.ofConfined()) {
			MemorySegment count = arena.allocate(ValueLayout.JAVA_INT);
			int status = (int) memRebuildFromTables.invokeExact(manager, blocksTable, subsTable,
				count);
			if (status != GN_OK) {
				failFromKernel(status);
				return status;
			}
			outBlocks[0] = count.get(ValueLayout.JAVA_INT, 0);
			succeed();
			return GN_OK;
		}
		catch (Throwable t) {
			Msg.debug(NativeMemoryView.class, "gn_mem_rebuild_from_tables failed: " + t);
			failLocally(GN_MEM_INTERNAL);
			return GN_MEM_INTERNAL;
		}
	}

	/* ==================== downcalls ==================== */

	private int callAttach(long manager, int blockId, MemorySegment array, int count) {
		try {
			return (int) memAttach.invokeExact(manager, blockId, array, count);
		}
		catch (Throwable t) {
			throw new IllegalStateException("gn_mem_attach: " + t, t);
		}
	}

	private int callReload(long manager, int blockId, MemorySegment array, int count) {
		try {
			return (int) memReload.invokeExact(manager, blockId, array, count);
		}
		catch (Throwable t) {
			throw new IllegalStateException("gn_mem_reload: " + t, t);
		}
	}

	private int callDetach(long manager, int blockId) {
		try {
			return (int) memDetach.invokeExact(manager, blockId);
		}
		catch (Throwable t) {
			throw new IllegalStateException("gn_mem_detach: " + t, t);
		}
	}

	private long callGetInto(long manager, int blockId, long offset, MemorySegment out, long len) {
		try {
			return (long) memGetInto.invokeExact(manager, blockId, offset, out, len);
		}
		catch (Throwable t) {
			throw new IllegalStateException("gn_mem_get_into: " + t, t);
		}
	}

	private long callPutInto(long manager, int blockId, long offset, MemorySegment in, long len) {
		try {
			return (long) memPutInto.invokeExact(manager, blockId, offset, in, len);
		}
		catch (Throwable t) {
			throw new IllegalStateException("gn_mem_put_into: " + t, t);
		}
	}

	private long callFileBytesHits(long manager) {
		try {
			return (long) memFileBytesHits.invokeExact(manager);
		}
		catch (Throwable t) {
			throw new IllegalStateException("gn_mem_file_bytes_hits: " + t, t);
		}
	}

	private Scratch scratch() {
		return scratch.get();
	}

	/**
	 * Per-thread destination plane for {@link #getInto}: the kernel writes into an
	 * aligned native segment and Java copies it into the caller's array, so the caller's
	 * array never needs a particular alignment. The plane grows on demand and is reused,
	 * so a steady read path allocates nothing.
	 */
	private static final class Scratch {
		private final Arena arena = Arena.ofConfined();
		private MemorySegment out;

		MemorySegment outAtLeast(int len) {
			if (out == null || out.byteSize() < len) {
				out = arena.allocate(Math.max(len, SCRATCH_BYTES), SUB_ALIGN);
			}
			return out;
		}
	}
}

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
	 * to 32 bytes, which is not compatible with a 1.0 kernel: the version is compared
	 * exactly, so a stale DLL is refused at load instead of decoding a shifted entry.
	 */
	private static final int EXPECTED_MINOR = 1;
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

	/**
	 * Sub-block kind for a span the shell could name no chain window for (a
	 * {@code FileBytes} sub-block whose storage layers were written, so only
	 * the layered chain holds the truth). The image must tile the block, so
	 * the span still occupies one entry — but with this kind the kernel
	 * refuses it with {@link #GN_MEM_NOT_IN_BLOCK} and keeps it out of the
	 * initialized projection, instead of lending the true kind a forged
	 * window at chain offset 0 (J-M3). Wire-only: never persisted to the
	 * sub-block type column (the persisted values stay 0..4). Mirrors
	 * {@code SubKind::Unrouted} in the kernel.
	 */
	public static final int SUB_KIND_UNROUTED = 5;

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

	/** First allocation of a scratch destination plane, in bytes. */
	private static final int SCRATCH_BYTES = 256;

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
	 * @param kind persisted sub-block type: {@code 0} BitMapped, {@code 1} ByteMapped,
	 *   {@code 2} Buffer, {@code 3} Uninitialized, {@code 4} FileBytes, or {@code 5}
	 *   ({@link #SUB_KIND_UNROUTED}) for a span with no chain window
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

/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package db;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemoryLayout.PathElement;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.NoSuchElementException;
import java.util.Properties;

import db.buffers.BufferMgr;
import ghidra.framework.Application;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.ClosedException;
import ghidra.util.task.TaskMonitor;

/**
 * FFM (JEP 454, {@code java.lang.foreign}) client for the {@code gn_table_*}
 * exports of the unified Rust kernel
 * ({@code native/ghidra-native/include/ghidra_native_db.h}, design
 * {@code docs/programdb/design/l1-table-dbrecord-design.md} §7).
 * <p>
 * One instance wraps exactly one native table handle, which is bound at
 * {@code gn_table_open} to the native {@link BufferMgr} it was opened over. The
 * handle is closed and disposed by {@link #close()}; it is never transferred
 * anywhere. Record bodies cross the boundary as flat bytes produced by
 * {@link DBRecordCodec}; this class is the only place where the codec and the
 * native page envelope are visible.
 * <p>
 * <b>Backend selection (design §5.2, §8).</b> {@link #tryOpen} returns
 * {@code null} - meaning "keep using the Java primary table" - unless <i>all</i>
 * of the following hold:
 * <ol>
 * <li>{@code ghidra.db.nativeBufferMgr.enabled}, {@code ghidra.db.nativeManaged.enabled}
 * and {@code ghidra.db.nativeTable.enabled} are true (all default false);</li>
 * <li>the DLL, its build-id and every required symbol are usable
 * ({@link #tryLoad()});</li>
 * <li>the {@link BufferMgr} is native ({@link BufferMgr#getNativeHandle()} is
 * non-zero);</li>
 * <li>the schema is supported by {@link DBRecordCodec#isSupported} (long keys,
 * field types 0..7, fewer than 128 sparse columns) and is not the master table
 * record schema.</li>
 * </ol>
 * Once selected, a native <i>open</i> or operation failure is reported as an
 * exception. There is no per-call Java fallback: mixing a partially native table
 * with the Java node code would corrupt the tree (design §5.2).
 * <p>
 * <b>Iterators.</b> A {@link RecordIterator} returned by {@link #iterator} owns
 * one native cursor. Cursors are closed before the table handle and are never
 * double closed, because {@code gn_table_iter_close} is not idempotent (Task 2
 * carry-forward).
 * <p>
 * A cursor slot plus the page of decoded bodies is only held while the cursor is
 * live, because the single-record access patterns of {@link Table}
 * ({@code getRecordBefore/After/AtOrBefore/AtOrAfter}, range deletes) create an
 * iterator, read one record and drop it. Two mechanisms keep that bounded:
 * <ul>
 * <li>an iterator which reaches the end of the range in one direction releases
 * its cursor and its cache immediately and unregisters itself, so a second
 * {@code hasNext()} at the end costs no downcall;</li>
 * <li>the owner releases a partially read iterator through
 * {@link #closeIterator(RecordIterator)}, the only iterator API reachable from
 * outside this class.</li>
 * </ul>
 */
final class NativeTableStorage implements TableStorage {

	private static final String DLL_NAME = "ghidra_native.dll";
	/** Feature gate for native tables; default off (design §8, DA58.1). */
	private static final String ENABLED_PROP = "ghidra.db.nativeTable.enabled";
	/** Lower-layer gate: the table must sit on a native buffer manager. */
	private static final String BUFFERMGR_ENABLED_PROP = "ghidra.db.nativeBufferMgr.enabled";
	/** Lower-layer gate: managed buffer files must be native too. */
	private static final String MANAGED_ENABLED_PROP = "ghidra.db.nativeManaged.enabled";
	/** Path override for this feature's DLL. */
	private static final String DLL_PROP = "ghidra.db.nativeTable.dll";
	/** Path override shared with the buffer-manager layer (same DLL). */
	private static final String DLL_PROP_SHARED = "ghidra.db.nativeBufferMgr.dll";
	/** Path override shared with the L0 file layer (same DLL). */
	private static final String DLL_PROP_LEGACY = "ghidra.db.native.buffers.dll";
	private static final String BUILD_ID_RESOURCE = "/ghidra_native_build.properties";
	private static final String BUILD_ID_KEY = "ghidra.native.kernel.sha256";
	private static final String EXPECTED_SHA_PROP = "ghidra.db.nativeCode.expectedSha256";
	private static final int EXPECTED_MAJOR = 1;
	private static final String IMPL_NAME = "NATIVE";
	/** Native buffer-manager handles already reported as shared, so each file
	 * warns once instead of once per table open. */
	private static final java.util.Set<Long> WARNED_SHARED =
		java.util.concurrent.ConcurrentHashMap.newKeySet();
	/* Status codes of the ABI (ghidra_native_db.h §2); GN_OK is the only success. */
	private static final int GN_OK = 0;
	private static final int GN_E_IO = -1;
	private static final int GN_E_EOF = -2;
	private static final int GN_E_CLOSED = -3;
	private static final int GN_E_ILLEGAL_ARG = -4;
	private static final int GN_E_NO_SUCH_ELEMENT = -5;
	private static final int GN_E_CANCELLED = -6;
	private static final int GN_E_ILLEGAL_STATE = -7;
	private static final int GN_E_BUFFER_TOO_SMALL = -9;
	private static final int GN_E_STALE_SNAPSHOT = -10;
	private static final int GN_E_BAD_HANDLE = -100;
	private static final int GN_E_INTERNAL = -101;

	private static final byte DIRECTION_FORWARD = 0;
	private static final byte DIRECTION_REVERSE = 1;

	/**
	 * Task 14d (F1) rollback switch: when true, a direction flip inside a decoded
	 * page steps back through that page instead of re-opening the native cursor,
	 * and an exhausted iterator keeps its decoded page (the native slot is still
	 * released) so reversing past an end stays a Java-side operation. Default
	 * false keeps the HEAD behaviour; a code revert is never required.
	 */
	static final String IN_PLACE_REVERSE_PROPERTY = "ghidra.db.nativeCursor.inplaceReverse";

	/** Current value of the rollback switch; read per iterator so tests can toggle it. */
	static boolean isInPlaceReverseEnabled() {
		return Boolean.parseBoolean(System.getProperty(IN_PLACE_REVERSE_PROPERTY, "false"));
	}

	/**
	 * Task 14d-2 single-record probe switch. When true, {@link #firstKeyInRange}
	 * and {@link #lastKeyInRange} answer a boundary question with one key-only
	 * descent instead of opening a cursor. Default false keeps the HEAD path.
	 */
	static final String RANGE_PROBE_PROPERTY = "ghidra.db.nativeCursor.rangeProbe";

	/** Current value of the probe switch; read per call so tests can toggle it. */
	static boolean isRangeProbeEnabled() {
		return Boolean.parseBoolean(System.getProperty(RANGE_PROBE_PROPERTY, "false"));
	}

	/**
	 * DA61 direction-agnostic anchored open switch. When true, a cursor opens on
	 * the leaf holding the anchor in ascending order (with the anchor index and
	 * both boundary flags) instead of a direction-trimmed page. Default false
	 * keeps the HEAD path, and the old {@code gn_table_iter_open} stays available.
	 */
	static final String ANCHORED_OPEN_PROPERTY = "ghidra.db.nativeCursor.anchoredOpen";

	/** Current value of the anchored-open switch; read once per iterator. */
	static boolean isAnchoredOpenEnabled() {
		return Boolean.parseBoolean(System.getProperty(ANCHORED_OPEN_PROPERTY, "false"));
	}

	/**
	 * P5 window-read switch. When true, the positioned single-record reads use
	 * {@code gn_table_read_at} (one descent, no cursor) and
	 * {@link NativeRecordIterator} pulls records in windows of
	 * {@link #WINDOW_RECORDS} from {@code gn_table_read_window} instead of one
	 * 4 KiB page per downcall. Enabled by default: an iterator opened for a
	 * single lookup must not assemble a whole leaf page. Set the property to
	 * {@code false} to keep the historical full-page open.
	 */
	static final String WINDOW_READ_PROPERTY = "ghidra.db.nativeCursor.windowRead";

	/** Current value of the window-read switch; read per call. */
	static boolean isWindowReadEnabled() {
		return Boolean.parseBoolean(System.getProperty(WINDOW_READ_PROPERTY, "true"));
	}

	/**
	 * L1′ prototype session switch. When true, {@link #open} binds a native
	 * session to the table handle and the hot-path calls (get/has/put/delete,
	 * positioned reads and cursor open) go through {@code gn_session_*} instead
	 * of the table handle. The session skips the Rust handle-registry lookup and
	 * its mutex; the engine lock and buffer-manager validation are unchanged.
	 * Default false keeps the table-handle path. Read once per open.
	 */
	static final String SESSION_PROPERTY = "ghidra.db.nativeSession.enabled";

	/** Current value of the session switch; read once per table open. */
	static boolean isSessionEnabled() {
		return Boolean.parseBoolean(System.getProperty(SESSION_PROPERTY, "false"));
	}

	/**
	 * L1′ step-2 record-view switch. When true (and a session is open), a
	 * positioned single-record read locates the record with one descent and
	 * decodes its body directly from the borrowed page image, without opening a
	 * cursor, assembling a page or copying the body into a Java array. Falls
	 * back to the window read for records which are not represented in a page
	 * image. Default false keeps the copying path.
	 */
	static final String RECORD_VIEW_PROPERTY = "ghidra.db.nativeRecordView.enabled";

	/** Current value of the record-view switch; read per call. */
	static boolean isRecordViewEnabled() {
		return Boolean.parseBoolean(System.getProperty(RECORD_VIEW_PROPERTY, "false"));
	}

	/**
	 * L1′ step-3 transaction-pin switch. When true, a page first touched by a
	 * read stays pinned in the native buffer manager until the next transaction
	 * boundary, so its image is served without a page-version lookup. Pins are
	 * flushed by the BufferMgr at checkpoint/undo/redo/save and by the DBHandle
	 * boundary hook; `lock_count` must be zero there. Default false.
	 */
	static final String TXN_PIN_PROPERTY = "ghidra.db.nativeTxnPin.enabled";

	/** Page cap for transaction pinning; beyond it the per-operation path runs. */
	static final String TXN_PIN_PAGES_PROPERTY = "ghidra.db.nativeTxnPin.maxPages";

	/** @return the pin limit for a new storage, or 0 when the switch is off */
	static int transactionPinLimit() {
		if (!Boolean.parseBoolean(System.getProperty(TXN_PIN_PROPERTY, "false"))) {
			return 0;
		}
		try {
			// The default must fit the 4 MiB native buffer-manager cache
			// (256 pages of 16 KiB); a larger set would lock more planes than
			// the cache holds and starve every unpinned page.
			return Math.max(0,
				Integer.parseInt(System.getProperty(TXN_PIN_PAGES_PROPERTY, "128")));
		}
		catch (NumberFormatException e) {
			return 128;
		}
	}

	/**
	 * Records per native window read. A window stops at this count or when the
	 * byte plane is full, whichever comes first. Kept small so an iterator that
	 * stops after its first record only pays for a few bodies; a consumer that
	 * really walks the window fetches the next one on demand.
	 */
	private static final int WINDOW_RECORDS = 8;
	/**
	 * Initial byte plane for one window read. It grows only when a single record
	 * does not fit, exactly like the HEAD page retry.
	 */
	private static final int MAX_WINDOW_BUFFER = 64 * 1024;

	/** First read buffer; a larger record triggers the buffer-too-small retry. */
	private static final int INITIAL_RECORD_BUFFER = 256;
	/** First iterator page buffer; a larger entry triggers the page retry. */
	private static final int INITIAL_PAGE_BUFFER = 4096;
	/**
	 * Reusable iterator page buffers. Iterator opens are one-shot and about half a
	 * million per import, so a fresh page buffer for each one dominated
	 * allocation. Buffers are leased to an iterator and returned on close,
	 * exhaustion, growth, or (for iterators abandoned without close) by the
	 * cleaner once the iterator becomes unreachable.
	 */
	private static final java.util.concurrent.ConcurrentLinkedQueue<byte[]> PAGE_BUFFERS =
		new java.util.concurrent.ConcurrentLinkedQueue<>();
	private static final java.util.concurrent.atomic.AtomicInteger PAGE_BUFFER_COUNT =
		new java.util.concurrent.atomic.AtomicInteger();
	/** Upper bound on buffers kept in the pool (64 x 4 KiB). */
	private static final int PAGE_BUFFER_POOL_LIMIT = 64;
	private static final java.lang.ref.Cleaner PAGE_BUFFER_CLEANER =
		java.lang.ref.Cleaner.create();

	private static byte[] acquirePageBuffer() {
		byte[] buffer = PAGE_BUFFERS.poll();
		if (buffer != null) {
			PAGE_BUFFER_COUNT.decrementAndGet();
			return buffer;
		}
		return new byte[INITIAL_PAGE_BUFFER];
	}

	/** Return a page buffer; only untouched initial-size buffers are pooled. */
	private static void releasePageBuffer(byte[] buffer) {
		if (buffer == null || buffer.length != INITIAL_PAGE_BUFFER) {
			return;
		}
		if (PAGE_BUFFER_COUNT.incrementAndGet() <= PAGE_BUFFER_POOL_LIMIT) {
			PAGE_BUFFERS.offer(buffer);
		}
		else {
			PAGE_BUFFER_COUNT.decrementAndGet();
		}
	}

	/**
	 * Ownership token for one pooled page buffer. {@link #take()} transfers the
	 * buffer back to the caller exactly once, so a late cleaner run cannot return
	 * a buffer that is already in use elsewhere.
	 */
	private static final class PageLease implements Runnable {
		private byte[] buffer;

		PageLease(byte[] buffer) {
			this.buffer = buffer;
		}

		synchronized byte[] take() {
			byte[] taken = buffer;
			buffer = null;
			return taken;
		}

		@Override
		public void run() {
			byte[] released;
			synchronized (this) {
				released = buffer;
				buffer = null;
			}
			releasePageBuffer(released);
		}
	}
	/**
	 * Hard ceiling for one record body or one iterator page. A required size
	 * beyond this is reported as an {@link IOException} instead of an unbounded
	 * allocation (design §7.4: never truncate silently, but never grow without
	 * bound either).
	 */
	private static final int MAX_BUFFER = 1 << 26;

	/**
	 * Largest anchored window (DA61) the Java side will hold. Any leaf window
	 * above the default page budget falls back to the HEAD directional page, so
	 * an anchored iterator never pins more memory than a HEAD iterator. Measured
	 * cost: a whole-leaf window is ~4× slower per open and, at 16 KB, exhausted
	 * a 2 GB heap with the wave4 workload, so this stays at the HEAD budget.
	 */
	private static final int MAX_ANCHORED_WINDOW = INITIAL_PAGE_BUFFER;

	/** {@code struct gn_table_statistics} (design §7.2): five int32 fields. */
	private static final MemoryLayout GN_TABLE_STATISTICS = MemoryLayout.structLayout(
		ValueLayout.JAVA_INT.withName("buffer_count"), ValueLayout.JAVA_INT.withName("size"),
		ValueLayout.JAVA_INT.withName("interior_node_count"),
		ValueLayout.JAVA_INT.withName("record_node_count"),
		ValueLayout.JAVA_INT.withName("chained_buffer_count"));
	private static final long O_BUFFER_COUNT =
		GN_TABLE_STATISTICS.byteOffset(PathElement.groupElement("buffer_count"));
	private static final long O_SIZE =
		GN_TABLE_STATISTICS.byteOffset(PathElement.groupElement("size"));
	private static final long O_INTERIOR =
		GN_TABLE_STATISTICS.byteOffset(PathElement.groupElement("interior_node_count"));
	private static final long O_RECORD_NODE =
		GN_TABLE_STATISTICS.byteOffset(PathElement.groupElement("record_node_count"));
	private static final long O_CHAINED =
		GN_TABLE_STATISTICS.byteOffset(PathElement.groupElement("chained_buffer_count"));

	/**
	 * {@code struct gn_table_shape}: the five statistics fields plus
	 * {@code i64 record_count} at offset 24 (the 8-byte alignment is part of the
	 * ABI). Unlike {@code record_node_count}, which counts leaves, this is the row
	 * count, and it is a full traversal of the leaves - hence the epoch cache.
	 */
	private static final MemoryLayout GN_TABLE_SHAPE = MemoryLayout.structLayout(
		ValueLayout.JAVA_INT.withName("buffer_count"), ValueLayout.JAVA_INT.withName("size"),
		ValueLayout.JAVA_INT.withName("interior_node_count"),
		ValueLayout.JAVA_INT.withName("record_node_count"),
		ValueLayout.JAVA_INT.withName("chained_buffer_count"), MemoryLayout.paddingLayout(4),
		ValueLayout.JAVA_LONG.withName("record_count"));
	private static final long O_SHAPE_RECORD_COUNT =
		GN_TABLE_SHAPE.byteOffset(PathElement.groupElement("record_count"));

	/** Page entry key, {@code i64} big-endian at any offset (§6.5). */
	private static final ValueLayout.OfLong PAGE_KEY =
		ValueLayout.JAVA_LONG_UNALIGNED.withOrder(java.nio.ByteOrder.BIG_ENDIAN);
	/** Page entry body length, {@code i32} big-endian at any offset (§6.5). */
	private static final ValueLayout.OfInt PAGE_BODY_LENGTH =
		ValueLayout.JAVA_INT_UNALIGNED.withOrder(java.nio.ByteOrder.BIG_ENDIAN);

	/** {@code struct gn_monitor}: cancel callback plus its opaque context. */
	private static final MemoryLayout GN_MONITOR = MemoryLayout.structLayout(
		ValueLayout.ADDRESS.withName("is_cancelled"), ValueLayout.ADDRESS.withName("ctx"));
	private static final long O_MON_FN =
		GN_MONITOR.byteOffset(PathElement.groupElement("is_cancelled"));
	private static final long O_MON_CTX =
		GN_MONITOR.byteOffset(PathElement.groupElement("ctx"));

	/*
	 * The monitor bridge of the ABI: an upcall stub cannot capture a Java object,
	 * and the callback runs on the calling thread, so the monitor of the current
	 * call is parked in a ThreadLocal.
	 */
	private static final ThreadLocal<TaskMonitor> CALL_MONITOR = new ThreadLocal<>();
	private static final FunctionDescriptor CANCEL_DESC =
		FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS);
	private static final MethodHandle CANCEL_STUB = findCancelStub();


	/*
	 * Per-thread native scratch. The ABI moves record bodies and iterator pages as
	 * caller-allocated byte planes, and FFM rejects a heap segment
	 * (MemorySegment.ofArray) as a downcall argument, so each thread keeps one
	 * growable native plane plus the small out-parameter slots. Nothing here is
	 * allocated per call, and no segment ever outlives the call that filled it:
	 * bytes are copied in and out of Java arrays at the boundary.
	 */
	private static final ThreadLocal<Scratch> SCRATCH = ThreadLocal.withInitial(Scratch::new);

	/** The loaded library, or null while the feature is off / unusable. */
	private static Loader loader;

	private final Loader lib;
	/** Schema of this table; every body is encoded and decoded with it. */
	private final Schema schema;
	/** Owning table, or null for the package-private test hook. */
	private final Table owner;
	/** Native table handle; 0 once closed. */
	private long tableHandle;
	/** The master row facts handed to the kernel before any key allocation. */
	private boolean keyBindingBound;
	/**
	 * Native session token of the L1′ prototype, or 0 when the switch is off or
	 * the storage is closed. Owned exclusively here: closed exactly once, before
	 * the table handle.
	 */
	private long sessionHandle;
	/** Data-path downcalls issued by this instance. */
	private long calls;
	private boolean closed;
	/** Successful {@code gn_table_dispose} downcalls; test observation hook. */
	private int disposeCount;
	/**
	 * Kernel row count of this table, or -1 while unknown. The master record's
	 * record-count column is only a Java mirror, so the engine's own count is the
	 * truth; the cache exists because {@code gn_table_get_shape} counts rows by
	 * walking every leaf.
	 */
	private long cachedRecordCount = -1;
	/**
	 * Kernel epoch ({@link #kernelModCount()}) {@link #cachedRecordCount} belongs
	 * to, or -1 while unknown. Any epoch mismatch re-reads the shape, which is
	 * what makes a write from another writer (a pure kernel write, an undo, a
	 * second handle) visible to the next {@link #recordCount()}.
	 */
	private long cachedRecordEpoch = -1;
	/** Iterators owning a native cursor of this table. */
	private final List<NativeRecordIterator> iterators = new ArrayList<>();

	/** Window-read switch snapshotted when the storage is opened. */
	private final boolean windowReadEnabled;
	/** Record-view switch snapshotted when the storage is opened. */
	private final boolean recordViewEnabled;
	/** LS-2 code-M3 kernel row codec, or null to keep the Java baseline. */
	private final NativeCodeRowCodec rowCodec;
	/** LS-5a M2 kernel row codec, or null to keep the Java baseline. */
	private final NativeDataTypeRowCodec dtRowCodec;
	/** LS-5b M2 kernel leaf row codec, or null to keep the Java baseline. */
	private final NativeDataTypeLeafRowCodec dtLeafRowCodec;


	private NativeTableStorage(Loader lib, Table owner, Schema schema, long tableHandle,
			long sessionHandle) {
		this.lib = lib;
		this.owner = owner;
		this.schema = schema;
		this.tableHandle = tableHandle;
		this.sessionHandle = sessionHandle;
		this.windowReadEnabled = isWindowReadEnabled();
		this.recordViewEnabled = isRecordViewEnabled();
		this.rowCodec = NativeCodeRowCodec.forSchema(schema);
		if (rowCodec != null) {
			Msg.debug(NativeTableStorage.class, "code-M3 native row codec ACTIVE table=" +
				(owner == null ? "?" : owner.getName()) + " kind=" + rowCodec.kind());
		}
		this.dtRowCodec = NativeDataTypeRowCodec.forSchema(schema);
		if (dtRowCodec != null) {
			Msg.debug(NativeTableStorage.class, "datatype-M2 native row codec ACTIVE table=" +
				(owner == null ? "?" : owner.getName()) + " kind=" + dtRowCodec.kind());
		}
		this.dtLeafRowCodec = NativeDataTypeLeafRowCodec.forSchema(schema);
		if (dtLeafRowCodec != null) {
			Msg.debug(NativeTableStorage.class, "datatype-leaf-M2 native row codec ACTIVE table=" +
				(owner == null ? "?" : owner.getName()) + " kind=" + dtLeafRowCodec.kind());
		}
	}

	/* ==================== selection (design §5.2, §8) ==================== */

	/**
	 * True when all three native switches are enabled. The table switch alone is
	 * not enough: a native table over a Java buffer manager would reintroduce the
	 * callback path DA32 removed (design §8).
	 * @return true if the three-switch gate is open
	 */
	static boolean isRequested() {
		return enabled(ENABLED_PROP) && enabled(BUFFERMGR_ENABLED_PROP) &&
			enabled(MANAGED_ENABLED_PROP);
	}

	private static boolean enabled(String property) {
		String value = System.getProperty(property);
		if (value == null) {
			return false;
		}
		value = value.trim();
		return "true".equalsIgnoreCase(value) || "1".equals(value);
	}

	/**
	 * Open a native storage for a table when, and only when, the backend is
	 * usable and the table is in the first-stage whitelist.
	 * <p>
	 * Returning null is the <i>selection</i> fallback: nothing has been opened and
	 * the caller keeps using the Java node code. Once a handle is opened, failures
	 * throw.
	 * @param table owning table (may be null in tests)
	 * @param bmgr buffer manager of the table; must be native
	 * @param rootBufferId current root buffer id, or -1 for an empty table
	 * @param schema table schema
	 * @return the storage, or null to stay on the Java path
	 * @throws IOException if the native table exists but can not be opened
	 */
	static NativeTableStorage tryOpen(Table table, BufferMgr bmgr, int rootBufferId,
			Schema schema) throws IOException {
		if (!isRequested()) {
			return null;
		}
		if (!isWhitelisted(schema)) {
			return null;
		}
		Loader lib = tryLoad();
		if (lib == null) {
			return null;
		}
		long bmgrHandle = bmgr == null ? 0 : bmgr.getNativeHandle();
		if (bmgrHandle == 0) {
			return null;
		}
		if (isSharedSourceFile(lib, bmgrHandle)) {
			// A native table keeps a cross-operation page cache that is only
			// coherent while one native handle owns the file (design §16.1).
			// Another handle on the same source file means neither side can see
			// the other's writes, so this table stays on the Java path.
			if (WARNED_SHARED.add(bmgrHandle)) {
				Msg.warn(NativeTableStorage.class, "L1 native tables fall back to Java: another " +
					"native buffer manager has the same source file open" +
					(table == null ? "" : " (" + table.getName() + ")"));
			}
			return null;
		}
		return open(lib, table, bmgrHandle, rootBufferId, schema);
	}

	/**
	 * True when more than one native buffer manager is registered on the
	 * buffer file behind {@code bmgrHandle}.
	 * @param lib loaded DLL
	 * @param bmgrHandle native buffer manager handle
	 * @return true if another native handle owns the same source file
	 */
	private static boolean isSharedSourceFile(Loader lib, long bmgrHandle) {
		try {
			Scratch scratch = SCRATCH.get();
			int rc = (int) lib.sharedHandlesH.invokeExact(bmgrHandle, scratch.handle);
			if (rc != GN_OK) {
				return false;
			}
			return scratch.handle.get(ValueLayout.JAVA_INT, 0) > 1;
		}
		catch (Throwable t) {
			// An unusable probe must not silently enable the cache; treating the
			// file as shared only costs the Java fallback.
			Msg.debug(NativeTableStorage.class, "L1 native shared-file probe failed: " + t);
			return true;
		}
	}

	/**
	 * First-stage table whitelist (design §5.2 items 4-6, DA58.2).
	 * <p>
	 * The master table is identified by its schema: {@link MasterTable} creates its
	 * {@link Table} with the singleton {@link TableRecord#getTableRecordSchema()}
	 * schema, and this class can not look at the private {@link TableRecord} of a
	 * {@link Table}. Excluding a user table which happens to use that exact schema
	 * instance only costs a Java fallback.
	 * <p>
	 * Secondary index backing tables are excluded by the same codec predicate: such
	 * a table is created only for a schema with an indexed column, and
	 * {@link DBRecordCodec#isSupported} requests long key nodes, which an index
	 * table (whose key column is an {@link IndexField}) does not use.
	 */
	private static boolean isWhitelisted(Schema schema) {
		if (schema == null || schema == TableRecord.getTableRecordSchema()) {
			return false;
		}
		return DBRecordCodec.isSupported(schema);
	}

	/**
	 * Test-only constructor which skips the three-switch gate and the
	 * {@link BufferMgr} check so a test DLL can be exercised without a real
	 * managed buffer file. The engine of the test-only ABI feature still validates
	 * the handle it is given, so a live native buffer manager is required.
	 * @param bmgrHandle native buffer manager handle
	 * @param rootBufferId current root buffer id, or -1 for an empty table
	 * @param schema table schema
	 * @return an open storage
	 */
	static NativeTableStorage openWithHandleForTest(long bmgrHandle, int rootBufferId,
			Schema schema) {
		Loader lib = load(false);
		if (lib == null) {
			throw new IllegalStateException(
				"native table backend is unavailable (DLL, build-id or symbol missing)");
		}
		if (schema == null || !DBRecordCodec.isSupported(schema)) {
			throw new IllegalArgumentException("schema is not supported by the native record codec");
		}
		try {
			return open(lib, null, bmgrHandle, rootBufferId, schema);
		}
		catch (IOException e) {
			throw new IllegalStateException("native table open failed: " + e.getMessage(), e);
		}
	}

	private static NativeTableStorage open(Loader lib, Table table, long bmgrHandle,
			int rootBufferId, Schema schema) throws IOException {
		byte[] fieldTypes = schema.getEncodedFieldTypes();
		Scratch scratch = SCRATCH.get();
		MemorySegment types = MemorySegment.NULL;
		if (fieldTypes.length > 0) {
			types = scratch.dataAtLeast(fieldTypes.length);
			MemorySegment.copy(MemorySegment.ofArray(fieldTypes), 0, types, 0, fieldTypes.length);
		}
		int rc;
		try {
			rc = (int) lib.openH.invokeExact(bmgrHandle, rootBufferId, Field.LONG_TYPE,
				schema.getVersion(), types, fieldTypes.length, scratch.handle);
		}
		catch (Throwable t) {
			throw abiFailure("gn_table_open", t);
		}
		check(lib, rc, "gn_table_open");
		long handle = scratch.handle.get(ValueLayout.JAVA_LONG, 0);
		if (handle == 0) {
			throw new IOException("gn_table_open returned an empty table handle");
		}
		long session = 0;
		if (isSessionEnabled()) {
			try {
				rc = (int) lib.sessionOpenH.invokeExact(handle, scratch.handle);
			}
			catch (Throwable t) {
				releaseHandle(lib, handle);
				throw abiFailure("gn_session_open", t);
			}
			if (rc != GN_OK) {
				String text = message(lib, "gn_session_open", rc);
				releaseHandle(lib, handle);
				throw new IOException(text);
			}
			session = scratch.handle.get(ValueLayout.JAVA_LONG, 0);
			if (session == 0) {
				releaseHandle(lib, handle);
				throw new IOException("gn_session_open returned an empty session token");
			}
			int pinLimit = transactionPinLimit();
			if (pinLimit > 0) {
				try {
					rc = (int) lib.setPinLimitH.invokeExact(bmgrHandle, pinLimit);
					if (rc != GN_OK) {
						Msg.debug(NativeTableStorage.class, "gn_bmgr_set_pin_limit failed: " +
							message(lib, "gn_bmgr_set_pin_limit", rc));
					}
				}
				catch (Throwable t) {
					Msg.debug(NativeTableStorage.class,
						"gn_bmgr_set_pin_limit failed: " + t);
				}
			}
		}
		return new NativeTableStorage(lib, table, schema, handle, session);
	}

	/** Release a table handle whose open failed after the native slot existed. */
	private static void releaseHandle(Loader lib, long handle) {
		try {
			int closed = (int) lib.closeH.invokeExact(handle);
			if (closed != GN_OK) {
				Msg.debug(NativeTableStorage.class, "gn_table_close failed during open cleanup: " +
					closed);
			}
		}
		catch (Throwable t) {
			Msg.debug(NativeTableStorage.class, "gn_table_close failed during open cleanup: " + t);
		}
		try {
			int disposed = (int) lib.disposeH.invokeExact(handle);
			if (disposed != GN_OK) {
				Msg.debug(NativeTableStorage.class,
					"gn_table_dispose failed during open cleanup: " + disposed);
			}
		}
		catch (Throwable t) {
			Msg.debug(NativeTableStorage.class,
				"gn_table_dispose failed during open cleanup: " + t);
		}
	}

	/* ==================== loader ==================== */

	/**
	 * Load and bind the DLL once, gated on the three switches.
	 * @return the loader, or null when the native table backend is unavailable
	 */
	private static Loader tryLoad() {
		return load(true);
	}

	/**
	 * Test hook: load and bind the DLL through the normal three-switch gate.
	 * @return the loader, or null when the native table backend is unavailable
	 */
	static Loader loadForTest() {
		return tryLoad();
	}

	private static synchronized Loader load(boolean requireSwitch) {
		if (loader != null) {
			return loader;
		}
		if (requireSwitch && !isRequested()) {
			return null;
		}
		Arena arena = null;
		try {
			File dll = locateDll();
			if (dll == null || !verifyBuildId(dll)) {
				Msg.warn(NativeTableStorage.class,
					"L1 native table unavailable: DLL not found or build-id verification " +
						"failed for " + dll);
				return null;
			}
			arena = Arena.ofShared();
			SymbolLookup symbols = SymbolLookup.libraryLookup(dll.toPath(), arena);
			MethodHandle abiH = bind(symbols, "gn_abi_version",
				FunctionDescriptor.of(ValueLayout.JAVA_INT));
			int abi = (int) abiH.invokeExact();
			if ((abi >>> 16) != EXPECTED_MAJOR) {
				Msg.debug(NativeTableStorage.class, "L1 native table: ABI 0x" +
					Integer.toHexString(abi) + " has the wrong major version in " + dll);
				arena.close();
				return null;
			}
			Loader loaded = new Loader(arena, abi, symbols);
			loader = loaded;
			Msg.info(NativeTableStorage.class, "L1 native table ACTIVE dll=" +
				dll.getAbsolutePath() + " abi=0x" + Integer.toHexString(abi));
			return loaded;
		}
		catch (Throwable t) {
			Msg.debug(NativeTableStorage.class, "L1 native table load failed: " + t);
			if (arena != null) {
				try {
					arena.close();
				}
				catch (Throwable ignored) {
					// already failing
				}
			}
			return null;
		}
	}

	/**
	 * DLL resolution, same chain as {@link db.buffers.NativeBufferMgrBackend}:
	 * this feature's property then the shared property (an explicit override must
	 * not be shadowed by an installed copy), then {@link Application#getOSFile},
	 * then a copy already mapped into the process.
	 */
	private static File locateDll() {
		// The explicit property wins so a test or a developer override cannot be
		// shadowed by an installed copy found through the module registry.
		for (String prop : new String[] { DLL_PROP, DLL_PROP_SHARED, DLL_PROP_LEGACY }) {
			try {
				String path = System.getProperty(prop);
				if (path != null && !path.isBlank() && new File(path).isFile()) {
					return new File(path);
				}
			}
			catch (Throwable t) {
				// ignore malformed override
			}
		}
		try {
			File f = Application.getOSFile(DLL_NAME);
			if (f != null && f.isFile()) {
				return f;
			}
		}
		catch (Throwable t) {
			// module registry unavailable (e.g. app not initialized) - fall through
		}
		try {
			File local = new File(DLL_NAME).getAbsoluteFile();
			if (local.isFile() && SymbolLookup.loaderLookup().find("gn_abi_version").isPresent()) {
				return local;
			}
		}
		catch (Throwable t) {
			// loader lookup unavailable - fall through
		}
		return null;
	}

	private static boolean verifyBuildId(File dll) {
		String expected = System.getProperty(EXPECTED_SHA_PROP);
		if (expected == null || expected.isBlank()) {
			expected = readExpectedBuildId();
		}
		else {
			Msg.warn(NativeTableStorage.class, "L1 native table: build-id verification is using " +
				"the " + EXPECTED_SHA_PROP + " system property override for " + dll);
		}
		if (expected == null) {
			Msg.warn(NativeTableStorage.class,
				"L1 native table: no expected build-id is available for " + dll);
			return false;
		}
		String actual = sha256(dll);
		if (actual == null) {
			Msg.warn(NativeTableStorage.class,
				"L1 native table: build-id hashing failed for " + dll);
			return false;
		}
		if (!expected.equalsIgnoreCase(actual)) {
			Msg.warn(NativeTableStorage.class, "L1 native table: build-id mismatch for " + dll +
				" (expected " + expected + ", actual " + actual + ")");
			return false;
		}
		return true;
	}

	private static String readExpectedBuildId() {
		try (InputStream in = NativeTableStorage.class.getResourceAsStream(BUILD_ID_RESOURCE)) {
			if (in == null) {
				return null;
			}
			Properties props = new Properties();
			props.load(in);
			String value = props.getProperty(BUILD_ID_KEY);
			return (value == null || value.isBlank()) ? null : value.trim();
		}
		catch (Throwable t) {
			return null;
		}
	}

	private static String sha256(File file) {
		try {
			MessageDigest md = MessageDigest.getInstance("SHA-256");
			byte[] buffer = new byte[65536];
			try (InputStream in = new java.io.FileInputStream(file)) {
				int n;
				while ((n = in.read(buffer)) > 0) {
					md.update(buffer, 0, n);
				}
			}
			StringBuilder sb = new StringBuilder(64);
			for (byte b : md.digest()) {
				sb.append(String.format("%02x", b & 0xff));
			}
			return sb.toString();
		}
		catch (Throwable t) {
			return null;
		}
	}

	/**
	 * Mutations the kernel reports for this table (LS-1 T2).
	 *
	 * <p>
	 * A kernel-side write never moves {@link Table#modCount}, so a decoded page could
	 * be served from a counter that never saw it. The kernel counts a failed write too,
	 * which over-invalidates a page rather than serving a stale one. Returns 0 without a
	 * native table, so a test-only storage is inert.
	 *
	 * @return the kernel's mutation count, or 0 when there is nothing to ask
	 */
	long kernelModCount() {
		if (tableHandle == 0 || lib == null) {
			return 0;
		}
		try (Arena arena = Arena.ofConfined()) {
			MemorySegment out = arena.allocate(ValueLayout.JAVA_LONG);
			int rc = (int) lib.modCountH.invokeExact(tableHandle, out);
			return rc == 0 ? out.get(ValueLayout.JAVA_LONG, 0) : 0;
		}
		catch (Throwable t) {
			Msg.debug(NativeTableStorage.class, "gn_table_mod_count failed", t);
			return 0;
		}
	}

	/**
	 * Row count of the kernel table (LS-2 storage repair).
	 * <p>
	 * {@code gn_table_get_shape} is the only export which reports rows: the
	 * statistics struct counts leaves, so a row added inside an existing leaf moves
	 * no field there. The count reflects committed engine state at the moment of
	 * the call - nothing is cached inside the kernel - which is what lets a write
	 * made outside {@link Table} (a kernel put, a C11 memory-block creation) be
	 * seen by the next read here.
	 * <p>
	 * The traversal is not free, so the answer is cached under the kernel epoch
	 * {@code gn_table_mod_count} returns. Mutations of our own adjust the cached
	 * count from the put/delete flag instead of re-walking the tree
	 * ({@link #noteRecordCountDelta}); a failed downcall reports {@code -1} so the
	 * caller keeps the master column instead of believing a stale cache.
	 * @return row count, or -1 when the kernel can not answer
	 */
	@Override
	public int recordCount() {
		if (tableHandle == 0 || lib == null) {
			return -1;
		}
		long epoch = kernelModCount();
		if (cachedRecordCount >= 0 && cachedRecordEpoch == epoch) {
			return (int) cachedRecordCount;
		}
		long rows = readRecordCount();
		if (rows < 0) {
			return -1;
		}
		cachedRecordCount = rows;
		cachedRecordEpoch = epoch;
		return (int) rows;
	}

	/**
	 * Read {@code record_count} from {@code gn_table_get_shape}.
	 * @return row count, or -1 when the downcall failed
	 */
	private long readRecordCount() {
		Scratch scratch = SCRATCH.get();
		try {
			int rc = (int) lib.shapeH.invokeExact(tableHandle, scratch.shape);
			if (rc != GN_OK) {
				return -1;
			}
			return scratch.shape.get(ValueLayout.JAVA_LONG, O_SHAPE_RECORD_COUNT);
		}
		catch (Throwable t) {
			Msg.debug(NativeTableStorage.class, "gn_table_get_shape failed", t);
			return -1;
		}
	}

	/**
	 * Keep the cached row count in step with a write of our own, using the
	 * inserted/deleted flag the kernel returned (there is no row counter in the
	 * tree, so re-reading after every write would be a whole-tree walk).
	 * <p>
	 * One successful {@code gn_table_put}/{@code gn_table_delete} bumps the kernel
	 * epoch exactly once, so the cache key advances with it and the next
	 * {@link #recordCount()} costs no downcall. A wrong guess can only leave the
	 * key too low - a later write from another writer then mismatches and the shape
	 * is re-read - never too high, because a mismatch always resets the key to the
	 * epoch that was actually read.
	 * @param delta +1 for an insert, -1 for a delete, 0 for a write that replaced
	 * or removed nothing
	 */
	private void noteRecordCountDelta(int delta) {
		if (cachedRecordCount < 0 || cachedRecordEpoch < 0) {
			return; // nothing cached: the next read takes the kernel's word
		}
		cachedRecordCount = Math.max(0, cachedRecordCount + delta);
		cachedRecordEpoch++;
	}

	private static MethodHandle bind(SymbolLookup symbols, String name, FunctionDescriptor desc) {
		return Linker.nativeLinker()
				.downcallHandle(symbols.find(name)
						.orElseThrow(() -> new IllegalStateException("missing symbol: " + name)),
					desc);
	}

	/** {@code MethodHandle} for the monitor callback; null means upcalls are unavailable. */
	private static MethodHandle findCancelStub() {
		try {
			return MethodHandles.lookup()
					.findStatic(NativeTableStorage.class, "cancelStub",
						MethodType.methodType(int.class, MemorySegment.class));
		}
		catch (ReflectiveOperationException e) {
			Msg.debug(NativeTableStorage.class,
				"L1 native table: cancel callback stub unavailable: " + e);
			return null;
		}
	}

	/** Upcall body; runs on the calling thread, so the ThreadLocal lookup is safe. */
	private static int cancelStub(MemorySegment ctx) {
		TaskMonitor monitor = CALL_MONITOR.get();
		return (monitor != null && monitor.isCancelled()) ? 1 : 0;
	}


	/* ==================== data path ==================== */

	@Override
	public String impl() {
		return IMPL_NAME;
	}

	@Override
	public boolean tracksOwnRoot() {
		// The native engine keeps its root and its page images; a root written into
		// the master record by an undo/redo of an operation it did not perform must
		// reopen it instead of letting it traverse the old tree.
		return true;
	}

	@Override
	public long nativeCalls() {
		return calls;
	}

	/**
	 * Bind this native table to the master row carrying its key high-water mark.
	 * The kernel reads col7 at bind time; a failure is an open failure, never a
	 * silent Java fallback (U0 design §4.2/§4.4).
	 */
	@Override
	public void bindMaster(int masterRoot, long tableNum) throws IOException {
		ensureOpen();
		int rc;
		try {
			rc = (int) lib.bindMasterH.invokeExact(tableHandle, masterRoot, tableNum);
		}
		catch (Throwable t) {
			throw abiFailure("gn_table_bind_master", t);
		}
		check(lib, rc, "gn_table_bind_master");
		keyBindingBound = true;
	}

	/**
	 * Peek the next key from the kernel. The value is stable until a put moves the
	 * high-water mark; no Java arithmetic is involved (U0 design §4.2).
	 */
	@Override
	public long allocKey() throws IOException {
		ensureOpen();
		Scratch scratch = SCRATCH.get();
		int rc;
		try {
			++calls;
			rc = (int) lib.allocKeyH.invokeExact(tableHandle, scratch.handle);
		}
		catch (Throwable t) {
			throw abiFailure("gn_table_alloc_key", t);
		}
		check(lib, rc, "gn_table_alloc_key");
		return scratch.handle.get(ValueLayout.JAVA_LONG, 0);
	}

	/**
	 * Reset the kernel high-water mark to {@code Long.MIN_VALUE} (LS-2 #10,
	 * DA181): the kernel half of {@code Table.deleteAll}, which has already
	 * deleted every row. A bound storage rewrites master column 7 to
	 * {@code Long.MIN_VALUE} in the caller's transaction, so the reset is
	 * persisted state a rebind reloads and an abort rolls back; an unbound
	 * storage clears only the kernel cache.
	 * @throws IOException database IO error
	 */
	@Override
	public void clearKeys() throws IOException {
		ensureOpen();
		int rc;
		try {
			++calls;
			rc = (int) lib.clearKeysH.invokeExact(tableHandle);
		}
		catch (Throwable t) {
			throw abiFailure("gn_table_clear_keys", t);
		}
		check(lib, rc, "gn_table_clear_keys");
	}

	/**
	 * Pair form of the kernel key state for tests and diagnostics: max key and
	 * next key. The ABI struct is two consecutive int64 values (G1 header).
	 * @return {maxKey, nextKey}
	 */
	long[] keyState() throws IOException {
		ensureOpen();
		Scratch scratch = SCRATCH.get();
		MemorySegment state = scratch.dataAtLeast(16);
		int rc;
		try {
			rc = (int) lib.keyStateH.invokeExact(tableHandle, state);
		}
		catch (Throwable t) {
			throw abiFailure("gn_table_key_state", t);
		}
		check(lib, rc, "gn_table_key_state");
		return new long[] { state.get(ValueLayout.JAVA_LONG, 0),
			state.get(ValueLayout.JAVA_LONG, 8) };
	}

	/** Test hook: whether {@link #bindMaster(int, long)} succeeded on this handle. */
	boolean keyBindingBound() {
		return keyBindingBound;
	}

	@Override
	public DBRecord get(long key) throws IOException {
			ensureOpen();
			int capacity = INITIAL_RECORD_BUFFER;
			for (;;) {
				Scratch scratch = SCRATCH.get();
				MemorySegment out = scratch.dataAtLeast(capacity);
				int rc;
				try {
					++calls;
					if (sessionHandle != 0) {
						rc = (int) lib.sessionGetH.invokeExact(sessionHandle, key, out, capacity,
							scratch.length, scratch.found);
					}
					else {
						rc = (int) lib.getH.invokeExact(tableHandle, key, out, capacity,
							scratch.length, scratch.found);
					}
				}
				catch (Throwable t) {
					throw abiFailure(sessionHandle != 0 ? "gn_session_get" : "gn_table_get", t);
				}
				if (rc == GN_E_BUFFER_TOO_SMALL) {
					capacity = nextCapacity(capacity, scratch.length.get(ValueLayout.JAVA_INT, 0),
						"gn_table_get");
					continue;
				}
				check(lib, rc, "gn_table_get");
				if (scratch.found.get(ValueLayout.JAVA_BYTE, 0) == 0) {
					return null;
				}
				int length = scratch.length.get(ValueLayout.JAVA_INT, 0);
				if (length < 0 || length > capacity) {
					throw new IOException("gn_table_get reported " + length +
						" bytes into a " + capacity + " byte buffer");
				}
				return decodeBody(key, out, 0, length);
			}
	}

	@Override
	public DBRecord getRecordAt(long startKey, boolean inclusive, boolean forward)
			throws IOException {
		ensureOpen();
		if (!windowReadEnabled) {
			return TableStorage.super.getRecordAt(startKey, inclusive, forward);
		}
		if (sessionHandle != 0 && recordViewEnabled) {
			long view = lookupView(startKey, inclusive, forward);
			if (view == 0) {
				return null;
			}
			if (view > 0) {
				try {
					DBRecord record = readView(view);
					if (record != null) {
						return record;
					}
					// A stale token has already been dropped by the native side.
				}
				finally {
					releaseView(view);
				}
			}
			// -1 (not representable) or stale: use the copying page read.
		}
		return getRecordAtPage(startKey, inclusive, forward);
	}

	/**
	 * Register a native view of the record at this position.
	 * @return a positive view token, 0 when the range is empty, or -1 when the
	 * record is not represented in a page image (the caller must re-read)
	 */
	private long lookupView(long startKey, boolean inclusive, boolean forward)
			throws IOException {
		Scratch scratch = SCRATCH.get();
		byte direction = forward ? DIRECTION_FORWARD : DIRECTION_REVERSE;
		int rc;
		try {
			++calls;
			rc = (int) lib.sessionLookupViewH.invokeExact(sessionHandle, startKey,
				(byte) (inclusive ? 1 : 0), direction, scratch.view, scratch.offset,
				scratch.viewLength, scratch.viewKey, scratch.found);
		}
		catch (Throwable t) {
			throw abiFailure("gn_session_lookup_view", t);
		}
		if (rc == GN_E_ILLEGAL_STATE) {
			return -1;
		}
		check(lib, rc, "gn_session_lookup_view");
		if (scratch.found.get(ValueLayout.JAVA_BYTE, 0) == 0) {
			return 0;
		}
		return scratch.view.get(ValueLayout.JAVA_LONG, 0);
	}

	/**
	 * Decode one view's body without copying it into a Java array.
	 * @return the decoded record, or null when the token is stale
	 */
	private DBRecord readView(long view) throws IOException {
		Scratch scratch = SCRATCH.get();
		int rc;
		try {
			++calls;
			rc = (int) lib.sessionViewH.invokeExact(sessionHandle, view, scratch.address,
				scratch.viewLength, scratch.viewKey);
		}
		catch (Throwable t) {
			throw abiFailure("gn_session_view", t);
		}
		if (rc == GN_E_ILLEGAL_STATE) {
			return null;
		}
		check(lib, rc, "gn_session_view");
		long address = scratch.address.get(ValueLayout.JAVA_LONG, 0);
		long length = scratch.viewLength.get(ValueLayout.JAVA_LONG, 0);
		long key = scratch.viewKey.get(ValueLayout.JAVA_LONG, 0);
		if (length < 0 || length > MAX_BUFFER) {
			throw new IOException("invalid record view length " + length);
		}
		if (address == 0 && length != 0) {
			throw new IOException("record view has a null address");
		}
		MemorySegment body = MemorySegment.ofAddress(address).reinterpret(length);
		return decodeBody(key, body, 0, (int) length);
	}

	/** Release a view; a stale or already released token is harmless. */
	private void releaseView(long view) {
		try {
			++calls;
			int rc = (int) lib.sessionViewReleaseH.invokeExact(sessionHandle, view);
			if (rc != GN_OK) {
				Msg.debug(NativeTableStorage.class,
					"gn_session_view_release failed: " + message(lib, "gn_session_view_release", rc));
			}
		}
		catch (Throwable t) {
			Msg.debug(NativeTableStorage.class, "gn_session_view_release failed: " + t);
		}
	}

	/**
	 * Discard every outstanding record view of this storage. Called after an
	 * undo/redo notification, which can move the tree without a write through
	 * this engine. A write through the engine invalidates views by itself.
	 */
	@Override
	public void invalidateViews() {
		// An undo/redo restores rows without a write through this storage, so the
		// epoch-keyed row count is dropped with the views.
		cachedRecordEpoch = -1;
		long session = sessionHandle;
		if (session == 0) {
			return;
		}
		try {
			++calls;
			int rc = (int) lib.sessionInvalidateViewsH.invokeExact(session);
			if (rc != GN_OK) {
				Msg.debug(NativeTableStorage.class, "gn_session_invalidate_views failed: " +
					message(lib, "gn_session_invalidate_views", rc));
			}
		}
		catch (Throwable t) {
			Msg.debug(NativeTableStorage.class, "gn_session_invalidate_views failed: " + t);
		}
	}

	private DBRecord getRecordAtPage(long startKey, boolean inclusive, boolean forward)
			throws IOException {
		byte direction = forward ? DIRECTION_FORWARD : DIRECTION_REVERSE;
		int capacity = INITIAL_RECORD_BUFFER;
		for (;;) {
			Scratch scratch = SCRATCH.get();
			MemorySegment page = scratch.dataAtLeast(capacity);
			int rc;
			try {
				++calls;
				if (sessionHandle != 0) {
					rc = (int) lib.sessionReadAtH.invokeExact(sessionHandle, Long.MIN_VALUE,
						Long.MAX_VALUE, startKey, (byte) (inclusive ? 1 : 0), direction, 1, page,
						capacity, scratch.length, scratch.intOut, scratch.found, scratch.handle);
				}
				else {
					rc = (int) lib.readAtH.invokeExact(tableHandle, Long.MIN_VALUE, Long.MAX_VALUE,
						startKey, (byte) (inclusive ? 1 : 0), direction, 1, page, capacity,
						scratch.length, scratch.intOut, scratch.found, scratch.handle);
				}
			}
			catch (Throwable t) {
				throw abiFailure(
					sessionHandle != 0 ? "gn_session_read_at" : "gn_table_read_at", t);
			}
			if (rc == GN_E_BUFFER_TOO_SMALL) {
				capacity = nextCapacity(capacity, scratch.length.get(ValueLayout.JAVA_INT, 0),
					"gn_table_read_at");
				continue;
			}
			check(lib, rc, "gn_table_read_at");
			long handle = scratch.handle.get(ValueLayout.JAVA_LONG, 0);
			if (handle != 0) {
				// A one-record read must not create a cursor; close it rather than leak.
				closeCursor(handle);
				throw new IOException("gn_table_read_at returned a cursor for max_records=1");
			}
			int count = scratch.intOut.get(ValueLayout.JAVA_INT, 0);
			if (count == 0) {
				return null;
			}
			int bytes = scratch.length.get(ValueLayout.JAVA_INT, 0);
			if (count != 1 || bytes < 12 || bytes > capacity) {
				throw new IOException("invalid gn_table_read_at page: count " + count + ", bytes " +
					bytes + ", capacity " + capacity);
			}
			long key = page.get(PAGE_KEY, 0);
			int bodyLength = page.get(PAGE_BODY_LENGTH, 8);
			if (bodyLength < 0 || bodyLength != bytes - 12) {
				throw new IOException("invalid gn_table_read_at body length " + bodyLength +
					" for " + bytes + " bytes");
			}
			return decodeBody(key, page, 12, bodyLength);
		}
	}

	@Override
	public boolean supportsKeyRangeProbe() {
		return isRangeProbeEnabled();
	}

	@Override
	public Long firstKeyInRange(long minKey, long maxKey) throws IOException {
		ensureOpen();
		Scratch scratch = SCRATCH.get();
		int rc;
		try {
			++calls;
			rc = (int) lib.firstKeyInRangeH.invokeExact(tableHandle, minKey, maxKey,
				scratch.handle, scratch.found);
		}
		catch (Throwable t) {
			throw abiFailure("gn_table_first_key_in_range", t);
		}
		check(lib, rc, "gn_table_first_key_in_range");
		return scratch.found.get(ValueLayout.JAVA_BYTE, 0) != 0
				? scratch.handle.get(ValueLayout.JAVA_LONG, 0)
				: null;
	}

	@Override
	public Long lastKeyInRange(long minKey, long maxKey) throws IOException {
		ensureOpen();
		Scratch scratch = SCRATCH.get();
		int rc;
		try {
			++calls;
			rc = (int) lib.lastKeyInRangeH.invokeExact(tableHandle, minKey, maxKey,
				scratch.handle, scratch.found);
		}
		catch (Throwable t) {
			throw abiFailure("gn_table_last_key_in_range", t);
		}
		check(lib, rc, "gn_table_last_key_in_range");
		return scratch.found.get(ValueLayout.JAVA_BYTE, 0) != 0
				? scratch.handle.get(ValueLayout.JAVA_LONG, 0)
				: null;
	}

	@Override
	public boolean has(long key) throws IOException {
			ensureOpen();
			Scratch scratch = SCRATCH.get();
			int rc;
			try {
				++calls;
				if (sessionHandle != 0) {
					rc = (int) lib.sessionHasH.invokeExact(sessionHandle, key, scratch.found);
				}
				else {
					rc = (int) lib.hasH.invokeExact(tableHandle, key, scratch.found);
				}
			}
			catch (Throwable t) {
				throw abiFailure(sessionHandle != 0 ? "gn_session_has" : "gn_table_has", t);
			}
			check(lib, rc, "gn_table_has");
			return scratch.found.get(ValueLayout.JAVA_BYTE, 0) != 0;
	}

	@Override
	public PutResult put(DBRecord record) throws IOException {
		ensureOpen();
		if (!record.hasSameSchema(schema)) {
			throw new IOException("DBRecord schema mismatch");
		}
		Scratch scratch = SCRATCH.get();
		int bodyLength = record.length();
		MemorySegment in = MemorySegment.NULL;
		if (bodyLength > 0) {
			in = scratch.dataAtLeast(bodyLength);
			if (dtRowCodec != null) {
				int encoded = dtRowCodec.encode(lib, record, in, bodyLength);
				if (encoded != bodyLength) {
					throw new IOException("native row codec wrote " + encoded +
						" bytes, schema says " + bodyLength);
				}
			}
			else if (dtLeafRowCodec != null) {
				int encoded = dtLeafRowCodec.encode(lib, record, in, bodyLength);
				if (encoded != bodyLength) {
					throw new IOException("native row codec wrote " + encoded +
						" bytes, schema says " + bodyLength);
				}
			}
			else if (rowCodec != null) {
				int encoded = rowCodec.encode(lib, record, in, bodyLength);
				if (encoded != bodyLength) {
					throw new IOException("native row codec wrote " + encoded +
						" bytes, schema says " + bodyLength);
				}
			}
			else {
				DBRecordCodec.encode(schema, record, in, bodyLength);
			}
		}
		int rc;
		try {
			++calls;
			if (sessionHandle != 0) {
				rc = (int) lib.sessionPutH.invokeExact(sessionHandle, record.getKey(), in,
					bodyLength, scratch.intOut, scratch.found);
			}
			else {
				rc = (int) lib.putH.invokeExact(tableHandle, record.getKey(), in, bodyLength,
					scratch.intOut, scratch.found);
			}
		}
		catch (Throwable t) {
			throw abiFailure(sessionHandle != 0 ? "gn_session_put" : "gn_table_put", t);
		}
		check(lib, rc, "gn_table_put");
		PutResult result = new PutResult(scratch.intOut.get(ValueLayout.JAVA_INT, 0),
			scratch.found.get(ValueLayout.JAVA_BYTE, 0) != 0);
		noteRecordCountDelta(result.inserted ? 1 : 0);
		return result;
	}

	@Override
	public DeleteResult delete(long key) throws IOException {
			ensureOpen();
			Scratch scratch = SCRATCH.get();
			int rc;
			try {
				++calls;
				if (sessionHandle != 0) {
					rc = (int) lib.sessionDeleteH.invokeExact(sessionHandle, key, scratch.intOut,
						scratch.found);
				}
				else {
					rc = (int) lib.deleteH.invokeExact(tableHandle, key, scratch.intOut,
						scratch.found);
				}
			}
			catch (Throwable t) {
				throw abiFailure(sessionHandle != 0 ? "gn_session_delete" : "gn_table_delete", t);
			}
			check(lib, rc, "gn_table_delete");
			DeleteResult result = new DeleteResult(scratch.intOut.get(ValueLayout.JAVA_INT, 0),
				scratch.found.get(ValueLayout.JAVA_BYTE, 0) != 0);
			noteRecordCountDelta(result.deleted ? -1 : 0);
			return result;
	}

	@Override
	public TableStatistics getStatistics() throws IOException {
		ensureOpen();
		Scratch scratch = SCRATCH.get();
		int rc;
		try {
			++calls;
			rc = (int) lib.statisticsH.invokeExact(tableHandle, scratch.statistics);
		}
		catch (Throwable t) {
			throw abiFailure("gn_table_get_statistics", t);
		}
		check(lib, rc, "gn_table_get_statistics");
		TableStatistics stats = new TableStatistics();
		stats.bufferCount = scratch.statistics.get(ValueLayout.JAVA_INT, O_BUFFER_COUNT);
		stats.size = scratch.statistics.get(ValueLayout.JAVA_INT, O_SIZE);
		stats.interiorNodeCnt = scratch.statistics.get(ValueLayout.JAVA_INT, O_INTERIOR);
		stats.recordNodeCnt = scratch.statistics.get(ValueLayout.JAVA_INT, O_RECORD_NODE);
		stats.chainedBufferCnt = scratch.statistics.get(ValueLayout.JAVA_INT, O_CHAINED);
		return stats;
	}

	@Override
	public boolean isConsistent(TaskMonitor monitor) throws IOException, CancelledException {
		ensureOpen();
		Arena arena = null;
		Scratch scratch = SCRATCH.get();
		try {
			MemorySegment mon = MemorySegment.NULL;
			if (monitor != null && monitor != TaskMonitor.DUMMY) {
				arena = Arena.ofConfined();
				mon = monitorSegment(arena, monitor);
			}
			int rc;
			CALL_MONITOR.set(monitor);
			try {
				++calls;
				rc = (int) lib.isConsistentH.invokeExact(tableHandle, mon, scratch.found);
			}
			finally {
				CALL_MONITOR.remove();
			}
			if (rc == GN_E_CANCELLED) {
				throw new CancelledException(
					message(lib, "gn_table_is_consistent", rc));
			}
			check(lib, rc, "gn_table_is_consistent");
			return scratch.found.get(ValueLayout.JAVA_BYTE, 0) != 0;
		}
		catch (Throwable t) {
			if (t instanceof IOException io) {
				throw io;
			}
			if (t instanceof CancelledException cancelled) {
				throw cancelled;
			}
			throw abiFailure("gn_table_is_consistent", t);
		}
		finally {
			if (arena != null) {
				arena.close();
			}
		}
	}

	private static MemorySegment monitorSegment(Arena arena, TaskMonitor monitor) {
		MethodHandle stub = CANCEL_STUB;
		if (stub == null) {
			throw new IllegalStateException(
				"cancel callback upcall stub is unavailable in this JVM; " +
					"cannot honour a non-dummy monitor");
		}
		MemorySegment function = Linker.nativeLinker().upcallStub(stub, CANCEL_DESC, arena);
		MemorySegment mon = arena.allocate(GN_MONITOR);
		mon.set(ValueLayout.ADDRESS, O_MON_FN, function);
		mon.set(ValueLayout.ADDRESS, O_MON_CTX, MemorySegment.NULL);
		return mon;
	}

	/* ==================== iterators ==================== */

	@Override
	public synchronized RecordIterator iterator(long minKey, long maxKey, long startKey,
			boolean startInclusive, boolean forward) throws IOException {
		ensureOpen();
		// The constructor opens the first cursor, which registers the iterator.
		return new NativeRecordIterator(this, minKey, maxKey, startKey, startInclusive, forward);
	}

	/**
	 * Release a partially read iterator: its cursor, its decoded page and its
	 * registration. This is the only iterator API visible outside this class, so the
	 * owner of an iterator it does not finish can hand it back without any public
	 * surface.
	 * <p>
	 * Idempotent, null tolerant and a no-op for an iterator which is not owned by
	 * this storage (already exhausted, already released, or foreign).
	 * @param iterator iterator to release, may be null
	 */
	@Override
	public void closeIterator(RecordIterator iterator) {
		if (iterator instanceof NativeRecordIterator nativeIterator &&
			nativeIterator.storage == this) {
			nativeIterator.close();
		}
	}

	/**
	 * Number of iterators which currently hold native resources of this storage.
	 * Test observation hook: it must drop back to zero when every iterator has been
	 * consumed in one direction or released through
	 * {@link #closeIterator(RecordIterator)}.
	 * @return count of registered iterators
	 */
	synchronized int openIteratorCountForTest() {
		return iterators.size();
	}

	/**
	 * Number of {@code gn_table_dispose} downcalls which completed with
	 * {@link #GN_OK}. Test observation hook: it stays 0 while the storage is open,
	 * becomes 1 after {@link #close()}, and stays 1 when close is repeated. A
	 * non-zero value proves the native table slot was actually released, not just
	 * that the Java-side flag was set.
	 * @return count of successful disposals
	 */
	synchronized int disposeCountForTest() {
		return disposeCount;
	}

	/** Register an iterator whose cursor is live. Idempotent. */
	private synchronized void track(NativeRecordIterator iterator) {
		if (!iterator.tracked) {
			iterator.tracked = true;
			iterators.add(iterator);
		}
	}

	private synchronized void forget(NativeRecordIterator iterator) {
		if (iterator.tracked) {
			iterator.tracked = false;
			iterators.remove(iterator);
		}
	}

	/** Release the table handle and every cursor built on it. Idempotent. */
	@Override
	public void close() {
		List<NativeRecordIterator> snapshot;
		synchronized (this) {
			if (closed) {
				return;
			}
			closed = true;
			snapshot = new ArrayList<>(iterators);
			iterators.clear();
		}
		// Cursors first: gn_table_iter_close is not idempotent, so every cursor is
		// released exactly once, before the table that owns it goes away.
		for (NativeRecordIterator it : snapshot) {
			it.close();
		}
		// The session is owned here and released exactly once, before the table
		// handle it points at. Its token is never used after this block.
		long session = sessionHandle;
		sessionHandle = 0;
		if (session != 0) {
			try {
				++calls;
				int rc = (int) lib.sessionCloseH.invokeExact(session);
				if (rc != GN_OK) {
					Msg.debug(NativeTableStorage.class, "gn_session_close failed: " +
						message(lib, "gn_session_close", rc));
				}
			}
			catch (Throwable t) {
				Msg.debug(NativeTableStorage.class, "gn_session_close failed: " + t);
			}
		}
		long handle = tableHandle;
		tableHandle = 0;
		keyBindingBound = false;
		if (handle == 0) {
			return;
		}
		try {
			++calls;
			int rc = (int) lib.closeH.invokeExact(handle);
			if (rc != GN_OK) {
				Msg.debug(NativeTableStorage.class, "gn_table_close failed: " +
					message(lib, "gn_table_close", rc));
			}
		}
		catch (Throwable t) {
			Msg.debug(NativeTableStorage.class, "gn_table_close failed: " + t);
		}
		try {
			++calls;
			// gn_table_dispose returns i32; invoking the (i64)i32 handle as a void
			// expression throws WrongMethodTypeException and leaves the native table
			// slot allocated, so the result is captured and checked like closeH.
			int rc = (int) lib.disposeH.invokeExact(handle);
			if (rc != GN_OK) {
				Msg.debug(NativeTableStorage.class, "gn_table_dispose failed: " +
					message(lib, "gn_table_dispose", rc));
			}
			else {
				synchronized (this) {
					disposeCount++;
				}
			}
		}
		catch (Throwable t) {
			Msg.debug(NativeTableStorage.class, "gn_table_dispose failed: " + t);
		}
	}

	/** Close one cursor, tolerating a table close which already flagged it. */
	private void closeCursor(long cursor) {		try {
			++calls;
			int rc = (int) lib.iterCloseH.invokeExact(cursor);
			if (rc != GN_OK && rc != GN_E_BAD_HANDLE && rc != GN_E_CLOSED) {
				Msg.debug(NativeTableStorage.class, "gn_table_iter_close failed: " +
					message(lib, "gn_table_iter_close", rc));
			}
		}
		catch (Throwable t) {
			Msg.debug(NativeTableStorage.class, "gn_table_iter_close failed: " + t);
		}
	}

	/**
	 * Projection handle for the LS-2 code layer, or 0 once this storage is closed.
	 * The value is the ordinary native table handle; it is never transferred, and
	 * a caller that keeps it across {@link #close()} gets GN_E_BAD_HANDLE from the
	 * native side instead of silently falling back to the Java B+ tree.
	 * @return the native table handle, or 0 when closed
	 */
	long projectionHandle() {
		return tableHandle;
	}

	private void ensureOpen() throws ClosedException {
		if (closed || tableHandle == 0) {
			throw new ClosedException("native table storage");
		}
	}

	/* ==================== error mapping (design §7.5) ==================== */

	/**
	 * Decode one body with the kernel codec when this table selected it, or with
	 * the Java baseline otherwise. This is the only decode dispatch: there is no
	 * per-record fallback.
	 * @param key primary key of the record
	 * @param body segment containing the body
	 * @param offset first body byte in {@code body}
	 * @param length exact body length
	 * @return decoded record
	 * @throws IOException if the body is malformed
	 */
	private DBRecord decodeBody(long key, MemorySegment body, int offset, int length)
			throws IOException {
		if (dtRowCodec != null) {
			// FFM downcalls reject heap segments; the window path carries one.
			if (!body.isNative()) {
				Scratch scratch = SCRATCH.get();
				MemorySegment copy = scratch.dataAtLeast(length);
				MemorySegment.copy(body, offset, copy, 0, length);
				return dtRowCodec.decode(lib, key, copy, 0, length);
			}
			return dtRowCodec.decode(lib, key, body, offset, length);
		}
		if (dtLeafRowCodec != null) {
			// FFM downcalls reject heap segments; the window path carries one.
			if (!body.isNative()) {
				Scratch scratch = SCRATCH.get();
				MemorySegment copy = scratch.dataAtLeast(length);
				MemorySegment.copy(body, offset, copy, 0, length);
				return dtLeafRowCodec.decode(lib, key, copy, 0, length);
			}
			return dtLeafRowCodec.decode(lib, key, body, offset, length);
		}
		if (rowCodec != null) {
			// FFM downcalls reject heap segments; the window path carries one.
			if (!body.isNative()) {
				Scratch scratch = SCRATCH.get();
				MemorySegment copy = scratch.dataAtLeast(length);
				MemorySegment.copy(body, offset, copy, 0, length);
				return rowCodec.decode(lib, key, copy, 0, length);
			}
			return rowCodec.decode(lib, key, body, offset, length);
		}
		return DBRecordCodec.decode(schema, key, body, offset, length);
	}

	static void check(Loader lib, int rc, String export) throws IOException {
		if (rc == GN_OK) {
			return;
		}
		String text = message(lib, export, rc);
		/*
		 * Deliberate two-facade difference: the code view maps ILLEGAL_STATE to
		 * AssertException, while this table facade keeps IllegalStateException.
		 */
		switch (rc) {
			case GN_E_CLOSED:
				throw new ClosedException(text);
			case GN_E_ILLEGAL_ARG:
				throw new IllegalArgumentException(text);
			case GN_E_NO_SUCH_ELEMENT:
				throw new NoSuchElementException(text);
			case GN_E_BAD_HANDLE:
				throw new ClosedException(text);
			case GN_E_STALE_SNAPSHOT:
				throw new IllegalStateException(text);
			case GN_E_IO:
			case GN_E_EOF:
				throw new IOException(text);
			case GN_E_BUFFER_TOO_SMALL:
				throw new IOException("Native table record exceeds buffer limit: " + text);
			case GN_E_ILLEGAL_STATE:
			case GN_E_INTERNAL:
			default:
				throw new IllegalStateException(text);
		}
	}

	private static String message(Loader lib, String export, int rc) {
		String detail = lib.lastError();
		if (detail == null || detail.isEmpty()) {
			detail = "native status " + rc;
		}
		return export + ": " + detail;
	}

	static RuntimeException abiFailure(String export, Throwable t) {
		if (t instanceof RuntimeException runtime) {
			return runtime;
		}
		if (t instanceof Error error) {
			throw error;
		}
		return new IllegalStateException(export + ": native invocation failed: " + t, t);
	}

	/**
	 * Next capacity for a buffer-too-small retry: the size the ABI asked for, but
	 * never beyond {@link #MAX_BUFFER} and never a non-growth (which would mean the
	 * ABI reported an inconsistent required size).
	 * @throws IOException if there is no room left to grow
	 */
	private static int nextCapacity(int current, int required, String export)
			throws IOException {
		if (required <= current) {
			throw new IOException(export + ": buffer-too-small without growth (required " +
				required + ", capacity " + current + ")");
		}
		if (required > MAX_BUFFER) {
			throw new IOException("Native table record exceeds buffer limit: " + export +
				" requires " + required + " bytes, limit " + MAX_BUFFER);
		}
		return Math.max(required, Math.min(current * 2, MAX_BUFFER));
	}

	/* ==================== per-thread native scratch ==================== */

	/**
	 * Per-thread native scratch for the byte planes and the small out-parameters of
	 * the ABI. A confined arena is cheaper than a per-call one, keeps every segment
	 * native (FFM rejects heap segments as downcall arguments) and is released with
	 * the thread and its Cleaner. Record bodies and pages travel as caller-allocated
	 * Java arrays on the ABI side, copied at the boundary.
	 */
	private static final class Scratch {

		final Arena arena = Arena.ofConfined();
		final MemorySegment length = arena.allocate(ValueLayout.JAVA_INT);
		final MemorySegment intOut = arena.allocate(ValueLayout.JAVA_INT);
		final MemorySegment intOut2 = arena.allocate(ValueLayout.JAVA_INT);
		final MemorySegment found = arena.allocate(ValueLayout.JAVA_BYTE);
		final MemorySegment flag2 = arena.allocate(ValueLayout.JAVA_BYTE);
		final MemorySegment handle = arena.allocate(ValueLayout.JAVA_LONG);
		/* Record-view out-parameters (step 2); separate slots so a caller can
		 * keep a token and an address alive across the lookup/view pair. */
		final MemorySegment view = arena.allocate(ValueLayout.JAVA_LONG);
		final MemorySegment offset = arena.allocate(ValueLayout.JAVA_LONG);
		final MemorySegment viewLength = arena.allocate(ValueLayout.JAVA_LONG);
		final MemorySegment viewKey = arena.allocate(ValueLayout.JAVA_LONG);
		final MemorySegment address = arena.allocate(ValueLayout.JAVA_LONG);
		final MemorySegment statistics = arena.allocate(GN_TABLE_STATISTICS);
		final MemorySegment shape = arena.allocate(GN_TABLE_SHAPE);

		private MemorySegment data;
		private byte[] bytes = new byte[INITIAL_RECORD_BUFFER];
		private MemorySegment bytesSegment = MemorySegment.ofArray(bytes);

		byte[] bytesAtLeast(int length) {
			if (bytes.length < length) {
				bytes = new byte[Math.max(length, Math.min(bytes.length * 2, MAX_BUFFER))];
				bytesSegment = MemorySegment.ofArray(bytes);
			}
			return bytes;
		}

		/**
		 * The shared byte plane, at least <code>length</code> bytes. It grows and
		 * never shrinks, so a thread that once moved a large record pays nothing for
		 * smaller ones. Never null: the ABI rejects a NULL plane where a body must be
		 * written, hence the minimum of one byte.
		 */
		MemorySegment dataAtLeast(int length) {
			int need = Math.max(length, 1);
			if (data == null || data.byteSize() < need) {
				data = arena.allocate(need);
			}
			return data;
		}
	}

	/* ==================== loaded library ==================== */

	/** One loaded DLL with every {@code gn_table_*} export bound eagerly. */
	static final class Loader {

		final int abi;
		final MethodHandle lastErrorH;
		final MethodHandle openH;
		final MethodHandle closeH;
		final MethodHandle disposeH;
		final MethodHandle modCountH;
		final MethodHandle shapeH;
		final MethodHandle getH;
		final MethodHandle putH;
		final MethodHandle hasH;
		final MethodHandle deleteH;
		final MethodHandle iterOpenH;
		final MethodHandle iterOpenAnchoredH;
		final MethodHandle iterNextPageH;
		final MethodHandle iterCloseH;
		final MethodHandle readAtH;
		final MethodHandle readWindowH;
		final MethodHandle firstKeyInRangeH;
		final MethodHandle lastKeyInRangeH;
		final MethodHandle statisticsH;
		final MethodHandle isConsistentH;
		final MethodHandle sharedHandlesH;
		/* L1′ prototype sessions; same descriptors as their gn_table_* twins. */
		final MethodHandle sessionOpenH;
		final MethodHandle sessionCloseH;
		final MethodHandle sessionGetH;
		final MethodHandle sessionPutH;
		final MethodHandle sessionHasH;
		final MethodHandle sessionDeleteH;
		final MethodHandle sessionIterOpenH;
		final MethodHandle sessionReadAtH;
		/* L1′ step-3 transaction pins, called with the buffer-manager handle. */
		final MethodHandle setPinLimitH;
		/* L1′ step-2 zero-copy record views. */
		final MethodHandle sessionLookupViewH;
		final MethodHandle sessionViewH;
		final MethodHandle sessionViewReleaseH;
		final MethodHandle sessionInvalidateViewsH;
		/* LS-2 code-M3: row-body codec for the three main code tables. */
		final MethodHandle codeInstEncodeH;
		final MethodHandle codeDataEncodeH;
		final MethodHandle codeCommentEncodeH;
		final MethodHandle codeInstDecodeH;
		final MethodHandle codeDataDecodeH;
		final MethodHandle codeCommentDecodeH;
		/* LS-2 code-M3-4: the same row-body contract for Prototypes/ContextTable. */
		final MethodHandle codeProtoEncodeH;
		final MethodHandle codeProtoDecodeH;
		final MethodHandle codeContextEncodeH;
		final MethodHandle codeContextDecodeH;
		/* LS-2b M2: the same row-body contract for Comment History. */
		final MethodHandle codeHistoryEncodeH;
		final MethodHandle codeHistoryDecodeH;
		/* LS-5a M2: row-body contract for the five DataType spine tables. */
		final MethodHandle dtParentEncodeH;
		final MethodHandle dtParentDecodeH;
		final MethodHandle dtCategoryEncodeH;
		final MethodHandle dtCategoryDecodeH;
		final MethodHandle dtArchiveEncodeH;
		final MethodHandle dtArchiveDecodeH;
		/* LS-5a M2 second leg: Composite and Component tables. */
		final MethodHandle dtCompositeEncodeH;
		final MethodHandle dtCompositeDecodeH;
		final MethodHandle dtComponentEncodeH;
		final MethodHandle dtComponentDecodeH;
		/* LS-5b M2: row-body contract for the six DataType leaf tables. */
		final MethodHandle dtLeafTypedefEncodeH;
		final MethodHandle dtLeafTypedefDecodeH;
		final MethodHandle dtLeafPointerEncodeH;
		final MethodHandle dtLeafPointerDecodeH;
		final MethodHandle dtLeafArrayEncodeH;
		final MethodHandle dtLeafArrayDecodeH;
		final MethodHandle dtLeafEnumEncodeH;
		final MethodHandle dtLeafEnumDecodeH;
		final MethodHandle dtLeafEnumValueEncodeH;
		final MethodHandle dtLeafEnumValueDecodeH;
		final MethodHandle dtLeafBuiltinEncodeH;
		final MethodHandle dtLeafBuiltinDecodeH;
		/* U0 G1 tail: master key state, allocation and master binding. */
		final MethodHandle bindMasterH;
		final MethodHandle allocKeyH;
		final MethodHandle keyStateH;
		/* LS-2 #10 (DA181): whole-table key reset, appended after the G1 tail. */
		final MethodHandle clearKeysH;

		Loader(Arena arena, int abi, SymbolLookup lib) {
			this.abi = abi;
			ValueLayout.OfInt i32 = ValueLayout.JAVA_INT;
			ValueLayout.OfLong i64 = ValueLayout.JAVA_LONG;
			ValueLayout.OfByte u8 = ValueLayout.JAVA_BYTE;
			var ptr = ValueLayout.ADDRESS;

			this.lastErrorH = bind(lib, "gn_last_error", FunctionDescriptor.of(ptr));
			this.openH = bind(lib, "gn_table_open",
				FunctionDescriptor.of(i32, i64, i32, u8, i32, ptr, i32, ptr));
			this.closeH = bind(lib, "gn_table_close", FunctionDescriptor.of(i32, i64));
			this.disposeH = bind(lib, "gn_table_dispose", FunctionDescriptor.of(i32, i64));
			this.modCountH = bind(lib, "gn_table_mod_count", FunctionDescriptor.of(i32, i64, ptr));
			this.shapeH = bind(lib, "gn_table_get_shape", FunctionDescriptor.of(i32, i64, ptr));
			this.getH = bind(lib, "gn_table_get",
				FunctionDescriptor.of(i32, i64, i64, ptr, i32, ptr, ptr));
			this.putH = bind(lib, "gn_table_put",
				FunctionDescriptor.of(i32, i64, i64, ptr, i32, ptr, ptr));
			this.hasH = bind(lib, "gn_table_has", FunctionDescriptor.of(i32, i64, i64, ptr));
			this.deleteH = bind(lib, "gn_table_delete",
				FunctionDescriptor.of(i32, i64, i64, ptr, ptr));
			this.iterOpenH = bind(lib, "gn_table_iter_open",
				FunctionDescriptor.of(i32, i64, i64, i64, i64, u8, u8, ptr, i32, ptr, ptr, ptr,
					ptr));
			this.iterOpenAnchoredH = bind(lib, "gn_table_iter_open_anchored",
				FunctionDescriptor.of(i32, i64, i64, i64, i64, u8, ptr, i32, ptr, ptr, ptr, ptr,
					ptr, ptr));
			this.iterNextPageH = bind(lib, "gn_table_iter_next_page",
				FunctionDescriptor.of(i32, i64, u8, ptr, i32, ptr, ptr, ptr));
			this.iterCloseH = bind(lib, "gn_table_iter_close", FunctionDescriptor.of(i32, i64));
			this.readAtH = bind(lib, "gn_table_read_at",
				FunctionDescriptor.of(i32, i64, i64, i64, i64, u8, u8, i32, ptr, i32, ptr, ptr,
					ptr, ptr));
			this.readWindowH = bind(lib, "gn_table_read_window",
				FunctionDescriptor.of(i32, i64, u8, i32, ptr, i32, ptr, ptr, ptr));
			this.firstKeyInRangeH = bind(lib, "gn_table_first_key_in_range",
				FunctionDescriptor.of(i32, i64, i64, i64, ptr, ptr));
			this.lastKeyInRangeH = bind(lib, "gn_table_last_key_in_range",
				FunctionDescriptor.of(i32, i64, i64, i64, ptr, ptr));
			this.statisticsH = bind(lib, "gn_table_get_statistics",
				FunctionDescriptor.of(i32, i64, ptr));
			this.isConsistentH = bind(lib, "gn_table_is_consistent",
				FunctionDescriptor.of(i32, i64, ptr, ptr));
			this.sharedHandlesH = bind(lib, "gn_bmgr_get_shared_handles",
				FunctionDescriptor.of(i32, i64, ptr));
			this.sessionOpenH = bind(lib, "gn_session_open", FunctionDescriptor.of(i32, i64, ptr));
			this.sessionCloseH = bind(lib, "gn_session_close", FunctionDescriptor.of(i32, i64));
			this.sessionGetH = bind(lib, "gn_session_get",
				FunctionDescriptor.of(i32, i64, i64, ptr, i32, ptr, ptr));
			this.sessionPutH = bind(lib, "gn_session_put",
				FunctionDescriptor.of(i32, i64, i64, ptr, i32, ptr, ptr));
			this.sessionHasH = bind(lib, "gn_session_has",
				FunctionDescriptor.of(i32, i64, i64, ptr));
			this.sessionDeleteH = bind(lib, "gn_session_delete",
				FunctionDescriptor.of(i32, i64, i64, ptr, ptr));
			this.sessionIterOpenH = bind(lib, "gn_session_iter_open",
				FunctionDescriptor.of(i32, i64, i64, i64, i64, u8, u8, ptr, i32, ptr, ptr, ptr,
					ptr));
			this.setPinLimitH = bind(lib, "gn_bmgr_set_pin_limit",
				FunctionDescriptor.of(i32, i64, i32));
			this.sessionLookupViewH = bind(lib, "gn_session_lookup_view",
				FunctionDescriptor.of(i32, i64, i64, u8, u8, ptr, ptr, ptr, ptr, ptr));
			this.sessionViewH = bind(lib, "gn_session_view",
				FunctionDescriptor.of(i32, i64, i64, ptr, ptr, ptr));
			this.sessionViewReleaseH = bind(lib, "gn_session_view_release",
				FunctionDescriptor.of(i32, i64, i64));
			this.sessionInvalidateViewsH = bind(lib, "gn_session_invalidate_views",
				FunctionDescriptor.of(i32, i64));
			this.sessionReadAtH = bind(lib, "gn_session_read_at",
				FunctionDescriptor.of(i32, i64, i64, i64, i64, u8, u8, i32, ptr, i32, ptr, ptr,
					ptr, ptr));
			this.codeInstEncodeH = bind(lib, "gn_code_inst_encode",
				FunctionDescriptor.of(i32, i32, u8, ptr, i32, ptr));
			this.codeDataEncodeH = bind(lib, "gn_code_data_encode",
				FunctionDescriptor.of(i32, i64, ptr, i32, ptr));
			this.codeCommentEncodeH = bind(lib, "gn_code_comment_encode",
				FunctionDescriptor.of(i32, ptr, i32, ptr, i32, ptr, i32, ptr, i32, ptr, i32,
					ptr, i32, ptr));
			this.codeInstDecodeH = bind(lib, "gn_code_inst_decode",
				FunctionDescriptor.of(i32, ptr, i32, ptr, ptr));
			this.codeDataDecodeH = bind(lib, "gn_code_data_decode",
				FunctionDescriptor.of(i32, ptr, i32, ptr));
			this.codeCommentDecodeH = bind(lib, "gn_code_comment_decode",
				FunctionDescriptor.of(i32, ptr, i32, ptr));
			this.codeProtoEncodeH = bind(lib, "gn_code_proto_encode",
				FunctionDescriptor.of(i32, ptr, i32, i64, u8, ptr, i32, ptr));
			this.codeProtoDecodeH = bind(lib, "gn_code_proto_decode",
				FunctionDescriptor.of(i32, ptr, i32, ptr));
			this.codeContextEncodeH = bind(lib, "gn_code_context_encode",
				FunctionDescriptor.of(i32, ptr, i32, ptr, i32, ptr));
			this.codeContextDecodeH = bind(lib, "gn_code_context_decode",
				FunctionDescriptor.of(i32, ptr, i32, ptr));
			this.codeHistoryEncodeH = bind(lib, "gn_code_history_encode",
				FunctionDescriptor.of(i32, i64, u8, i32, i32, ptr, i32, ptr, i32, i64, ptr, i32,
					ptr));
			this.codeHistoryDecodeH = bind(lib, "gn_code_history_decode",
				FunctionDescriptor.of(i32, ptr, i32, ptr));
			this.dtParentEncodeH = bind(lib, "gn_dt_parent_encode",
				FunctionDescriptor.of(i32, i64, i64, ptr, i32, ptr));
			this.dtParentDecodeH = bind(lib, "gn_dt_parent_decode",
				FunctionDescriptor.of(i32, ptr, i32, ptr, ptr));
			this.dtCategoryEncodeH = bind(lib, "gn_dt_category_encode",
				FunctionDescriptor.of(i32, ptr, i32, i64, ptr, i32, ptr));
			this.dtCategoryDecodeH = bind(lib, "gn_dt_category_decode",
				FunctionDescriptor.of(i32, ptr, i32, ptr));
			this.dtArchiveEncodeH = bind(lib, "gn_dt_archive_encode",
				FunctionDescriptor.of(i32, ptr, i32, ptr, i32, u8, i64, u8, ptr, i32, ptr));
			this.dtArchiveDecodeH = bind(lib, "gn_dt_archive_decode",
				FunctionDescriptor.of(i32, ptr, i32, ptr));
			this.dtCompositeEncodeH = bind(lib, "gn_dt_composite_encode",
				FunctionDescriptor.of(i32, ptr, i32, ptr, i32, u8, i64, i32, i32, i32, i64, i64,
					i64, i64, i32, i32, ptr, i32, ptr));
			this.dtCompositeDecodeH = bind(lib, "gn_dt_composite_decode",
				FunctionDescriptor.of(i32, ptr, i32, ptr));
			this.dtComponentEncodeH = bind(lib, "gn_dt_component_encode",
				FunctionDescriptor.of(i32, i64, i32, i64, ptr, i32, ptr, i32, i32, i32, ptr, i32,
					ptr));
			this.dtComponentDecodeH = bind(lib, "gn_dt_component_decode",
				FunctionDescriptor.of(i32, ptr, i32, ptr));
			// LS-5b M2: six leaf tables (Typedef flags travel as i16).
			ValueLayout.OfShort i16 = ValueLayout.JAVA_SHORT;
			this.dtLeafTypedefEncodeH = bind(lib, "gn_dt_leaf_typedef_encode",
				FunctionDescriptor.of(i32, i64, i16, ptr, i32, i64, i64, i64, i64, i64, ptr, i32,
					ptr));
			this.dtLeafTypedefDecodeH = bind(lib, "gn_dt_leaf_typedef_decode",
				FunctionDescriptor.of(i32, ptr, i32, ptr));
			this.dtLeafPointerEncodeH = bind(lib, "gn_dt_leaf_pointer_encode",
				FunctionDescriptor.of(i32, i64, i64, u8, ptr, i32, ptr));
			this.dtLeafPointerDecodeH = bind(lib, "gn_dt_leaf_pointer_decode",
				FunctionDescriptor.of(i32, ptr, i32, ptr));
			this.dtLeafArrayEncodeH = bind(lib, "gn_dt_leaf_array_encode",
				FunctionDescriptor.of(i32, i64, i32, i32, i64, ptr, i32, ptr));
			this.dtLeafArrayDecodeH = bind(lib, "gn_dt_leaf_array_decode",
				FunctionDescriptor.of(i32, ptr, i32, ptr));
			this.dtLeafEnumEncodeH = bind(lib, "gn_dt_leaf_enum_encode",
				FunctionDescriptor.of(i32, ptr, i32, ptr, i32, i64, u8, i64, i64, i64, i64, ptr,
					i32, ptr));
			this.dtLeafEnumDecodeH = bind(lib, "gn_dt_leaf_enum_decode",
				FunctionDescriptor.of(i32, ptr, i32, ptr));
			this.dtLeafEnumValueEncodeH = bind(lib, "gn_dt_leaf_enum_value_encode",
				FunctionDescriptor.of(i32, ptr, i32, i64, i64, ptr, i32, ptr, i32, ptr));
			this.dtLeafEnumValueDecodeH = bind(lib, "gn_dt_leaf_enum_value_decode",
				FunctionDescriptor.of(i32, ptr, i32, ptr));
			this.dtLeafBuiltinEncodeH = bind(lib, "gn_dt_leaf_builtin_encode",
				FunctionDescriptor.of(i32, ptr, i32, ptr, i32, i64, ptr, i32, ptr));
			this.dtLeafBuiltinDecodeH = bind(lib, "gn_dt_leaf_builtin_decode",
				FunctionDescriptor.of(i32, ptr, i32, ptr));
			// U0 G1 tail: the three exports are append-only in the G1 header.
			this.bindMasterH = bind(lib, "gn_table_bind_master",
				FunctionDescriptor.of(i32, i64, i32, i64));
			this.allocKeyH = bind(lib, "gn_table_alloc_key",
				FunctionDescriptor.of(i32, i64, ptr));
			this.keyStateH = bind(lib, "gn_table_key_state",
				FunctionDescriptor.of(i32, i64, ptr));
			// LS-2 #10 (DA181): append-only whole-table key reset.
			this.clearKeysH = bind(lib, "gn_table_clear_keys",
				FunctionDescriptor.of(i32, i64));
		}



		String lastError() {
			try {
				MemorySegment pointer = (MemorySegment) lastErrorH.invokeExact();
				if (pointer == null || pointer.address() == 0) {
					return "";
				}
				MemorySegment text = pointer.reinterpret(4096);
				int length = 0;
				while (length < 4096 && text.get(ValueLayout.JAVA_BYTE, length) != 0) {
					++length;
				}
				return new String(text.asSlice(0, length).toArray(ValueLayout.JAVA_BYTE),
					StandardCharsets.UTF_8);
			}
			catch (Throwable t) {
				return "";
			}
		}
	}

	/* ==================== native record iterator ==================== */

	/**
	 * Bidirectional {@link RecordIterator} over one native cursor.
	 * <p>
	 * Semantics follow the Java primary-table iterators ({@link Table}
	 * {@code LongKeyRecordIterator}): {@code next()} then {@code previous()} returns
	 * the same record, {@code next()} at the end returns null, and
	 * {@code hasNext()}/{@code hasPrevious()} position the cursor without consuming
	 * it. Within a fetched page every step is a pure Java operation; a page
	 * boundary or a direction switch re-anchors the native cursor at the current
	 * key with an exclusive bound, which is exactly the "continue beyond the last
	 * returned key" rule of {@code gn_table_iter_*} (design §7.4).
	 * <p>
	 * <b>Relocation.</b> The page is a cache, not a snapshot. {@link Table#modCount}
	 * is snapshotted whenever a page is anchored; a same-table write invalidates
	 * both the page and the cursor, so the next advance releases them and re-opens
	 * exclusively at the current key in the direction being read - the same
	 * relocation {@code LongKeyRecordIterator.getRecordLeaf} performs. A deleted
	 * record is therefore never replayed and an inserted neighbour is never hidden
	 * (design §5.6).
	 * <p>
	 * Record removal goes through {@link Table#deleteRecord(long)} when a table is
	 * known, so transaction checks and secondary-index hooks are never bypassed
	 * (design §5.6).
	 * <p>
	 * Resource lifetime: the cursor and the decoded page are held only while a
	 * direction can still advance. Reaching the end of the range in one direction
	 * releases both and unregisters the iterator from the storage, so a
	 * single-record consumer which reads past the end costs nothing afterwards and a
	 * repeated {@code hasNext()} at the end issues no downcall. The opposite
	 * direction still works: it re-anchors a fresh cursor at the current key, which
	 * is exactly the direction-switch rule used while the cursor is live. A caller
	 * which stops before the end hands the iterator back through
	 * {@link NativeTableStorage#closeIterator(RecordIterator)}.
	 * <p>
	 * Package-private (not public) so only the storage facade can drive it; the
	 * nested class is invisible outside the {@code db} package because the enclosing
	 * storage is package-private.
	 */
	/** Thrown when one anchored leaf window exceeds {@link #MAX_ANCHORED_WINDOW}. */
	private static final class OversizedAnchoredWindow extends IOException {
		private static final long serialVersionUID = 1L;
	}

	static final class NativeRecordIterator implements RecordIterator {

		private final NativeTableStorage storage;
		private final long minKey;
		private final long maxKey;
		private final long startKey;
		private final boolean startInclusive;

		/** Page size target; grows when one entry does not fit (design §7.4). */
		private int pageCapacity = INITIAL_PAGE_BUFFER;
		private byte[] pageBytes;
		private MemorySegment pageBytesSegment;
		/** Lease and cleaner registration for {@link #pageBytes}; null once released. */
		private PageLease pageLease;
		private java.lang.ref.Cleaner.Cleanable pageCleanable;
		private long[] pageKeys = new long[16];
		private int[] pageBodyOffsets = new int[16];
		private int[] pageBodyLengths = new int[16];
		private int entryCount;
		private int position = -1;
		private boolean pageHasMore;
		private byte pageDirection = -1;
		private long cursor;

		/**
		 * {@link Table#modCount} observed when the current page was anchored. A
		 * different value means a same-table write may have invalidated the decoded
		 * page and the native cursor has to be re-anchored (design §5.6).
		 */
		private int expectedModCount;

		/**
		 * Kernel mutation count observed at the same moment. A kernel-side write moves
		 * this and not {@link Table#modCount}, so a page anchored while the kernel was
		 * quiet has to be re-decoded when the kernel has written since (LS-1 T2).
		 */
		private long expectedKernelModCount;

		/**
		 * Task 14d (F1): step back inside the page already decoded instead of
		 * re-opening the cursor from the root, and keep that page across exhaustion.
		 * Read once per iterator so a default-false property keeps HEAD behaviour and
		 * the change can be rolled back without a code revert.
		 */
		private final boolean inPlaceReverse = isInPlaceReverseEnabled();

		/** DA61: open on the anchor leaf in ascending order and step inside it. */
		private boolean anchoredOpen;

		/** P5: pull {@link #WINDOW_RECORDS} records per downcall. */
		private final boolean windowRead;

		/** True while the decoded page is a fresh anchored window not yet stepped. */
		private boolean atAnchor;
		/** Window index of the anchor predicate; valid while {@link #atAnchor}. */
		private int anchoredIndex;
		/** Whether the anchored window reports entries before it. */
		private boolean anchoredHasPrev;
		/** True while the current page came from an anchored open (not next_page). */
		private boolean anchoredPage;
		/** Anchor value and inclusivity of the anchored window, for reverse starts. */
		private long anchoredAnchor;
		private boolean anchoredInclusive;

		/** True while the storage holds this iterator in its cursor registry. */
		boolean tracked;
		/** Set by close(); a closed iterator never touches the native side again. */
		private boolean closed;

		/** No further entry can be produced in that direction from the current position. */
		private boolean forwardDone;
		private boolean reverseDone;

		private DBRecord current;
		private DBRecord lastRecord;
		private boolean hasNextFlag;
		private boolean hasPrevFlag;

		NativeRecordIterator(NativeTableStorage storage, long minKey, long maxKey, long startKey,
				boolean startInclusive, boolean forward) throws IOException {
			this.storage = storage;
			this.minKey = minKey;
			this.maxKey = maxKey;
			this.startKey = startKey;
			this.startInclusive = startInclusive;
			this.windowRead = storage.windowReadEnabled;
			this.anchoredOpen = isAnchoredOpenEnabled() && !windowRead;
			if (windowRead) {
				pageCapacity = MAX_WINDOW_BUFFER;
			}
			pageBytes = acquirePageBuffer();
			pageBytesSegment = MemorySegment.ofArray(pageBytes);
			pageLease = new PageLease(pageBytes);
			pageCleanable = PAGE_BUFFER_CLEANER.register(this, pageLease);
			openAt(startKey, startInclusive, forward ? DIRECTION_FORWARD : DIRECTION_REVERSE);
		}

		@Override
		public boolean hasNext() throws IOException {
			ensureOpen();
			if (!hasNextFlag) {
				if (!advance(true)) {
					return false;
				}
				current = decode(position);
				hasNextFlag = true;
				hasPrevFlag = false;
			}
			return true;
		}

		@Override
		public boolean hasPrevious() throws IOException {
			ensureOpen();
			if (!hasPrevFlag) {
				if (!advance(false)) {
					return false;
				}
				current = decode(position);
				hasPrevFlag = true;
				hasNextFlag = false;
			}
			return true;
		}

		@Override
		public DBRecord next() throws IOException {
			ensureOpen();
			if (hasNextFlag || hasNext()) {
				hasNextFlag = false;
				hasPrevFlag = true;
				lastRecord = current;
				return current;
			}
			return null;
		}

		@Override
		public DBRecord previous() throws IOException {
			ensureOpen();
			if (hasPrevFlag || hasPrevious()) {
				hasNextFlag = true;
				hasPrevFlag = false;
				lastRecord = current;
				return current;
			}
			return null;
		}

		@Override
		public boolean delete() throws IOException {
			if (lastRecord == null) {
				return false;
			}
			ensureOpen();
			long key = lastRecord.getKey();
			lastRecord = null;
			Table table = storage.owner;
			if (table != null) {
				return table.deleteRecord(key);
			}
			return storage.delete(key).deleted;
		}

		/**
		 * Release the cursor, the decoded page and the registration; the iterator is
		 * unusable afterwards. Called by the storage (table close or
		 * {@link NativeTableStorage#closeIterator(RecordIterator)}). Idempotent.
		 */
		void close() {
			closed = true;
			storage.forget(this);
			releaseCursor();
			clearPage();
			current = null;
			lastRecord = null;
			hasNextFlag = false;
			hasPrevFlag = false;
			forwardDone = false;
			reverseDone = false;
		}

		/** Drop the decoded bodies of the current page and release its storage. */
		private void clearPage() {
			resetPage();
			java.lang.ref.Cleaner.Cleanable cleanable = pageCleanable;
			pageCleanable = null;
			pageLease = null;
			if (cleanable != null) {
				cleanable.clean();
			}
			else {
				releasePageBuffer(pageBytes);
			}
			pageBytes = null;
			pageBytesSegment = null;
			pageKeys = null;
			pageBodyOffsets = null;
			pageBodyLengths = null;
		}

		private void resetPage() {
			entryCount = 0;
			position = -1;
			pageHasMore = false;
			pageDirection = -1;
		}

		/** Index of {@code key} in the decoded window, or -1. */
		private int indexOfPageKey(long key) {
			if (pageKeys == null) {
				return -1;
			}
			for (int i = 0; i < entryCount; ++i) {
				if (pageKeys[i] == key) {
					return i;
				}
			}
			return -1;
		}

		/**
		 * The range is exhausted in <code>direction</code> from the current position:
		 * release the cursor and the cached page and unregister, so a caller which
		 * only ever reads one record past the end holds no native resource. The
		 * position itself (the cached record) is kept, so stepping back remains
		 * possible and a repeated {@code hasNext()} costs no downcall.
		 */
		private void exhausted(byte direction) {
			if (direction == DIRECTION_FORWARD) {
				forwardDone = true;
			}
			else {
				reverseDone = true;
			}
			// The native slot is not needed to walk a decoded page, so it is always
			// released: keeping it would pin one registry entry per drained iterator
			// for the life of the table (openIteratorCountForTest grows with every
			// helper iterator the import abandons). F1 keeps the page itself, which is
			// what makes "reverse after the end" a Java-side step; a real page
			// crossing still opens one cursor at the current key.
			releaseCursor();
			storage.forget(this);
			if (!inPlaceReverse && !anchoredOpen) {
				clearPage();
			}
		}

		/**
		 * True when the decoded page already holds the neighbour in
		 * <code>direction</code>, so no native call is needed. A page lists its
		 * entries in the order it was produced; stepping in that order is
		 * <code>+1</code>, stepping the other way is <code>-1</code>.
		 */
		private boolean pageHasNeighbour(byte direction) {
			if (entryCount == 0) {
				return false;
			}
			int next = position + (pageDirection == direction ? 1 : -1);
			return next >= 0 && next < entryCount;
		}

		/**
		 * Release the native cursor slot, leaving the registration to the caller (a
		 * re-anchoring step or an exhaustion keeps the iterator object alive).
		 */
		private void releaseCursor() {
			long handle = cursor;
			cursor = 0;
			if (handle != 0) {
				storage.closeCursor(handle);
			}
		}

		private void ensureOpen() throws ClosedException {
			storage.ensureOpen();
			if (closed) {
				throw new ClosedException("native table iterator");
			}
		}

		/**
		 * True when the owning table changed since the current page was anchored.
		 * Always false for the test-only storage without an owner, which can not
		 * observe {@link Table#modCount}.
		 * @return true if the decoded page may be stale
		 */
		private boolean tableChanged() {
			Table table = storage.owner;
			return table != null
					&& (expectedModCount != table.modCount
							|| expectedKernelModCount != storage.kernelModCount());
		}

		/** Re-anchor exclusively at the current Java entry after a stale page. */
		private void reopen(byte direction) throws IOException {
			long anchor = current == null ? startKey : current.getKey();
			boolean inclusive = current == null && startInclusive;
			forwardDone = false;
			reverseDone = false;
			if (anchoredOpen && current != null && direction == DIRECTION_REVERSE) {
				// The anchored window of `anchor` already contains the current entry,
				// so a reverse step must start strictly before it.
				if (anchor == Long.MIN_VALUE) {
					openAt(anchor, inclusive, direction);
				}
				else {
					openAt(anchor - 1, false, direction);
				}
			}
			else if (anchoredOpen && current != null) {
				openAt(anchor, false, direction);
			}
			else {
				openAt(anchor, inclusive, direction);
			}
		}

		/** True when the native cursor's last returned key is the current entry. */
		private boolean cursorAtCurrentEntry() {
			return cursor != 0 && current != null && position == entryCount - 1;
		}

		/**
		 * Position the cursor on the neighbouring entry and consume it.
		 * @param forward true for the successor, false for the predecessor
		 * @return true when an entry is available at {@link #position}, or false
		 * when the range is exhausted in that direction
		 */
		private boolean advance(boolean forward) throws IOException {
			byte direction = forward ? DIRECTION_FORWARD : DIRECTION_REVERSE;
			// Nothing has been consumed yet: the decoded window still holds the
			// starting position. A record primed there before a same-table write
			// must remain visible (matches the Java iterator contract), so keep
			// the window when it contains the requested start key. When it does
			// not, the anchor was only an insertion point and a write may have
			// removed the first matching record: relocate by key instead.
			if (tableChanged()) {
				if (current != null) {
					if (cursorAtCurrentEntry()) {
						refreshPage(direction);
					}
					else {
						reopen(direction);
					}
				}
				else if (!startInclusive || indexOfPageKey(startKey) < 0) {
					reopen(direction);
				}
			}
			if (forward ? forwardDone : reverseDone) {
				// Already known to be empty in this direction: no cursor is opened again.
				return false;
			}
			if (anchoredOpen) {
				return advanceAnchored(forward);
			}
			if (cursor == 0 || pageDirection != direction) {
				// A direction flip before the first record is consumed: if the
				// decoded starting window holds the requested key, step from that
				// copy instead of re-opening by key (re-opening would skip a
				// record deleted after the iterator was primed).
				if (current == null && startInclusive && pageDirection != direction) {
					int at = indexOfPageKey(startKey);
					if (at >= 0) {
						position = at;
						forwardDone = false;
						reverseDone = false;
						return true;
					}
				}
				if (inPlaceReverse && pageHasNeighbour(direction)) {
					// F1: the decoded page already holds the neighbour, so a flip costs
					// no downcall and no root descent (task 14d).
				}
				else if (cursorAtCurrentEntry()) {
					refreshPage(direction);
				}
				else {
					long anchor = current == null ? startKey : current.getKey();
					boolean inclusive = current == null && startInclusive;
					openAt(anchor, inclusive, direction);
				}
			}
			for (;;) {
				// A page lists its entries in the order the ABI produced it: ascending
				// for a forward page, descending for a reverse page. A step in that
				// order is +1; a step against it is -1 and only exists after a flip.
				int step = pageDirection == direction ? 1 : -1;
				int next = position + step;
				if (next >= 0 && next < entryCount) {
					position = next;
					// The position moved, so neither direction is provably at its end.
					forwardDone = false;
					reverseDone = false;
					return true;
				}
				if (step > 0) {
					if (!pageHasMore) {
						exhausted(direction);
						return false;
					}
					fetchPage(direction);
				}
				else {
					// Ran off the opposite end of the decoded window: the neighbour is
					// in another page, so re-anchor exclusively at the current key. This
					// is the only flip that still costs an open.
					long anchor = current == null ? startKey : current.getKey();
					boolean inclusive = current == null && startInclusive;
					openAt(anchor, inclusive, direction);
				}
			}
		}

		/** Discard a stale page and resume the existing native cursor exclusively. */
		private void refreshPage(byte direction) throws IOException {
			forwardDone = false;
			reverseDone = false;
			resetPage();
			fetchPage(direction);
		}

		/**
		 * DA61 stepping: the anchored window is ascending, so a forward step is
		 * {@code +1} and a reverse step is {@code -1} inside the same page. Only a
		 * window end costs a call (forward: next page; reverse: re-open before the
		 * window head).
		 */
		private boolean advanceAnchored(boolean forward) throws IOException {
			try {
				return advanceAnchoredInner(forward);
			}
			catch (OversizedAnchoredWindow oversized) {
				// A leaf with chained bodies cannot fit one window without pinning a
				// huge array per iterator; this iterator continues on the HEAD path.
				anchoredOpen = false;
				atAnchor = false;
				clearPage();
				releaseCursor();
				return advance(forward);
			}
		}

		private boolean advanceAnchoredInner(boolean forward) throws IOException {
			byte direction = forward ? DIRECTION_FORWARD : DIRECTION_REVERSE;
			for (;;) {
				if (atAnchor) {
					atAnchor = false;
					if (forward) {
						if (anchoredIndex < entryCount) {
							position = anchoredIndex;
							forwardDone = false;
							reverseDone = false;
							return true;
						}
						if (!pageHasMore) {
							exhausted(direction);
							return false;
						}
						position = entryCount - 1;
						fetchPage(DIRECTION_FORWARD);
						anchoredPage = false;
						if (entryCount == 0) {
							exhausted(direction);
							return false;
						}
						position = 0;
						forwardDone = false;
						reverseDone = false;
						return true;
					}
					int reverseStart = reverseStart();
					if (reverseStart >= 0) {
						position = reverseStart;
						forwardDone = false;
						reverseDone = false;
						return true;
					}
					if (entryCount == 0 || !anchoredHasPrev) {
						exhausted(direction);
						return false;
					}
					long key = pageKeys[0];
					if (key == Long.MIN_VALUE || !reanchorBefore(key)) {
						exhausted(direction);
						return false;
					}
					continue;
				}
				if (forward) {
					int next = position + 1;
					if (next < entryCount) {
						position = next;
						forwardDone = false;
						reverseDone = false;
						return true;
					}
					if (!pageHasMore) {
						exhausted(direction);
						return false;
					}
					fetchPage(DIRECTION_FORWARD);
					anchoredPage = false;
					if (entryCount == 0) {
						exhausted(direction);
						return false;
					}
					position = 0;
					forwardDone = false;
					reverseDone = false;
					return true;
				}
				int previous = position - 1;
				if (previous >= 0) {
					position = previous;
					forwardDone = false;
					reverseDone = false;
					return true;
				}
				boolean mayHavePrevious = anchoredPage ? anchoredHasPrev : true;
				if (!mayHavePrevious) {
					exhausted(direction);
					return false;
				}
				long key = position >= 0 ? pageKeys[position]
						: (entryCount > 0 ? pageKeys[0] : currentKey());
				if (key == Long.MIN_VALUE || !reanchorBefore(key)) {
					exhausted(direction);
					return false;
				}
				continue;
			}
		}

		/** Re-open the window holding the predecessor of {@code key}. */
		private boolean reanchorBefore(long key) throws IOException {
			openAnchored(key - 1, false);
			return reverseStart() >= 0;
		}

		/**
		 * Index of the entry a reverse step starts from: the last key that satisfies
		 * the window's anchor predicate ({@code <= anchor} when inclusive, strictly
		 * less otherwise), or -1 when this window has none.
		 */
		private int reverseStart() {
			for (int index = Math.min(anchoredIndex, entryCount - 1); index >= 0; index--) {
				long key = pageKeys[index];
				if (anchoredInclusive ? key <= anchoredAnchor : key < anchoredAnchor) {
					return index;
				}
			}
			return -1;
		}

		private long currentKey() {
			return current == null ? startKey : current.getKey();
		}

		/** Open (or re-anchor) the native cursor and take its first page. */
		private void openAt(long anchor, boolean inclusive, byte direction) throws IOException {
			if (anchoredOpen) {
				try {
					openAnchored(anchor, inclusive);
					return;
				}
				catch (OversizedAnchoredWindow oversized) {
					anchoredOpen = false;
					atAnchor = false;
					clearPage();
				}
			}
			if (windowRead) {
				openWindowAt(anchor, inclusive, direction);
				return;
			}
			releaseCursor();
			int rc;
			Scratch scratch = SCRATCH.get();
			MemorySegment page = scratch.dataAtLeast(pageCapacity);
			try {
				++storage.calls;
				if (storage.sessionHandle != 0) {
					rc = (int) storage.lib.sessionIterOpenH.invokeExact(storage.sessionHandle,
						minKey, maxKey, anchor, (byte) (inclusive ? 1 : 0), direction, page,
						pageCapacity, scratch.length, scratch.intOut, scratch.found,
						scratch.handle);
				}
				else {
					rc = (int) storage.lib.iterOpenH.invokeExact(storage.tableHandle, minKey,
						maxKey, anchor, (byte) (inclusive ? 1 : 0), direction, page, pageCapacity,
						scratch.length, scratch.intOut, scratch.found, scratch.handle);
				}
			}
			catch (Throwable t) {
				throw abiFailure(
					storage.sessionHandle != 0 ? "gn_session_iter_open" : "gn_table_iter_open", t);
			}
			String openExport =
				storage.sessionHandle != 0 ? "gn_session_iter_open" : "gn_table_iter_open";
			long handle = scratch.handle.get(ValueLayout.JAVA_LONG, 0);
			if (rc == GN_E_BUFFER_TOO_SMALL) {
				if (handle == 0) {
					throw new IOException(openExport + ": buffer-too-small without cursor");
				}
				cursor = handle;
				storage.track(this);
				pageCapacity = nextCapacity(pageCapacity,
					scratch.length.get(ValueLayout.JAVA_INT, 0), openExport);
				fetchPage(direction);
				anchorModCounts();
				return;
			}
			check(storage.lib, rc, openExport);
			if (handle == 0) {
				throw new IOException(openExport + " returned an empty cursor");
			}
			cursor = handle;
			storage.track(this);
			decodePage(page, scratch.length.get(ValueLayout.JAVA_INT, 0),
				scratch.intOut.get(ValueLayout.JAVA_INT, 0),
				scratch.found.get(ValueLayout.JAVA_BYTE, 0) != 0, direction);
			// Snapshot the generation this page belongs to, so the next advance can
			// tell a live page from one a same-table write invalidated (design §5.6).
			anchorModCounts();
		}

		/**
		 * P5 open: one descent returns the first window of up to
		 * {@link #WINDOW_RECORDS} records plus the cursor which continues it. The
		 * page is a directional page, exactly like {@code gn_table_iter_open}, so
		 * every advance rule above stays in force.
		 */
		private void openWindowAt(long anchor, boolean inclusive, byte direction) throws IOException {
			releaseCursor();
			Scratch scratch = SCRATCH.get();
			for (;;) {
				MemorySegment page = scratch.dataAtLeast(pageCapacity);
				int rc;
				try {
					++storage.calls;
					if (storage.sessionHandle != 0) {
						rc = (int) storage.lib.sessionReadAtH.invokeExact(storage.sessionHandle,
							minKey, maxKey, anchor, (byte) (inclusive ? 1 : 0), direction,
							WINDOW_RECORDS, page, pageCapacity, scratch.length, scratch.intOut,
							scratch.found, scratch.handle);
					}
					else {
						rc = (int) storage.lib.readAtH.invokeExact(storage.tableHandle, minKey,
							maxKey, anchor, (byte) (inclusive ? 1 : 0), direction, WINDOW_RECORDS,
							page, pageCapacity, scratch.length, scratch.intOut, scratch.found,
							scratch.handle);
					}
				}
				catch (Throwable t) {
					throw abiFailure(
						storage.sessionHandle != 0 ? "gn_session_read_at" : "gn_table_read_at", t);
				}
				String openExport =
					storage.sessionHandle != 0 ? "gn_session_read_at" : "gn_table_read_at";
				long handle = scratch.handle.get(ValueLayout.JAVA_LONG, 0);
				if (rc == GN_E_BUFFER_TOO_SMALL) {
					// No cursor was created, so the whole open is retried.
					pageCapacity = nextCapacity(pageCapacity,
						scratch.length.get(ValueLayout.JAVA_INT, 0), openExport);
					continue;
				}
				check(storage.lib, rc, openExport);
				if (handle == 0) {
					throw new IOException(openExport + " returned an empty cursor");
				}
				cursor = handle;
				storage.track(this);
				decodePage(page, scratch.length.get(ValueLayout.JAVA_INT, 0),
					scratch.intOut.get(ValueLayout.JAVA_INT, 0),
					scratch.found.get(ValueLayout.JAVA_BYTE, 0) != 0, direction);
				anchorModCounts();
				return;
			}
		}

		/**
		 * DA61 open: fetch the leaf holding {@code anchor} in ascending order and
		 * remember where the anchor predicate lands. The window is a cache; stepping
		 * is pure Java and only window ends cost a call.
		 */
		private void openAnchored(long anchor, boolean inclusive) throws IOException {
			releaseCursor();
			Scratch scratch = SCRATCH.get();
			for (;;) {
				MemorySegment page = scratch.dataAtLeast(pageCapacity);
				int rc;
				try {
					++storage.calls;
					rc = (int) storage.lib.iterOpenAnchoredH.invokeExact(storage.tableHandle,
						minKey, maxKey, anchor, (byte) (inclusive ? 1 : 0), page, pageCapacity,
						scratch.length, scratch.intOut, scratch.found, scratch.flag2,
						scratch.intOut2, scratch.handle);
				}
				catch (Throwable t) {
					throw abiFailure("gn_table_iter_open_anchored", t);
				}
				long handle = scratch.handle.get(ValueLayout.JAVA_LONG, 0);
				if (rc == GN_E_BUFFER_TOO_SMALL) {
					// The whole window must fit: retry the open with a larger buffer.
					if (handle != 0) {
						storage.closeCursor(handle);
					}
					int required = scratch.length.get(ValueLayout.JAVA_INT, 0);
					if (required > MAX_ANCHORED_WINDOW || required <= pageCapacity) {
						// Chained bodies can make one leaf arbitrarily large; the HEAD
						// directional page bounds the cost per iterator instead.
						throw new OversizedAnchoredWindow();
					}
					pageCapacity = nextCapacity(pageCapacity, required,
						"gn_table_iter_open_anchored");
					continue;
				}
				check(storage.lib, rc, "gn_table_iter_open_anchored");
				if (handle == 0) {
					throw new IOException("gn_table_iter_open_anchored returned an empty cursor");
				}
				cursor = handle;
				storage.track(this);
				decodePage(page, scratch.length.get(ValueLayout.JAVA_INT, 0),
					scratch.intOut.get(ValueLayout.JAVA_INT, 0),
					scratch.found.get(ValueLayout.JAVA_BYTE, 0) != 0, DIRECTION_FORWARD);
				atAnchor = true;
				anchoredIndex = scratch.intOut2.get(ValueLayout.JAVA_INT, 0);
				anchoredHasPrev = scratch.flag2.get(ValueLayout.JAVA_BYTE, 0) != 0;
				anchoredPage = true;
				anchoredAnchor = anchor;
				anchoredInclusive = inclusive;
				forwardDone = false;
				reverseDone = false;
				anchorModCounts();
				return;
			}
		}

		/** Record both counts for the page about to be anchored. */
		private void anchorModCounts() {
			expectedModCount = modCount();
			expectedKernelModCount = storage.kernelModCount();
		}

		/** {@link Table#modCount} of the owning table; 0 without an owner. */
		private int modCount() {
			Table table = storage.owner;
			return table == null ? 0 : table.modCount;
		}

		private void fetchPage(byte direction) throws IOException {
			for (;;) {
				Scratch scratch = SCRATCH.get();
				MemorySegment page = scratch.dataAtLeast(pageCapacity);
				int rc;
				try {
					++storage.calls;
					if (windowRead) {
						rc = (int) storage.lib.readWindowH.invokeExact(cursor, direction,
							WINDOW_RECORDS, page, pageCapacity, scratch.length, scratch.intOut,
							scratch.found);
					}
					else {
						rc = (int) storage.lib.iterNextPageH.invokeExact(cursor, direction, page,
							pageCapacity, scratch.length, scratch.intOut, scratch.found);
					}
				}
				catch (Throwable t) {
					throw abiFailure(windowRead ? "gn_table_read_window" : "gn_table_iter_next_page",
						t);
				}
				if (rc == GN_E_BUFFER_TOO_SMALL) {
					pageCapacity = nextCapacity(pageCapacity,
						scratch.length.get(ValueLayout.JAVA_INT, 0),
						windowRead ? "gn_table_read_window" : "gn_table_iter_next_page");
					continue;
				}
				check(storage.lib, rc,
					windowRead ? "gn_table_read_window" : "gn_table_iter_next_page");
				decodePage(page, scratch.length.get(ValueLayout.JAVA_INT, 0),
					scratch.intOut.get(ValueLayout.JAVA_INT, 0),
					scratch.found.get(ValueLayout.JAVA_BYTE, 0) != 0, direction);
				// Every anchored page belongs to the generation observed here, so a
				// same-table write after this point forces a relocation on the next
				// advance (design §5.6).
				anchoredPage = false;
				anchorModCounts();
				return;
			}
		}

		/**
		 * Decode the page envelope {@code [key:i64be][bodyLen:i32be][body]} (§6.5,
		 * §7.4) into parallel primitive arrays and reset the in-page position so the
		 * next {@code advance} starts at the first (forward) or last (reverse) entry.
		 * <p>
		 * The native page is copied once into iterator-owned storage. Later table
		 * operations may reuse the per-thread native plane without affecting this page.
		 */
		private void decodePage(MemorySegment page, int bytes, int count, boolean hasMore,
				byte direction) throws IOException {
			if (bytes < 0 || bytes > pageCapacity) {
				throw new IOException(
					"gn_table_iter page length " + bytes + " exceeds " + pageCapacity);
			}
			if (count < 0 || count > bytes / 12) {
				throw new IOException("invalid iterator page entry count " + count +
					" for " + bytes + " bytes");
			}
			// Size the iterator-owned copy by the bytes actually received, not by the
			// requested capacity: a window plane can be much larger than one page.
			ensurePageCapacity(bytes);
			MemorySegment.copy(page, 0, pageBytesSegment, 0, bytes);
			ensureEntryCapacity(count);

			int at = 0;
			for (int i = 0; i < count; ++i) {
				if (bytes - at < 12) {
					throw new IOException("truncated iterator page entry header at " + at);
				}
				pageKeys[i] = pageBytesSegment.get(PAGE_KEY, at);
				int bodyLength = pageBytesSegment.get(PAGE_BODY_LENGTH, at + 8);
				at += 12;
				// Compare against the remaining bytes rather than `at + bodyLength`,
				// which would overflow for a hostile length near Integer.MAX_VALUE.
				if (bodyLength < 0 || bodyLength > bytes - at) {
					throw new IOException("truncated iterator page entry body at " + at);
				}
				pageBodyOffsets[i] = at;
				pageBodyLengths[i] = bodyLength;
				at += bodyLength;
			}
			entryCount = count;
			position = -1;
			pageHasMore = hasMore;
			pageDirection = direction;
		}

		private void ensurePageCapacity(int capacity) {
			if (pageBytes == null) {
				pageBytes = capacity <= INITIAL_PAGE_BUFFER ? acquirePageBuffer() : new byte[capacity];
				pageBytesSegment = MemorySegment.ofArray(pageBytes);
				if (pageBytes.length == INITIAL_PAGE_BUFFER) {
					pageLease = new PageLease(pageBytes);
					pageCleanable = PAGE_BUFFER_CLEANER.register(this, pageLease);
				}
			}
			if (pageBytes.length < capacity) {
				PageLease lease = pageLease;
				pageLease = null;
				if (lease != null) {
					releasePageBuffer(lease.take());
				}
				else {
					releasePageBuffer(pageBytes);
				}
				pageBytes = new byte[capacity];
				pageBytesSegment = MemorySegment.ofArray(pageBytes);
			}
		}

		private void ensureEntryCapacity(int count) {
			if (pageKeys == null) {
				pageKeys = new long[16];
				pageBodyOffsets = new int[16];
				pageBodyLengths = new int[16];
			}
			if (pageKeys.length < count) {
				int capacity = Math.max(count, pageKeys.length * 2);
				pageKeys = Arrays.copyOf(pageKeys, capacity);
				pageBodyOffsets = Arrays.copyOf(pageBodyOffsets, capacity);
				pageBodyLengths = Arrays.copyOf(pageBodyLengths, capacity);
			}
		}

		private DBRecord decode(int position) throws IOException {
			return storage.decodeBody(pageKeys[position], pageBytesSegment,
				pageBodyOffsets[position], pageBodyLengths[position]);
		}
	}
}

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
	private static final int EXPECTED_MAJOR = 1;
	private static final String IMPL_NAME = "NATIVE";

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
	private static final int GN_E_BAD_HANDLE = -100;
	private static final int GN_E_INTERNAL = -101;

	private static final byte DIRECTION_FORWARD = 0;
	private static final byte DIRECTION_REVERSE = 1;

	/** First read buffer; a larger record triggers the buffer-too-small retry. */
	private static final int INITIAL_RECORD_BUFFER = 256;
	/** First iterator page buffer; a larger entry triggers the page retry. */
	private static final int INITIAL_PAGE_BUFFER = 4096;
	/**
	 * Hard ceiling for one record body or one iterator page. A required size
	 * beyond this is reported as an {@link IOException} instead of an unbounded
	 * allocation (design §7.4: never truncate silently, but never grow without
	 * bound either).
	 */
	private static final int MAX_BUFFER = 1 << 26;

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
	/** Data-path downcalls issued by this instance. */
	private long calls;
	private boolean closed;
	/** Successful {@code gn_table_dispose} downcalls; test observation hook. */
	private int disposeCount;
	/** Iterators owning a native cursor of this table. */
	private final List<NativeRecordIterator> iterators = new ArrayList<>();

	private NativeTableStorage(Loader lib, Table owner, Schema schema, long tableHandle) {
		this.lib = lib;
		this.owner = owner;
		this.schema = schema;
		this.tableHandle = tableHandle;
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
		return open(lib, table, bmgrHandle, rootBufferId, schema);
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
		return new NativeTableStorage(lib, table, schema, handle);
	}

	/* ==================== loader ==================== */

	/**
	 * Load and bind the DLL once, gated on the three switches.
	 * @return the loader, or null when the native table backend is unavailable
	 */
	private static Loader tryLoad() {
		return load(true);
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
	 * {@link Application#getOSFile} then this feature's property then the shared
	 * property then a copy already mapped into the process.
	 */
	private static File locateDll() {
		try {
			File f = Application.getOSFile(DLL_NAME);
			if (f != null && f.isFile()) {
				return f;
			}
		}
		catch (Throwable t) {
			// module registry unavailable (e.g. app not initialized) - fall through
		}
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
		String expected = readExpectedBuildId();
		String actual = expected == null ? null : sha256(dll);
		if (actual == null || !expected.equalsIgnoreCase(actual)) {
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
	public long nativeCalls() {
		return calls;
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
				rc = (int) lib.getH.invokeExact(tableHandle, key, out, capacity, scratch.length,
					scratch.found);
			}
			catch (Throwable t) {
				throw abiFailure("gn_table_get", t);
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
			byte[] body = scratch.bytesAtLeast(length);
			MemorySegment.copy(out, 0, scratch.bytesSegment, 0, length);
			return DBRecordCodec.decode(schema, key, body, 0, length);
		}
	}

	@Override
	public boolean has(long key) throws IOException {
		ensureOpen();
		Scratch scratch = SCRATCH.get();
		int rc;
		try {
			++calls;
			rc = (int) lib.hasH.invokeExact(tableHandle, key, scratch.found);
		}
		catch (Throwable t) {
			throw abiFailure("gn_table_has", t);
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
		byte[] body = scratch.bytesAtLeast(record.length());
		int bodyLength = DBRecordCodec.encode(schema, record, body);
		MemorySegment in = MemorySegment.NULL;
		if (bodyLength > 0) {
			in = scratch.dataAtLeast(bodyLength);
			MemorySegment.copy(scratch.bytesSegment, 0, in, 0, bodyLength);
		}
		int rc;
		try {
			++calls;
			rc = (int) lib.putH.invokeExact(tableHandle, record.getKey(), in, bodyLength,
				scratch.intOut, scratch.found);
		}
		catch (Throwable t) {
			throw abiFailure("gn_table_put", t);
		}
		check(lib, rc, "gn_table_put");
		return new PutResult(scratch.intOut.get(ValueLayout.JAVA_INT, 0),
			scratch.found.get(ValueLayout.JAVA_BYTE, 0) != 0);
	}

	@Override
	public DeleteResult delete(long key) throws IOException {
		ensureOpen();
		Scratch scratch = SCRATCH.get();
		int rc;
		try {
			++calls;
			rc = (int) lib.deleteH.invokeExact(tableHandle, key, scratch.intOut, scratch.found);
		}
		catch (Throwable t) {
			throw abiFailure("gn_table_delete", t);
		}
		check(lib, rc, "gn_table_delete");
		return new DeleteResult(scratch.intOut.get(ValueLayout.JAVA_INT, 0),
			scratch.found.get(ValueLayout.JAVA_BYTE, 0) != 0);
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
		long handle = tableHandle;
		tableHandle = 0;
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
	private void closeCursor(long cursor) {
		try {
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

	private void ensureOpen() throws ClosedException {
		if (closed || tableHandle == 0) {
			throw new ClosedException("native table storage");
		}
	}

	/* ==================== error mapping (design §7.5) ==================== */

	private static void check(Loader lib, int rc, String export) throws IOException {
		if (rc == GN_OK) {
			return;
		}
		String text = message(lib, export, rc);
		switch (rc) {
			case GN_E_CLOSED:
				throw new ClosedException(text);
			case GN_E_ILLEGAL_ARG:
				throw new IllegalArgumentException(text);
			case GN_E_NO_SUCH_ELEMENT:
				throw new NoSuchElementException(text);
			case GN_E_BAD_HANDLE:
				throw new IllegalStateException("Invalid native table handle");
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

	private static RuntimeException abiFailure(String export, Throwable t) {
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
		final MemorySegment found = arena.allocate(ValueLayout.JAVA_BYTE);
		final MemorySegment handle = arena.allocate(ValueLayout.JAVA_LONG);
		final MemorySegment statistics = arena.allocate(GN_TABLE_STATISTICS);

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
	private static final class Loader {

		final int abi;
		final MethodHandle lastErrorH;
		final MethodHandle openH;
		final MethodHandle closeH;
		final MethodHandle disposeH;
		final MethodHandle getH;
		final MethodHandle putH;
		final MethodHandle hasH;
		final MethodHandle deleteH;
		final MethodHandle iterOpenH;
		final MethodHandle iterNextPageH;
		final MethodHandle iterCloseH;
		final MethodHandle statisticsH;
		final MethodHandle isConsistentH;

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
			this.iterNextPageH = bind(lib, "gn_table_iter_next_page",
				FunctionDescriptor.of(i32, i64, u8, ptr, i32, ptr, ptr, ptr));
			this.iterCloseH = bind(lib, "gn_table_iter_close", FunctionDescriptor.of(i32, i64));
			this.statisticsH = bind(lib, "gn_table_get_statistics",
				FunctionDescriptor.of(i32, i64, ptr));
			this.isConsistentH = bind(lib, "gn_table_is_consistent",
				FunctionDescriptor.of(i32, i64, ptr, ptr));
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
	static final class NativeRecordIterator implements RecordIterator {

		private final NativeTableStorage storage;
		private final long minKey;
		private final long maxKey;
		private final long startKey;
		private final boolean startInclusive;

		/** Page size target; grows when one entry does not fit (design §7.4). */
		private int pageCapacity = INITIAL_PAGE_BUFFER;
		private byte[] pageBytes = new byte[INITIAL_PAGE_BUFFER];
		private MemorySegment pageBytesSegment = MemorySegment.ofArray(pageBytes);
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
			releaseCursor();
			clearPage();
			storage.forget(this);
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
			return table != null && expectedModCount != table.modCount;
		}

		/** Re-anchor exclusively at the current Java entry after a stale page. */
		private void reopen(byte direction) throws IOException {
			long anchor = current == null ? startKey : current.getKey();
			boolean inclusive = current == null && startInclusive;
			forwardDone = false;
			reverseDone = false;
			openAt(anchor, inclusive, direction);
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
			if (tableChanged()) {
				if (cursorAtCurrentEntry()) {
					refreshPage(direction);
				}
				else {
					reopen(direction);
				}
			}
			if (forward ? forwardDone : reverseDone) {
				// Already known to be empty in this direction: no cursor is opened again.
				return false;
			}
			if (cursor == 0 || pageDirection != direction) {
				if (cursorAtCurrentEntry()) {
					refreshPage(direction);
				}
				else {
					long anchor = current == null ? startKey : current.getKey();
					boolean inclusive = current == null && startInclusive;
					openAt(anchor, inclusive, direction);
				}
			}
			for (;;) {
				// A page always lists its entries in the order the ABI produced them:
				// ascending for a forward page, descending for a reverse page. Steps
				// inside a page therefore always move to the next index.
				int next = position + 1;
				if (next < entryCount) {
					position = next;
					// The position moved, so neither direction is provably at its end.
					forwardDone = false;
					reverseDone = false;
					return true;
				}
				if (!pageHasMore) {
					exhausted(direction);
					return false;
				}
				fetchPage(direction);
			}
		}

		/** Discard a stale page and resume the existing native cursor exclusively. */
		private void refreshPage(byte direction) throws IOException {
			forwardDone = false;
			reverseDone = false;
			resetPage();
			fetchPage(direction);
		}

		/** Open (or re-anchor) the native cursor and take its first page. */
		private void openAt(long anchor, boolean inclusive, byte direction) throws IOException {
			releaseCursor();
			int rc;
			Scratch scratch = SCRATCH.get();
			MemorySegment page = scratch.dataAtLeast(pageCapacity);
			try {
				++storage.calls;
				rc = (int) storage.lib.iterOpenH.invokeExact(storage.tableHandle, minKey,
					maxKey, anchor, (byte) (inclusive ? 1 : 0), direction, page, pageCapacity,
					scratch.length, scratch.intOut, scratch.found, scratch.handle);
			}
			catch (Throwable t) {
				throw abiFailure("gn_table_iter_open", t);
			}
			long handle = scratch.handle.get(ValueLayout.JAVA_LONG, 0);
			if (rc == GN_E_BUFFER_TOO_SMALL) {
				if (handle == 0) {
					throw new IOException("gn_table_iter_open: buffer-too-small without cursor");
				}
				cursor = handle;
				storage.track(this);
				pageCapacity = nextCapacity(pageCapacity,
					scratch.length.get(ValueLayout.JAVA_INT, 0), "gn_table_iter_open");
				fetchPage(direction);
				expectedModCount = modCount();
				return;
			}
			check(storage.lib, rc, "gn_table_iter_open");
			if (handle == 0) {
				throw new IOException("gn_table_iter_open returned an empty cursor");
			}
			cursor = handle;
			storage.track(this);
			decodePage(page, scratch.length.get(ValueLayout.JAVA_INT, 0),
				scratch.intOut.get(ValueLayout.JAVA_INT, 0),
				scratch.found.get(ValueLayout.JAVA_BYTE, 0) != 0, direction);
			// Snapshot the generation this page belongs to, so the next advance can
			// tell a live page from one a same-table write invalidated (design §5.6).
			expectedModCount = modCount();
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
					rc = (int) storage.lib.iterNextPageH.invokeExact(cursor, direction, page,
						pageCapacity, scratch.length, scratch.intOut, scratch.found);
				}
				catch (Throwable t) {
					throw abiFailure("gn_table_iter_next_page", t);
				}
				if (rc == GN_E_BUFFER_TOO_SMALL) {
					pageCapacity = nextCapacity(pageCapacity,
						scratch.length.get(ValueLayout.JAVA_INT, 0), "gn_table_iter_next_page");
					continue;
				}
				check(storage.lib, rc, "gn_table_iter_next_page");
				decodePage(page, scratch.length.get(ValueLayout.JAVA_INT, 0),
					scratch.intOut.get(ValueLayout.JAVA_INT, 0),
					scratch.found.get(ValueLayout.JAVA_BYTE, 0) != 0, direction);
				// Every anchored page belongs to the generation observed here, so a
				// same-table write after this point forces a relocation on the next
				// advance (design §5.6).
				expectedModCount = modCount();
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
			ensurePageCapacity(pageCapacity);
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
			if (pageBytes == null || pageBytes.length < capacity) {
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
			return DBRecordCodec.decode(storage.schema, pageKeys[position], pageBytes,
				pageBodyOffsets[position], pageBodyLengths[position]);
		}
	}
}

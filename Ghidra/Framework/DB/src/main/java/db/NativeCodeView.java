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
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;
import java.util.Properties;
import java.util.concurrent.atomic.AtomicBoolean;

import ghidra.framework.Application;
import ghidra.util.Msg;
import ghidra.util.exception.AssertException;
import ghidra.util.exception.ClosedException;

/**
 * FFM client for the {@code gn_code_*} read projections (LS-2 code-M1).
 * <p>
 * The five ProgramDB code tables are read through their existing
 * {@code gn_table_*} handles; the Rust side decodes the flat record body with
 * the same layout as Java {@code DBRecordCodec}, so no {@code DBRecord} is
 * allocated for a projection read. An instance owns no table: it only stores the
 * five handles passed to {@link #bind}, which is why every program binds a client
 * of its own from {@link #create()}.
 * <p>
 * The feature is gated by {@code ghidra.db.nativeCode.enabled} (default false).
 * When the switch is off, or the DLL/build-id/symbols are unavailable,
 * {@link #get()} returns {@code null} and the caller keeps the Java path. Once
 * bound, a forwarding failure is an exception; there is no per-call fallback.
 * A handle captured before {@link Table#resetNativeStorage()} is disposed on
 * the native side and fails with {@link ClosedException} rather than silently
 * returning Java results.
 * <p>
 * Package-private layout constants exist so {@code NativeCodeViewTest} can
 * assert the struct offsets against the Rust {@code #[repr(C)]} definitions.
 */
public final class NativeCodeView {

	private static final String DLL_NAME = "ghidra_native.dll";
	private static final String ENABLED_PROP = "ghidra.db.nativeCode.enabled";
	private static final String DLL_PROP = "ghidra.db.nativeCode.dll";
	private static final String DLL_PROP_SHARED = "ghidra.db.nativeBufferMgr.dll";
	private static final String DLL_PROP_LEGACY = "ghidra.db.native.buffers.dll";
	private static final String BUILD_ID_RESOURCE = "/ghidra_native_build.properties";
	private static final String BUILD_ID_KEY = "ghidra.native.kernel.sha256";
	private static final String EXPECTED_SHA_PROP = "ghidra.db.nativeCode.expectedSha256";
	private static final int EXPECTED_MAJOR = 1;

	private static final int GN_OK = 0;
	private static final int GN_E_CLOSED = -3;
	private static final int GN_E_ILLEGAL_ARG = -4;
	private static final int GN_E_ILLEGAL_STATE = -7;
	private static final int GN_E_STALE_SNAPSHOT = -10;
	private static final int GN_E_BUFFER_TOO_SMALL = -9;
	private static final int GN_E_BAD_HANDLE = -100;

	/** Initial byte capacity for a variable-length projection buffer. */
	private static final int INITIAL_BUFFER = 256;
	/** Hard ceiling for one projection record's blob payload. */
	private static final int MAX_BUFFER = 1 << 26;

	static final MemoryLayout INST_LAYOUT = MemoryLayout.structLayout(
		ValueLayout.JAVA_LONG.withName("key"),
		ValueLayout.JAVA_INT.withName("proto_id"),
		ValueLayout.JAVA_BYTE.withName("flags"),
		ValueLayout.JAVA_BYTE.withName("found"),
		MemoryLayout.sequenceLayout(2, ValueLayout.JAVA_BYTE).withName("pad"));

	static final MemoryLayout DATA_LAYOUT = MemoryLayout.structLayout(
		ValueLayout.JAVA_LONG.withName("key"),
		ValueLayout.JAVA_LONG.withName("datatype_id"),
		ValueLayout.JAVA_BYTE.withName("found"),
		MemoryLayout.sequenceLayout(7, ValueLayout.JAVA_BYTE).withName("pad"));

	static final MemoryLayout COMMENT_LAYOUT = MemoryLayout.structLayout(
		ValueLayout.JAVA_LONG.withName("key"),
		ValueLayout.JAVA_INT.withName("found"),
		ValueLayout.JAVA_INT.withName("eol_off"),
		ValueLayout.JAVA_INT.withName("eol_len"),
		ValueLayout.JAVA_INT.withName("pre_off"),
		ValueLayout.JAVA_INT.withName("pre_len"),
		ValueLayout.JAVA_INT.withName("post_off"),
		ValueLayout.JAVA_INT.withName("post_len"),
		ValueLayout.JAVA_INT.withName("plate_off"),
		ValueLayout.JAVA_INT.withName("plate_len"),
		ValueLayout.JAVA_INT.withName("repeat_off"),
		ValueLayout.JAVA_INT.withName("repeat_len"),
		MemoryLayout.paddingLayout(4));

	static final MemoryLayout PROTO_LAYOUT = MemoryLayout.structLayout(
		ValueLayout.JAVA_LONG.withName("proto_id"),
		ValueLayout.JAVA_LONG.withName("address"),
		ValueLayout.JAVA_INT.withName("bytes_off"),
		ValueLayout.JAVA_INT.withName("bytes_len"),
		ValueLayout.JAVA_BYTE.withName("in_delay_slot"),
		ValueLayout.JAVA_BYTE.withName("found"),
		MemoryLayout.sequenceLayout(4, ValueLayout.JAVA_BYTE).withName("pad"),
		MemoryLayout.paddingLayout(2));

	static final MemoryLayout CONTEXT_LAYOUT = MemoryLayout.structLayout(
		ValueLayout.JAVA_LONG.withName("key"),
		ValueLayout.JAVA_INT.withName("off"),
		ValueLayout.JAVA_INT.withName("len"),
		ValueLayout.JAVA_INT.withName("found"),
		MemoryLayout.paddingLayout(4));

	private static final long INST_KEY = offset(INST_LAYOUT, "key");
	private static final long INST_PROTO = offset(INST_LAYOUT, "proto_id");
	private static final long INST_FLAGS = offset(INST_LAYOUT, "flags");
	private static final long INST_FOUND = offset(INST_LAYOUT, "found");

	private static final long DATA_KEY = offset(DATA_LAYOUT, "key");
	private static final long DATA_TYPE = offset(DATA_LAYOUT, "datatype_id");
	private static final long DATA_FOUND = offset(DATA_LAYOUT, "found");

	private static final long COMMENT_KEY = offset(COMMENT_LAYOUT, "key");
	private static final long COMMENT_FOUND = offset(COMMENT_LAYOUT, "found");
	private static final long COMMENT_EOL_OFF = offset(COMMENT_LAYOUT, "eol_off");
	private static final long COMMENT_EOL_LEN = offset(COMMENT_LAYOUT, "eol_len");
	private static final long COMMENT_PRE_OFF = offset(COMMENT_LAYOUT, "pre_off");
	private static final long COMMENT_PRE_LEN = offset(COMMENT_LAYOUT, "pre_len");
	private static final long COMMENT_POST_OFF = offset(COMMENT_LAYOUT, "post_off");
	private static final long COMMENT_POST_LEN = offset(COMMENT_LAYOUT, "post_len");
	private static final long COMMENT_PLATE_OFF = offset(COMMENT_LAYOUT, "plate_off");
	private static final long COMMENT_PLATE_LEN = offset(COMMENT_LAYOUT, "plate_len");
	private static final long COMMENT_REPEAT_OFF = offset(COMMENT_LAYOUT, "repeat_off");
	private static final long COMMENT_REPEAT_LEN = offset(COMMENT_LAYOUT, "repeat_len");

	private static final long PROTO_ID = offset(PROTO_LAYOUT, "proto_id");
	private static final long PROTO_ADDRESS = offset(PROTO_LAYOUT, "address");
	private static final long PROTO_BYTES_OFF = offset(PROTO_LAYOUT, "bytes_off");
	private static final long PROTO_BYTES_LEN = offset(PROTO_LAYOUT, "bytes_len");
	private static final long PROTO_DELAY = offset(PROTO_LAYOUT, "in_delay_slot");
	private static final long PROTO_FOUND = offset(PROTO_LAYOUT, "found");

	private static final long CONTEXT_KEY = offset(CONTEXT_LAYOUT, "key");
	private static final long CONTEXT_OFF = offset(CONTEXT_LAYOUT, "off");
	private static final long CONTEXT_LEN = offset(CONTEXT_LAYOUT, "len");
	private static final long CONTEXT_FOUND = offset(CONTEXT_LAYOUT, "found");

	private static final String[] TABLE_NAMES = {
		"Instructions", "Data", "Comments", "Prototypes", "ContextTable"
	};

	private static volatile Loader loader;
	/**
	 * A failed load leaves {@link #loadAttempted} false, so the next call retries:
	 * a DLL deployed or a build-id refreshed while the JVM runs must not be masked
	 * by one early failure. The caller already gates this path with the feature
	 * switch, so the retry cost is one DLL lookup, not a per-read cost.
	 */
	private static volatile boolean loadAttempted;
	/** One process-wide warning for failed shared-loader initialization. */
	private static final AtomicBoolean WARNED_LOAD_FAILURE = new AtomicBoolean();

	private final Loader lib;

	private long instTable;
	private long dataTable;
	private long commentTable;
	private long protoTable;
	private long contextTable;
	private boolean bound;
	/** Successful (GN_OK) downcalls by this client; an observation probe, not a metric. */
	private long downcalls;

	/*
	 * O2-style per-thread reusable native scratch, the same shape as
	 * NativeBufferMgrBackend.Scratch. Every projection call used to create a confined
	 * Arena and allocate its out-parameters fresh; the notepad++ import makes 27.2M
	 * point reads, so that is one allocation storm per import. A self-contained
	 * benchmark on this JDK puts the cost at ~80 ns/op for a per-call confined arena
	 * versus ~1 ns/op for a reused segment. A ThreadLocal gives every thread its own
	 * arena, so concurrent analysis pools never share a mutable segment. The arena is
	 * never closed explicitly: a confined arena may only be closed by its owner
	 * thread, so it is released with the thread (the ThreadLocal entry dies with the
	 * Thread, taking the arena to its Cleaner).
	 * <p>
	 * Nothing escapes a call. Every reader copies its payload into Java values or a
	 * {@code byte[]} before returning, and there is no Rust-to-Java upcall on this
	 * path, so a nested call cannot clobber a slot mid-method.
	 */
	private final ThreadLocal<Scratch> scratch = ThreadLocal.withInitial(Scratch::new);

	private NativeCodeView(Loader lib) {
		this.lib = lib;
	}

	/**
	 * Number of {@code gn_code_*} downcalls this client has made. A test can
	 * assert that a read crossed the boundary instead of comparing results only.
	 * @return the completed successful downcall count
	 */
	public long downcalls() {
		return downcalls;
	}

	/** @return true when the feature switch is on (the DLL may still be absent) */
	public static boolean isRequested() {
		return Boolean.getBoolean(ENABLED_PROP);
	}

	/**
	 * @return the shared unbound client, or {@code null} when the switch is off, the DLL
	 *         cannot be found, the build-id does not match or a symbol is missing
	 */
	public static NativeCodeView get() {
		if (!isRequested()) {
			return null;
		}
		Loader current = loader;
		if (current != null) {
			return current.client;
		}
		synchronized (NativeCodeView.class) {
			if (loader == null && !loadAttempted) {
				Loader attempted = load();
				if (attempted != null) {
					loader = attempted;
					loadAttempted = true; // only a successful load closes the gate
				}
			}
			return loader == null ? null : loader.client;
		}
	}

	/**
	 * A client of its own, sharing the loaded library but not the bound handles.
	 * <p>
	 * {@link #bind} stores the five table handles of one database in the instance, so
	 * a caller that binds must bind a client of its own: two programs in one JVM share
	 * the library, never a binding. Binding the shared client of {@link #get()} makes
	 * the last binder win, which serves one program's rows to another and fails every
	 * reader with {@link ClosedException} once that database closes.
	 * @return a new unbound client, or {@code null} when the library is unavailable
	 */
	public static NativeCodeView create() {
		NativeCodeView shared = get();
		return shared == null ? null : new NativeCodeView(shared.lib);
	}

	private static void warnLoadFailureOnce(String reason) {
		if (WARNED_LOAD_FAILURE.compareAndSet(false, true)) {
			Msg.warn(NativeCodeView.class, "native code view disabled: " + reason +
				" (no per-read Java fallback; subsequent get() calls will retry once each)");
		}
	}

	private static Loader load() {
		Arena arena = null;
		try {
			File dll = locateDll();
			if (dll == null) {
				Msg.debug(NativeCodeView.class, "native code view: DLL not found");
				warnLoadFailureOnce("DLL not found");
				return null;
			}
			if (!verifyBuildId(dll)) {
				Msg.debug(NativeCodeView.class, "native code view: build-id mismatch for " + dll);
				warnLoadFailureOnce("build-id mismatch for " + dll);
				return null;
			}
			arena = Arena.ofShared();
			SymbolLookup symbols = SymbolLookup.libraryLookup(dll.toPath(), arena);
			MethodHandle abiH = bind(symbols, "gn_abi_version",
				FunctionDescriptor.of(ValueLayout.JAVA_INT));
			int abi = (int) abiH.invokeExact();
			if ((abi >>> 16) != EXPECTED_MAJOR) {
				String reason = "wrong ABI 0x" + Integer.toHexString(abi) + " in " + dll;
				warnLoadFailureOnce(reason);
				arena.close();
				return null;
			}
			Loader loaded = new Loader(arena, symbols);
			Msg.info(NativeCodeView.class, "native code view ACTIVE dll=" +
				dll.getAbsolutePath() + " abi=0x" + Integer.toHexString(abi));
			return loaded;
		}
		catch (Throwable t) {
			Msg.debug(NativeCodeView.class, "native code view load failed: " + t);
			warnLoadFailureOnce("load failed: " + t);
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

	private static File locateDll() {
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
			// application not initialized - fall through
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
			Msg.warn(NativeCodeView.class, "native code view: build-id verification is using the " +
				EXPECTED_SHA_PROP + " system property override for " + dll);
		}
		if (expected == null) {
			Msg.warn(NativeCodeView.class,
				"native code view: no expected build-id is available for " + dll);
			warnLoadFailureOnce("no expected build-id available");
			return false;
		}
		try {
			byte[] digest = MessageDigest.getInstance("SHA-256")
					.digest(Files.readAllBytes(dll.toPath()));
			StringBuilder hex = new StringBuilder(digest.length * 2);
			for (byte b : digest) {
				hex.append(Character.forDigit((b >> 4) & 0xf, 16));
				hex.append(Character.forDigit(b & 0xf, 16));
			}
			return expected.equalsIgnoreCase(hex.toString());
		}
		catch (Throwable t) {
			Msg.warn(NativeCodeView.class,
				"native code view: build-id hashing failed for " + dll + ": " + t);
			warnLoadFailureOnce("build-id hashing failed: " + t);
			return false;
		}
	}

	private static String readExpectedBuildId() {
		try (InputStream in = NativeCodeView.class.getResourceAsStream(BUILD_ID_RESOURCE)) {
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

	private static MethodHandle bind(SymbolLookup symbols, String name,
			FunctionDescriptor descriptor) {
		return Linker.nativeLinker()
				.downcallHandle(symbols.find(name)
						.orElseThrow(() -> new IllegalStateException("missing symbol: " + name)),
					descriptor);
	}

	private static long offset(MemoryLayout layout, String field) {
		return layout.byteOffset(PathElement.groupElement(field));
	}

	/**
	 * Bind the five code tables of one database to this instance. The caller decides
	 * on a whole-feature fallback before calling this method; once bound, a zero
	 * handle is an error.
	 * <p>
	 * The handles live in this instance, so bind a client from {@link #create()}:
	 * every program in the JVM needs a binding of its own.
	 * @param inst Instructions table
	 * @param data Data table
	 * @param comments Comments table
	 * @param proto Prototypes table
	 * @param context ContextTable
	 * @throws IOException if a table is native but its backend cannot be opened
	 * @throws IllegalStateException if any table is not native
	 */
	public void bind(Table inst, Table data, Table comments, Table proto, Table context)
			throws IOException {
		long[] handles = {
			inst.nativeProjectionHandle(), data.nativeProjectionHandle(),
			comments.nativeProjectionHandle(), proto.nativeProjectionHandle(),
			context.nativeProjectionHandle()
		};
		for (int i = 0; i < handles.length; i++) {
			if (handles[i] == 0) {
				throw new IllegalStateException("code table is not native: " + TABLE_NAMES[i]);
			}
		}
		instTable = handles[0];
		dataTable = handles[1];
		commentTable = handles[2];
		protoTable = handles[3];
		contextTable = handles[4];
		bound = true;
	}

	private long table(long handle, int index) throws ClosedException {
		if (!bound) {
			throw new IllegalStateException("code view is not bound");
		}
		if (handle == 0) {
			throw new ClosedException("native code table " + TABLE_NAMES[index]);
		}
		return handle;
	}

	/* ==================== point reads ==================== */

	public Inst instGet(long key) throws IOException {
		long table = table(instTable, 0);
		try {
			MemorySegment out = scratch().instOut;
			int rc = (int) lib.instGetH.invokeExact(table, key, out);
			check(rc, "gn_code_inst_get");
			return readInst(out, 0, key);
		}
		catch (IOException e) {
			throw e;
		}
		catch (RuntimeException e) {
			throw e;
		}
		catch (Throwable t) {
			throw new IllegalStateException("gn_code_inst_get: native invocation failed: " + t, t);
		}
	}

	public Inst instBoundary(long minKey, long maxKey, long startKey, boolean inclusive,
			boolean forward) throws IOException {
		long table = table(instTable, 0);
		try {
			MemorySegment out = scratch().instOut;
			int rc = (int) lib.instBoundaryH.invokeExact(table, minKey, maxKey, startKey,
				(byte) (inclusive ? 1 : 0), (byte) (forward ? 0 : 1), out);
			check(rc, "gn_code_inst_boundary");
			return readInst(out, 0, startKey);
		}
		catch (IOException e) {
			throw e;
		}
		catch (RuntimeException e) {
			throw e;
		}
		catch (Throwable t) {
			throw new IllegalStateException("gn_code_inst_boundary: native invocation failed: " +
				t, t);
		}
	}

	public DataRow dataGet(long key) throws IOException {
		long table = table(dataTable, 1);
		try {
			MemorySegment out = scratch().dataOut;
			int rc = (int) lib.dataGetH.invokeExact(table, key, out);
			check(rc, "gn_code_data_get");
			return readData(out, 0, key);
		}
		catch (IOException e) {
			throw e;
		}
		catch (RuntimeException e) {
			throw e;
		}
		catch (Throwable t) {
			throw new IllegalStateException("gn_code_data_get: native invocation failed: " + t, t);
		}
	}

	public DataRow dataBoundary(long minKey, long maxKey, long startKey, boolean inclusive,
			boolean forward) throws IOException {
		long table = table(dataTable, 1);
		try {
			MemorySegment out = scratch().dataOut;
			int rc = (int) lib.dataBoundaryH.invokeExact(table, minKey, maxKey, startKey,
				(byte) (inclusive ? 1 : 0), (byte) (forward ? 0 : 1), out);
			check(rc, "gn_code_data_boundary");
			return readData(out, 0, startKey);
		}
		catch (IOException e) {
			throw e;
		}
		catch (RuntimeException e) {
			throw e;
		}
		catch (Throwable t) {
			throw new IllegalStateException("gn_code_data_boundary: native invocation failed: " +
				t, t);
		}
	}

	public Comment commentGet(long key) throws IOException {
		long table = table(commentTable, 2);
		try {
			Scratch s = scratch();
			int capacity = INITIAL_BUFFER;
			MemorySegment bytes = s.blobAtLeast(capacity);
			while (true) {
				int rc = (int) lib.commentGetH.invokeExact(table, key, s.commentOut, bytes,
					capacity, s.used, s.required);
				if (rc == GN_E_BUFFER_TOO_SMALL) {
					capacity = nextCapacity(capacity, s.required.get(ValueLayout.JAVA_INT, 0),
						"gn_code_comment_get");
					bytes = s.blobAtLeast(capacity);
					continue;
				}
				check(rc, "gn_code_comment_get");
				break;
			}
			return readComment(s.commentOut, 0, bytes, s.used.get(ValueLayout.JAVA_INT, 0));
		}
		catch (IOException e) {
			throw e;
		}
		catch (RuntimeException e) {
			throw e;
		}
		catch (Throwable t) {
			throw new IllegalStateException("gn_code_comment_get: native invocation failed: " +
				t, t);
		}
	}

	public Proto protoGet(long key) throws IOException {
		long table = table(protoTable, 3);
		try {
			Scratch s = scratch();
			int capacity = INITIAL_BUFFER;
			MemorySegment bytes = s.blobAtLeast(capacity);
			while (true) {
				int rc = (int) lib.protoGetH.invokeExact(table, key, s.protoOut, bytes,
					capacity, s.used, s.required);
				if (rc == GN_E_BUFFER_TOO_SMALL) {
					capacity = nextCapacity(capacity, s.required.get(ValueLayout.JAVA_INT, 0),
						"gn_code_proto_get");
					bytes = s.blobAtLeast(capacity);
					continue;
				}
				check(rc, "gn_code_proto_get");
				break;
			}
			return readProto(s.protoOut, 0, bytes, s.used.get(ValueLayout.JAVA_INT, 0));
		}
		catch (IOException e) {
			throw e;
		}
		catch (RuntimeException e) {
			throw e;
		}
		catch (Throwable t) {
			throw new IllegalStateException("gn_code_proto_get: native invocation failed: " +
				t, t);
		}
	}

	public Context contextGet(long key) throws IOException {
		long table = table(contextTable, 4);
		try {
			Scratch s = scratch();
			int capacity = INITIAL_BUFFER;
			MemorySegment bytes = s.blobAtLeast(capacity);
			while (true) {
				int rc = (int) lib.contextGetH.invokeExact(table, key, s.contextOut, bytes,
					capacity, s.used, s.required);
				if (rc == GN_E_BUFFER_TOO_SMALL) {
					capacity = nextCapacity(capacity, s.required.get(ValueLayout.JAVA_INT, 0),
						"gn_code_context_get");
					bytes = s.blobAtLeast(capacity);
					continue;
				}
				check(rc, "gn_code_context_get");
				break;
			}
			return readContext(s.contextOut, 0, bytes, s.used.get(ValueLayout.JAVA_INT, 0));
		}
		catch (IOException e) {
			throw e;
		}
		catch (RuntimeException e) {
			throw e;
		}
		catch (Throwable t) {
			throw new IllegalStateException("gn_code_context_get: native invocation failed: " +
				t, t);
		}
	}

	/* ==================== cursors ==================== */

	public InstCursor instIter(long[] ranges) throws IOException {
		return new InstCursor(openCursor(lib.instOpenH, table(instTable, 0), ranges));
	}

	public DataCursor dataIter(long[] ranges) throws IOException {
		return new DataCursor(openCursor(lib.dataOpenH, table(dataTable, 1), ranges));
	}

	public CommentCursor commentIter(long[] ranges) throws IOException {
		return new CommentCursor(openCursor(lib.commentOpenH, table(commentTable, 2), ranges));
	}

	public ProtoCursor protoIter(long[] ranges) throws IOException {
		return new ProtoCursor(openCursor(lib.protoOpenH, table(protoTable, 3), ranges));
	}

	public ContextCursor contextIter(long[] ranges) throws IOException {
		return new ContextCursor(openCursor(lib.contextOpenH, table(contextTable, 4), ranges));
	}

	private long openCursor(MethodHandle handle, long table, long[] ranges) throws IOException {
		if (ranges == null || ranges.length % 2 != 0) {
			throw new IllegalArgumentException("ranges must be [min0,max0, min1,max1, ...]");
		}
		try {
			Scratch s = scratch();
			MemorySegment pairs;
			if (ranges.length == 0) {
				pairs = MemorySegment.NULL;
			}
			else {
				pairs = s.pairsAtLeast((long) ranges.length * ValueLayout.JAVA_LONG.byteSize());
				for (int i = 0; i < ranges.length; i++) {
					pairs.setAtIndex(ValueLayout.JAVA_LONG, i, ranges[i]);
				}
			}
			int rc = (int) handle.invokeExact(table, pairs, ranges.length / 2, s.outLong);
			check(rc, "gn_code_*_iter_open");
			return s.outLong.get(ValueLayout.JAVA_LONG, 0);
		}
		catch (IOException e) {
			throw e;
		}
		catch (RuntimeException e) {
			throw e;
		}
		catch (Throwable t) {
			throw new IllegalStateException("gn_code_*_iter_open: native invocation failed: " +
				t, t);
		}
	}

	private void closeCursor(MethodHandle handle, long cursor) {
		if (cursor == 0) {
			return;
		}
		try {
			int rc = (int) handle.invokeExact(cursor);
			if (rc != GN_OK && rc != GN_E_BAD_HANDLE && rc != GN_E_CLOSED) {
				Msg.debug(NativeCodeView.class, "gn_code_*_iter_close failed: " + rc);
			}
		}
		catch (Throwable t) {
			Msg.debug(NativeCodeView.class, "gn_code_*_iter_close failed: " + t);
		}
	}

	/** Merge row kind: an instruction record start. */
	public static final int UNIT_INST = 0;
	/** Merge row kind: a defined-data record start. */
	public static final int UNIT_DATA = 1;
	/** Merge row kind: an initialized-projection segment start. */
	public static final int UNIT_MEMORY = 2;
	/** Merge resume sentinel: no row emitted yet on this scan. */
	public static final int UNIT_RESUME_START = 255;

	/** Size of one {@code GnCodeUnitRow} (DA126): key, ref, kind, flags, pad. */
	static final int UNIT_ROW_BYTES = 24;

	/**
	 * One merged start row of the code-unit sequence (DA126): the unit's
	 * start key, its stream kind, and the stream payload -- {@code protoId}
	 * for instructions (with {@code flags}), {@code datatypeId} for data,
	 * packed permissions for memory segments. Lengths are deliberately not
	 * carried: they come from the Java objects built from these rows.
	 */
	public record UnitRow(long key, long refId, int kind, int flags) {
	}

	/** One page of {@link #unitMergePage}: rows plus the resume position. */
	public record MergePage(java.util.List<UnitRow> rows, boolean hasMore, long nextKey,
			int nextRank) {
	}

	/**
	 * One stateless page of the merged code-unit start sequence over the
	 * bound Instructions/Data tables and the initialized projection of
	 * {@code bm} (0 = no memory stream), clipped to {@code [lo, hi]} and
	 * resuming strictly after {@code (resumeKey, resumeRank)}
	 * ({@link #UNIT_RESUME_START} starts a scan). {@code expectedGen} pins
	 * the projection snapshot ({@code -1L} passes {@code u64::MAX} on the
	 * wire and skips the check; any other value must equal the kernel's
	 * generation counter or the call refuses instead of serving a torn
	 * merge -- pass the {@code initializedGeneration} reading from
	 * {@code NativeMemoryView}).
	 * @param bm native buffer-manager handle for the projection, or 0
	 * @param lo inclusive lower key bound
	 * @param hi inclusive upper key bound
	 * @param resumeKey last emitted row's key (ignore when starting)
	 * @param resumeRank last emitted row's kind, or {@link #UNIT_RESUME_START}
	 * @param expectedGen projection generation the snapshot must still carry
	 * @param cap maximum rows to return
	 * @return the page; {@code hasMore} tells whether a resume call follows
	 */
	public MergePage unitMergePage(long bm, long lo, long hi, long resumeKey, int resumeRank,
			long expectedGen, int cap) throws IOException {
		if (cap <= 0) {
			throw new IllegalArgumentException("cap must be positive");
		}
		try (Arena arena = Arena.ofConfined()) {
			MemorySegment out = arena.allocate((long) cap * UNIT_ROW_BYTES, 8);
			MemorySegment count = arena.allocate(ValueLayout.JAVA_INT);
			MemorySegment hasMore = arena.allocate(ValueLayout.JAVA_BYTE);
			MemorySegment nextKey = arena.allocate(ValueLayout.JAVA_LONG);
			MemorySegment nextRank = arena.allocate(ValueLayout.JAVA_BYTE);
			int rc = (int) lib.unitMergeH.invokeExact(instTable, dataTable, bm, lo, hi,
				resumeKey, (byte) resumeRank, expectedGen, out, cap, count, hasMore,
				nextKey, nextRank);
			check(rc, "gn_code_unit_merge_page");
			int n = count.get(ValueLayout.JAVA_INT, 0);
			java.util.List<UnitRow> rows = new java.util.ArrayList<>(n);
			for (int i = 0; i < n; i++) {
				long at = (long) i * UNIT_ROW_BYTES;
				rows.add(new UnitRow(out.get(ValueLayout.JAVA_LONG_UNALIGNED, at),
					out.get(ValueLayout.JAVA_LONG_UNALIGNED, at + 8),
					out.get(ValueLayout.JAVA_BYTE, at + 16) & 0xFF,
					out.get(ValueLayout.JAVA_BYTE, at + 17) & 0xFF));
			}
			return new MergePage(rows, hasMore.get(ValueLayout.JAVA_BYTE, 0) != 0,
				nextKey.get(ValueLayout.JAVA_LONG, 0),
				nextRank.get(ValueLayout.JAVA_BYTE, 0) & 0xFF);
		}
		catch (IOException e) {
			throw e;
		}
		catch (RuntimeException e) {
			throw e;
		}
		catch (Throwable t) {
			throw new IllegalStateException(
				"gn_code_unit_merge_page: native invocation failed: " + t, t);
		}
	}

	public final class InstCursor implements AutoCloseable {
		private long cursor;
		private boolean more;

		private InstCursor(long cursor) {
			this.cursor = cursor;
		}

		public Inst[] next(int max) throws IOException {
			if (max <= 0) {
				throw new IllegalArgumentException("max must be positive");
			}
			if (cursor == 0) {
				return new Inst[0];
			}
			try {
				Scratch s = scratch();
				MemorySegment out = s.batchAtLeast(INST_LAYOUT.byteSize() * (long) max);
				MemorySegment count = s.count;
				MemorySegment hasMore = s.hasMore;
				count.set(ValueLayout.JAVA_INT, 0, max);
				int rc = (int) lib.instNextH.invokeExact(cursor, out, max, count, hasMore);
				if (rc == GN_E_BUFFER_TOO_SMALL) {
					throw new IOException("code projection buffer too small: gn_code_inst_iter_next");
				}
				check(rc, "gn_code_inst_iter_next");
				int n = count.get(ValueLayout.JAVA_INT, 0);
				more = hasMore.get(ValueLayout.JAVA_BYTE, 0) != 0;
				Inst[] result = new Inst[n];
				for (int i = 0; i < n; i++) {
					result[i] = readInst(out, (long) i * INST_LAYOUT.byteSize(), 0);
				}
				if (!more) {
					close();
				}
				return result;
			}
			catch (IOException e) {
				throw e;
			}
			catch (RuntimeException e) {
				throw e;
			}
			catch (Throwable t) {
				throw new IllegalStateException("gn_code_inst_iter_next: native invocation failed: " +
					t, t);
			}
		}

		public boolean hasMore() {
			return more;
		}

		@Override
		public void close() {
			long handle = cursor;
			cursor = 0;
			closeCursor(lib.instCloseH, handle);
		}
	}

	public final class DataCursor implements AutoCloseable {
		private long cursor;
		private boolean more;

		private DataCursor(long cursor) {
			this.cursor = cursor;
		}

		public DataRow[] next(int max) throws IOException {
			if (max <= 0) {
				throw new IllegalArgumentException("max must be positive");
			}
			if (cursor == 0) {
				return new DataRow[0];
			}
			try {
				Scratch s = scratch();
				MemorySegment out = s.batchAtLeast(DATA_LAYOUT.byteSize() * (long) max);
				MemorySegment count = s.count;
				MemorySegment hasMore = s.hasMore;
				count.set(ValueLayout.JAVA_INT, 0, max);
				int rc = (int) lib.dataNextH.invokeExact(cursor, out, max, count, hasMore);
				if (rc == GN_E_BUFFER_TOO_SMALL) {
					throw new IOException("code projection buffer too small: gn_code_data_iter_next");
				}
				check(rc, "gn_code_data_iter_next");
				int n = count.get(ValueLayout.JAVA_INT, 0);
				more = hasMore.get(ValueLayout.JAVA_BYTE, 0) != 0;
				DataRow[] result = new DataRow[n];
				for (int i = 0; i < n; i++) {
					result[i] = readData(out, (long) i * DATA_LAYOUT.byteSize(), 0);
				}
				if (!more) {
					close();
				}
				return result;
			}
			catch (IOException e) {
				throw e;
			}
			catch (RuntimeException e) {
				throw e;
			}
			catch (Throwable t) {
				throw new IllegalStateException("gn_code_data_iter_next: native invocation failed: " +
					t, t);
			}
		}

		public boolean hasMore() {
			return more;
		}

		@Override
		public void close() {
			long handle = cursor;
			cursor = 0;
			closeCursor(lib.dataCloseH, handle);
		}
	}

	public final class CommentCursor implements AutoCloseable {
		private long cursor;
		private boolean more;

		private CommentCursor(long cursor) {
			this.cursor = cursor;
		}

		public Comment[] next(int max) throws IOException {
			List<Comment> rows = nextRows(max);
			return rows.toArray(new Comment[0]);
		}

		public boolean hasMore() {
			return more;
		}

		private List<Comment> nextRows(int max) throws IOException {
			if (max <= 0) {
				throw new IllegalArgumentException("max must be positive");
			}
			List<Comment> rows = new ArrayList<>(Math.min(max, 16));
			if (cursor == 0) {
				return rows;
			}
			try {
				Scratch s = scratch();
				MemorySegment out = s.commentOut;
				MemorySegment used = s.used;
				MemorySegment required = s.required;
				MemorySegment count = s.count;
				MemorySegment hasMore = s.hasMore;
				int capacity = INITIAL_BUFFER;
				MemorySegment bytes = s.blobAtLeast(capacity);
				while (rows.size() < max && cursor != 0) {
					int rc;
					while (true) {
						count.set(ValueLayout.JAVA_INT, 0, 1);
						rc = (int) lib.commentNextH.invokeExact(cursor, out, 1, bytes, capacity,
							count, used, required, hasMore);
						if (rc == GN_E_BUFFER_TOO_SMALL) {
							capacity = nextCapacity(capacity,
								required.get(ValueLayout.JAVA_INT, 0),
								"gn_code_comment_iter_next");
							bytes = s.blobAtLeast(capacity);
							continue;
						}
						break;
					}
					check(rc, "gn_code_comment_iter_next");
					more = hasMore.get(ValueLayout.JAVA_BYTE, 0) != 0;
					if (count.get(ValueLayout.JAVA_INT, 0) == 0) {
						close();
						break;
					}
					rows.add(readComment(out, 0, bytes, used.get(ValueLayout.JAVA_INT, 0)));
					if (!more) {
						close();
						break;
					}
				}
				return rows;
			}
			catch (IOException e) {
				throw e;
			}
			catch (RuntimeException e) {
				throw e;
			}
			catch (Throwable t) {
				throw new IllegalStateException(
					"gn_code_comment_iter_next: native invocation failed: " + t, t);
			}
		}

		@Override
		public void close() {
			long handle = cursor;
			cursor = 0;
			closeCursor(lib.commentCloseH, handle);
		}
	}

	public final class ProtoCursor implements AutoCloseable {
		private long cursor;
		private boolean more;

		private ProtoCursor(long cursor) {
			this.cursor = cursor;
		}

		public Proto[] next(int max) throws IOException {
			if (max <= 0) {
				throw new IllegalArgumentException("max must be positive");
			}
			List<Proto> rows = new ArrayList<>(Math.min(max, 16));
			if (cursor == 0) {
				return rows.toArray(new Proto[0]);
			}
			try {
				Scratch s = scratch();
				MemorySegment out = s.protoOut;
				MemorySegment used = s.used;
				MemorySegment required = s.required;
				MemorySegment count = s.count;
				MemorySegment hasMore = s.hasMore;
				int capacity = INITIAL_BUFFER;
				MemorySegment bytes = s.blobAtLeast(capacity);
				while (rows.size() < max && cursor != 0) {
					int rc;
					while (true) {
						count.set(ValueLayout.JAVA_INT, 0, 1);
						rc = (int) lib.protoNextH.invokeExact(cursor, out, 1, bytes, capacity,
							count, used, required, hasMore);
						if (rc == GN_E_BUFFER_TOO_SMALL) {
							capacity = nextCapacity(capacity,
								required.get(ValueLayout.JAVA_INT, 0),
								"gn_code_proto_iter_next");
							bytes = s.blobAtLeast(capacity);
							continue;
						}
						break;
					}
					check(rc, "gn_code_proto_iter_next");
					more = hasMore.get(ValueLayout.JAVA_BYTE, 0) != 0;
					if (count.get(ValueLayout.JAVA_INT, 0) == 0) {
						close();
						break;
					}
					rows.add(readProto(out, 0, bytes, used.get(ValueLayout.JAVA_INT, 0)));
					if (!more) {
						close();
						break;
					}
				}
				return rows.toArray(new Proto[0]);
			}
			catch (IOException e) {
				throw e;
			}
			catch (RuntimeException e) {
				throw e;
			}
			catch (Throwable t) {
				throw new IllegalStateException(
					"gn_code_proto_iter_next: native invocation failed: " + t, t);
			}
		}

		public boolean hasMore() {
			return more;
		}

		@Override
		public void close() {
			long handle = cursor;
			cursor = 0;
			closeCursor(lib.protoCloseH, handle);
		}
	}

	public final class ContextCursor implements AutoCloseable {
		private long cursor;
		private boolean more;

		private ContextCursor(long cursor) {
			this.cursor = cursor;
		}

		public Context[] next(int max) throws IOException {
			if (max <= 0) {
				throw new IllegalArgumentException("max must be positive");
			}
			List<Context> rows = new ArrayList<>(Math.min(max, 16));
			if (cursor == 0) {
				return rows.toArray(new Context[0]);
			}
			try {
				Scratch s = scratch();
				MemorySegment out = s.contextOut;
				MemorySegment used = s.used;
				MemorySegment required = s.required;
				MemorySegment count = s.count;
				MemorySegment hasMore = s.hasMore;
				int capacity = INITIAL_BUFFER;
				MemorySegment bytes = s.blobAtLeast(capacity);
				while (rows.size() < max && cursor != 0) {
					int rc;
					while (true) {
						count.set(ValueLayout.JAVA_INT, 0, 1);
						rc = (int) lib.contextNextH.invokeExact(cursor, out, 1, bytes, capacity,
							count, used, required, hasMore);
						if (rc == GN_E_BUFFER_TOO_SMALL) {
							capacity = nextCapacity(capacity,
								required.get(ValueLayout.JAVA_INT, 0),
								"gn_code_context_iter_next");
							bytes = s.blobAtLeast(capacity);
							continue;
						}
						break;
					}
					check(rc, "gn_code_context_iter_next");
					more = hasMore.get(ValueLayout.JAVA_BYTE, 0) != 0;
					if (count.get(ValueLayout.JAVA_INT, 0) == 0) {
						close();
						break;
					}
					rows.add(readContext(out, 0, bytes, used.get(ValueLayout.JAVA_INT, 0)));
					if (!more) {
						close();
						break;
					}
				}
				return rows.toArray(new Context[0]);
			}
			catch (IOException e) {
				throw e;
			}
			catch (RuntimeException e) {
				throw e;
			}
			catch (Throwable t) {
				throw new IllegalStateException(
					"gn_code_context_iter_next: native invocation failed: " + t, t);
			}
		}

		public boolean hasMore() {
			return more;
		}

		@Override
		public void close() {
			long handle = cursor;
			cursor = 0;
			closeCursor(lib.contextCloseH, handle);
		}
	}

	/* ==================== reusable native scratch ==================== */

	/**
	 * One thread's reusable downcall planes. The fixed out-parameters are allocated
	 * once; the three variable planes grow and never shrink, so a thread that served
	 * a large comment keeps that segment and pays nothing for smaller ones.
	 */
	private static final class Scratch {
		final Arena arena = Arena.ofConfined();
		final MemorySegment instOut = arena.allocate(INST_LAYOUT);
		final MemorySegment dataOut = arena.allocate(DATA_LAYOUT);
		final MemorySegment commentOut = arena.allocate(COMMENT_LAYOUT);
		final MemorySegment protoOut = arena.allocate(PROTO_LAYOUT);
		final MemorySegment contextOut = arena.allocate(CONTEXT_LAYOUT);
		final MemorySegment used = arena.allocate(ValueLayout.JAVA_INT);
		final MemorySegment required = arena.allocate(ValueLayout.JAVA_INT);
		final MemorySegment count = arena.allocate(ValueLayout.JAVA_INT);
		final MemorySegment hasMore = arena.allocate(ValueLayout.JAVA_BYTE);
		final MemorySegment outLong = arena.allocate(ValueLayout.JAVA_LONG);

		/** Variable-length record payloads (comment/proto/context blobs). */
		private MemorySegment blob;
		private long blobSize;
		/** Row batches for the instruction/data cursors. */
		private MemorySegment batch;
		private long batchSize;
		/** Cursor range pairs, two longs per range. */
		private MemorySegment pairs;
		private long pairsSize;

		MemorySegment blobAtLeast(int len) {
			if (blob == null || blobSize < len) {
				blob = arena.allocate(len);
				blobSize = len;
			}
			return blob;
		}

		MemorySegment batchAtLeast(long len) {
			if (batch == null || batchSize < len) {
				batch = arena.allocate(len);
				batchSize = len;
			}
			return batch;
		}

		MemorySegment pairsAtLeast(long len) {
			if (pairs == null || pairsSize < len) {
				pairs = arena.allocate(len);
				pairsSize = len;
			}
			return pairs;
		}
	}

	private Scratch scratch() {
		return scratch.get();
	}

	/* ==================== layout readers ==================== */

	private static Inst readInst(MemorySegment out, long base, long fallbackKey) {
		long key = out.get(ValueLayout.JAVA_LONG, base + INST_KEY);
		int proto = out.get(ValueLayout.JAVA_INT, base + INST_PROTO);
		byte flags = out.get(ValueLayout.JAVA_BYTE, base + INST_FLAGS);
		boolean found = out.get(ValueLayout.JAVA_BYTE, base + INST_FOUND) != 0;
		return new Inst(found || key != 0 ? key : fallbackKey, proto, flags, found);
	}

	private static DataRow readData(MemorySegment out, long base, long fallbackKey) {
		long key = out.get(ValueLayout.JAVA_LONG, base + DATA_KEY);
		long type = out.get(ValueLayout.JAVA_LONG, base + DATA_TYPE);
		boolean found = out.get(ValueLayout.JAVA_BYTE, base + DATA_FOUND) != 0;
		return new DataRow(found || key != 0 ? key : fallbackKey, type, found);
	}

	private static Comment readComment(MemorySegment out, long base, MemorySegment bytes,
			int used) {
		long key = out.get(ValueLayout.JAVA_LONG, base + COMMENT_KEY);
		boolean found = out.get(ValueLayout.JAVA_INT, base + COMMENT_FOUND) != 0;
		if (!found) {
			return new Comment(key, false, null, null, null, null, null);
		}
		return new Comment(key, true,
			blob(out, base, bytes, used, COMMENT_EOL_OFF, COMMENT_EOL_LEN),
			blob(out, base, bytes, used, COMMENT_PRE_OFF, COMMENT_PRE_LEN),
			blob(out, base, bytes, used, COMMENT_POST_OFF, COMMENT_POST_LEN),
			blob(out, base, bytes, used, COMMENT_PLATE_OFF, COMMENT_PLATE_LEN),
			blob(out, base, bytes, used, COMMENT_REPEAT_OFF, COMMENT_REPEAT_LEN));
	}

	private static Proto readProto(MemorySegment out, long base, MemorySegment bytes, int used) {
		long protoId = out.get(ValueLayout.JAVA_LONG, base + PROTO_ID);
		long address = out.get(ValueLayout.JAVA_LONG, base + PROTO_ADDRESS);
		boolean found = out.get(ValueLayout.JAVA_BYTE, base + PROTO_FOUND) != 0;
		byte[] payload = found
				? blob(out, base, bytes, used, PROTO_BYTES_OFF, PROTO_BYTES_LEN)
				: null;
		return new Proto(protoId, address, payload,
			out.get(ValueLayout.JAVA_BYTE, base + PROTO_DELAY) != 0, found);
	}

	private static Context readContext(MemorySegment out, long base, MemorySegment bytes,
			int used) {
		long key = out.get(ValueLayout.JAVA_LONG, base + CONTEXT_KEY);
		boolean found = out.get(ValueLayout.JAVA_INT, base + CONTEXT_FOUND) != 0;
		byte[] text = found ? blob(out, base, bytes, used, CONTEXT_OFF, CONTEXT_LEN) : null;
		return new Context(key, text, found);
	}

	private static byte[] blob(MemorySegment out, long base, MemorySegment bytes, int used,
			long offsetField, long lengthField) {
		int off = out.get(ValueLayout.JAVA_INT, base + offsetField);
		int len = out.get(ValueLayout.JAVA_INT, base + lengthField);
		if (len == -1) {
			return null;
		}
		// Compare without off + len, which can wrap a negative int and bypass
		// the bound check: off is tested first, then the remaining span.
		if (off < 0 || off > used || len < 0 || len > used - off) {
			throw new IllegalStateException(
				"code projection blob outside the written buffer: off=" + off + " len=" + len +
					" used=" + used);
		}
		return bytes.asSlice(off, len).toArray(ValueLayout.JAVA_BYTE);
	}

	private static int nextCapacity(int current, int required, String export)
			throws IOException {
		if (required <= current) {
			throw new IOException(export + ": buffer-too-small without growth (required " +
				required + ", capacity " + current + ")");
		}
		if (required > MAX_BUFFER) {
			throw new IOException("Native code record exceeds buffer limit: " + export +
				" requires " + required + " bytes, limit " + MAX_BUFFER);
		}
		return required;
	}

	/* ==================== error mapping ==================== */

	void check(int rc, String export) throws IOException {
		if (rc == GN_OK) {
			++downcalls; // a failed downcall is not a completed one
			return;
		}
		String detail = lib.lastError();
		String text = export + (detail.isEmpty() ? "" : ": " + detail);
		/*
		 * Deliberate two-facade difference: code-view ILLEGAL_STATE is a broken
		 * invariant (AssertException), while the table facade maps it to
		 * IllegalStateException; callers depend on that distinction.
		 */
		switch (rc) {
			case GN_E_ILLEGAL_ARG:
				throw new IllegalArgumentException(text);
			case GN_E_ILLEGAL_STATE:
				throw new AssertException(text);
			case GN_E_STALE_SNAPSHOT:
				throw new IllegalStateException(text + " (native status " + rc + ")");
			case GN_E_BUFFER_TOO_SMALL:
				throw new IOException("code projection buffer too small: " + text);
			case GN_E_CLOSED:
			case GN_E_BAD_HANDLE:
				throw new ClosedException("native code table");
			default:
				throw new IOException(text + " (native status " + rc + ")");
		}
	}

	/* ==================== records ==================== */

	public record Inst(long key, int protoId, byte flags, boolean found) {
	}

	public record DataRow(long key, long datatypeId, boolean found) {
	}

	public record Comment(long key, boolean found, byte[] eol, byte[] pre, byte[] post,
			byte[] plate, byte[] repeatable) {
	}

	public record Proto(long protoId, long address, byte[] bytes, boolean inDelaySlot,
			boolean found) {
	}

	public record Context(long key, byte[] context, boolean found) {
	}

	/* ==================== loader ==================== */

	private static final class Loader {
		final Arena arena;
		final NativeCodeView client;
		final MethodHandle instGetH;
		final MethodHandle instBoundaryH;
		final MethodHandle dataGetH;
		final MethodHandle dataBoundaryH;
		final MethodHandle commentGetH;
		final MethodHandle protoGetH;
		final MethodHandle contextGetH;
		final MethodHandle instOpenH;
		final MethodHandle dataOpenH;
		final MethodHandle commentOpenH;
		final MethodHandle protoOpenH;
		final MethodHandle contextOpenH;
		final MethodHandle instCloseH;
		final MethodHandle dataCloseH;
		final MethodHandle commentCloseH;
		final MethodHandle protoCloseH;
		final MethodHandle contextCloseH;
		final MethodHandle instNextH;
		final MethodHandle dataNextH;
		final MethodHandle commentNextH;
		final MethodHandle protoNextH;
		final MethodHandle contextNextH;
		final MethodHandle unitMergeH;
		final MethodHandle lastErrorH;

		Loader(Arena arena, SymbolLookup symbols) {
			this.arena = arena;
			this.instGetH = bind(symbols, "gn_code_inst_get",
				FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
					ValueLayout.JAVA_LONG, ValueLayout.ADDRESS));
			this.instBoundaryH = bind(symbols, "gn_code_inst_boundary",
				FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
					ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG,
					ValueLayout.JAVA_BYTE, ValueLayout.JAVA_BYTE, ValueLayout.ADDRESS));
			this.dataGetH = bind(symbols, "gn_code_data_get",
				FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
					ValueLayout.JAVA_LONG, ValueLayout.ADDRESS));
			this.dataBoundaryH = bind(symbols, "gn_code_data_boundary",
				FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
					ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG,
					ValueLayout.JAVA_BYTE, ValueLayout.JAVA_BYTE, ValueLayout.ADDRESS));
			this.commentGetH = bind(symbols, "gn_code_comment_get",
				FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
					ValueLayout.JAVA_LONG, ValueLayout.ADDRESS, ValueLayout.ADDRESS,
					ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.ADDRESS));
			this.protoGetH = bind(symbols, "gn_code_proto_get",
				FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
					ValueLayout.JAVA_LONG, ValueLayout.ADDRESS, ValueLayout.ADDRESS,
					ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.ADDRESS));
			this.contextGetH = bind(symbols, "gn_code_context_get",
				FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
					ValueLayout.JAVA_LONG, ValueLayout.ADDRESS, ValueLayout.ADDRESS,
					ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.ADDRESS));
			this.instOpenH = bindOpen(symbols, "gn_code_inst_iter_open");
			this.dataOpenH = bindOpen(symbols, "gn_code_data_iter_open");
			this.commentOpenH = bindOpen(symbols, "gn_code_comment_iter_open");
			this.protoOpenH = bindOpen(symbols, "gn_code_proto_iter_open");
			this.contextOpenH = bindOpen(symbols, "gn_code_context_iter_open");
			this.instCloseH = bindClose(symbols, "gn_code_inst_iter_close");
			this.dataCloseH = bindClose(symbols, "gn_code_data_iter_close");
			this.commentCloseH = bindClose(symbols, "gn_code_comment_iter_close");
			this.protoCloseH = bindClose(symbols, "gn_code_proto_iter_close");
			this.contextCloseH = bindClose(symbols, "gn_code_context_iter_close");
			this.instNextH = bindNextFixed(symbols, "gn_code_inst_iter_next");
			this.dataNextH = bindNextFixed(symbols, "gn_code_data_iter_next");
			this.commentNextH = bindNextVariable(symbols, "gn_code_comment_iter_next");
			this.protoNextH = bindNextVariable(symbols, "gn_code_proto_iter_next");
			this.contextNextH = bindNextVariable(symbols, "gn_code_context_iter_next");
			this.unitMergeH = bind(symbols, "gn_code_unit_merge_page",
				FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
					ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG,
					ValueLayout.JAVA_LONG, ValueLayout.JAVA_LONG, ValueLayout.JAVA_BYTE,
					ValueLayout.JAVA_LONG, ValueLayout.ADDRESS, ValueLayout.JAVA_INT,
					ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.ADDRESS,
					ValueLayout.ADDRESS));
			this.lastErrorH = bind(symbols, "gn_last_error",
				FunctionDescriptor.of(ValueLayout.ADDRESS));
			this.client = new NativeCodeView(this);
		}

		private static MethodHandle bindOpen(SymbolLookup symbols, String name) {
			return bind(symbols, name, FunctionDescriptor.of(ValueLayout.JAVA_INT,
				ValueLayout.JAVA_LONG, ValueLayout.ADDRESS, ValueLayout.JAVA_INT,
				ValueLayout.ADDRESS));
		}

		private static MethodHandle bindClose(SymbolLookup symbols, String name) {
			return bind(symbols, name,
				FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG));
		}

		private static MethodHandle bindNextFixed(SymbolLookup symbols, String name) {
			return bind(symbols, name, FunctionDescriptor.of(ValueLayout.JAVA_INT,
				ValueLayout.JAVA_LONG, ValueLayout.ADDRESS, ValueLayout.JAVA_INT,
				ValueLayout.ADDRESS, ValueLayout.ADDRESS));
		}

		private static MethodHandle bindNextVariable(SymbolLookup symbols, String name) {
			return bind(symbols, name, FunctionDescriptor.of(ValueLayout.JAVA_INT,
				ValueLayout.JAVA_LONG, ValueLayout.ADDRESS, ValueLayout.JAVA_INT,
				ValueLayout.ADDRESS, ValueLayout.JAVA_INT, ValueLayout.ADDRESS,
				ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.ADDRESS));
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
}

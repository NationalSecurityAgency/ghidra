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
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Properties;

import ghidra.framework.Application;
import ghidra.util.Msg;

/**
 * FFM (java.lang.foreign) client for the {@code gn_chained_*} kernel ABI, used by
 * {@link ChainedBuffer} when its {@code BufferMgr} is backed by the native kernel.
 * <p>
 * This class only forwards; every byte-level decision (node layout, XOR mask, index
 * chaining, lazy data-node allocation) is made by the kernel, which must reproduce the
 * Java implementation exactly. The handle is a {@code gn_handle} owned by the manager,
 * so the client is bound to the lifetime of the manager and never creates one.
 * <p>
 * A chained handle caches the node-id tables of its chain. Anything which frees or
 * reassigns buffer ids (undo, redo, recovery import, an external
 * {@code gn_bmgr_delete_buffer} of a node) invalidates that cache: the next call fails
 * with {@code GN_E_ILLEGAL_STATE} and the message {@value #EXPIRED_PREFIX}. This client
 * honours that contract by re-opening the chain once and retrying the call once, which
 * re-reads the id tables from the pages; only a second failure is reported to the caller.
 * <p>
 * The binding is loaded once per process, without a switch of its own: the gate is the
 * caller's {@code BufferMgr.getNativeHandle()}, which is non-zero only when the buffer
 * manager itself runs on the kernel. With the native manager disabled this class is
 * never touched, so the Java implementation of {@link ChainedBuffer} is bit-identical.
 */
final class NativeChainedBackend {

	private static final String DLL_NAME = "ghidra_native.dll";
	/** Shared with the buffer-manager and table features; never a new switch. */
	private static final String DLL_PROP_SHARED = "ghidra.db.nativeBufferMgr.dll";
	private static final String DLL_PROP_LEGACY = "ghidra.db.native.buffers.dll";
	private static final String BUILD_ID_RESOURCE = "/ghidra_native_build.properties";
	private static final String BUILD_ID_KEY = "ghidra.native.kernel.sha256";
	private static final int EXPECTED_MAJOR = 1;
	private static final int MAX_TEXT_BYTES = 4096;

	private static final int GN_OK = 0;

	/** Fields of {@code gn_chained_shape}: size, dataSpace, dataBaseOffset and three counts. */
	static final int SHAPE_FIELDS = 6;

	/**
	 * Successful kernel opens per chain, see {@link #openCalls(long, int)}. Diagnostics only:
	 * no production code reads it. Keyed per chain because the tests of one process may run
	 * concurrently.
	 */
	private static final java.util.concurrent.ConcurrentHashMap<Long, java.util.concurrent.atomic.AtomicInteger> OPEN_CALLS =
		new java.util.concurrent.ConcurrentHashMap<>();

	/** Key of {@link #OPEN_CALLS} for one chain. */
	private static long openKey(long manager, int id) {
		return (manager << 32) ^ (id & 0xffffffffL);
	}

	/** Kernel text prefix of an expired (undo/redo/recovery/external delete) handle. */
	private static final String EXPIRED_PREFIX = "Chained buffer handle expired";
	/**
	 * The kernel's answer for an id it no longer holds. It means the same thing as expiry
	 * from the caller's side - the cached tables are not usable - so it takes the same
	 * re-open and retry, which then fails honestly when the chain really is gone.
	 */
	private static final String NOT_OPEN_PREFIX = "Chained buffer not open";

	private static volatile NativeChainedBackend instance;
	private static boolean loadAttempted;

	private final String dllPath;
	private final int abi;
	private final MethodHandle chainedCreate;
	private final MethodHandle chainedOpen;
	private final MethodHandle chainedClose;
	private final MethodHandle chainedDelete;
	private final MethodHandle chainedGet;
	private final MethodHandle chainedPut;
	private final MethodHandle chainedGetByte;
	private final MethodHandle chainedPutByte;
	private final MethodHandle chainedSetSize;
	private final MethodHandle chainedSplit;
	private final MethodHandle chainedAppend;
	private final MethodHandle chainedShape;
	private final MethodHandle chainedTables;
	private final MethodHandle lastErrorH;
	private final ThreadLocal<Scratch> scratch = ThreadLocal.withInitial(Scratch::new);

	private NativeChainedBackend(String dllPath, int abi, SymbolLookup symbols)
			throws IllegalStateException {
		this.dllPath = dllPath;
		this.abi = abi;
		this.chainedCreate = bind(symbols, "gn_chained_create", FunctionDescriptor.of(
			ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG, ValueLayout.JAVA_INT,
			ValueLayout.ADDRESS));
		this.chainedOpen = bind(symbols, "gn_chained_open", FunctionDescriptor.of(
			ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG, ValueLayout.JAVA_INT));
		this.chainedClose = bind(symbols, "gn_chained_close", FunctionDescriptor.of(
			ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG, ValueLayout.JAVA_INT));
		this.chainedDelete = bind(symbols, "gn_chained_delete", FunctionDescriptor.of(
			ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG, ValueLayout.JAVA_INT));
		this.chainedSetSize = bind(symbols, "gn_chained_set_size",
			FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
				ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_INT));
		this.chainedSplit = bind(symbols, "gn_chained_split",
			FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
				ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.ADDRESS));
		this.chainedAppend = bind(symbols, "gn_chained_append",
			FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
				ValueLayout.JAVA_INT, ValueLayout.JAVA_INT));
		this.chainedShape = bind(symbols, "gn_chained_shape",
			FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
				ValueLayout.JAVA_INT, ValueLayout.ADDRESS));
		this.chainedTables = bind(symbols, "gn_chained_tables",
			FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
				ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_INT,
				ValueLayout.ADDRESS));
		this.chainedGet = bind(symbols, "gn_chained_get",
			FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
				ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.ADDRESS,
				ValueLayout.JAVA_INT));
		this.chainedPut = bind(symbols, "gn_chained_put",
			FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
				ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.ADDRESS,
				ValueLayout.JAVA_INT));
		this.chainedGetByte = bind(symbols, "gn_chained_get_byte",
			FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
				ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.ADDRESS));
		this.chainedPutByte = bind(symbols, "gn_chained_put_byte",
			FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
				ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_BYTE));
		this.lastErrorH = bind(symbols, "gn_last_error",
			FunctionDescriptor.of(ValueLayout.ADDRESS));
	}

	/* ==================== loading ==================== */

	/**
	 * Returns the process-wide client, or null when the kernel DLL is unavailable.
	 * Callers must only ask for it once they hold a non-zero manager handle.
	 * @return the client, or null
	 */
	static NativeChainedBackend getInstance() {
		if (!loadAttempted) {
			synchronized (NativeChainedBackend.class) {
				if (!loadAttempted) {
					instance = load();
					loadAttempted = true;
				}
			}
		}
		return instance;
	}

	private static NativeChainedBackend load() {
		Arena arena = null;
		try {
			File dll = locateDll();
			if (dll == null || !verifyBuildId(dll)) {
				Msg.debug(NativeChainedBackend.class,
					"L1 native chained buffer: no usable DLL, staying on the Java path");
				return null;
			}
			arena = Arena.ofShared();
			SymbolLookup symbols = SymbolLookup.libraryLookup(dll.toPath(), arena);
			MethodHandle abiH = bind(symbols, "gn_abi_version",
				FunctionDescriptor.of(ValueLayout.JAVA_INT));
			int abi = (int) abiH.invokeExact();
			if ((abi >>> 16) != EXPECTED_MAJOR) {
				Msg.debug(NativeChainedBackend.class, "L1 native chained buffer: ABI 0x" +
					Integer.toHexString(abi) + " has the wrong major version in " + dll);
				arena.close();
				return null;
			}
			NativeChainedBackend client =
				new NativeChainedBackend(dll.getAbsolutePath(), abi, symbols);
			Msg.info(NativeChainedBackend.class, "L1 native chained buffer ACTIVE dll=" +
				dll.getAbsolutePath() + " abi=0x" + Integer.toHexString(abi));
			return client;
		}
		catch (Throwable t) {
			Msg.debug(NativeChainedBackend.class, "L1 native chained buffer load failed: " + t);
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
	 * DLL resolution, same chain as {@link db.buffers.NativeBufferMgrBackend} and
	 * {@link NativeTableStorage}: {@link Application#getOSFile} then the shared,
	 * pre-existing property overrides then a copy already mapped into the process.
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
		for (String prop : new String[] { DLL_PROP_SHARED, DLL_PROP_LEGACY }) {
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
		return actual != null && expected.equalsIgnoreCase(actual);
	}

	private static String readExpectedBuildId() {
		try (InputStream in = NativeChainedBackend.class.getResourceAsStream(BUILD_ID_RESOURCE)) {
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
			try (InputStream in = new FileInputStream(file)) {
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

	/* ==================== diagnostics ==================== */

	String dllPath() {
		return dllPath;
	}

	int abiVersion() {
		return abi;
	}

	/** Thread-local kernel message; empty when the kernel recorded nothing. */
	String lastError() {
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

	/* ==================== chained operations ==================== */

	/**
	 * Create a chain of {@code size} bytes and register this client's first owner.
	 * @param manager native manager handle
	 * @param size chain length in bytes (must be positive)
	 * @return first node buffer id
	 * @throws IOException if the kernel rejects the request
	 */
	int create(long manager, int size) throws IOException {
		Scratch s = scratch();
		int status = callCreate(manager, size, s.outInt);
		check(status, "gn_chained_create");
		return s.outInt.get(ValueLayout.JAVA_INT, 0);
	}

	/**
	 * Register one owner of an existing chain (re-entrant; several objects may share
	 * one first-node id). Never reads a page when the chain is already open.
	 * @param manager native manager handle
	 * @param id first node buffer id
	 * @throws IOException if the chain cannot be opened
	 */
	void open(long manager, int id) throws IOException {
		check(callOpen(manager, id), "gn_chained_open");
		OPEN_CALLS.computeIfAbsent(openKey(manager, id),
			key -> new java.util.concurrent.atomic.AtomicInteger()).incrementAndGet();
	}

	/**
	 * Number of successful kernel opens of one chain in this process.
	 * <p>
	 * Diagnostics only, never read by production code: it exists so a test can prove that an
	 * operation did not re-open the chain, which is what the removed
	 * {@code prepareStructuralChange()} used to do.
	 * @param manager native manager handle
	 * @param id first node buffer id
	 * @return the open count of that chain
	 */
	static int openCalls(long manager, int id) {
		java.util.concurrent.atomic.AtomicInteger count = OPEN_CALLS.get(openKey(manager, id));
		return count == null ? 0 : count.get();
	}

	/**
	 * Drop one owner. Failures are logged, never thrown: this is also the path taken by
	 * the {@link java.lang.ref.Cleaner} and by the last-resort paths of
	 * {@link ChainedBuffer#delete()}.
	 * @param manager native manager handle
	 * @param id first node buffer id
	 * @return true when the kernel accepted the release
	 */
	boolean close(long manager, int id) {
		if (id < 0 || manager == 0) {
			// Nothing the kernel could release: -1 is the "no chain" id and a manager handle of
			// 0 means the manager is already gone (its chains went with it).
			return false;
		}
		int status = callClose(manager, id);
		if (status != GN_OK) {
			Msg.debug(NativeChainedBackend.class, "gn_chained_close(" + id + ") failed: " +
				lastError());
			return false;
		}
		return true;
	}

	/**
	 * Delete every node of a chain through the manager, dropping any remaining owners.
	 * @param manager native manager handle
	 * @param id first node buffer id
	 * @throws IOException if the kernel could not delete the chain
	 */
	void delete(long manager, int id) throws IOException {
		int status = callDelete(manager, id);
		if (status != GN_OK && isExpired()) {
			// The kernel forgot the handle (undo, an expired table). Re-open so the nodes
			// are freed rather than leaked, then delete once more; a chain which is really
			// gone fails here and is reported.
			reopen(manager, id);
			status = callDelete(manager, id);
		}
		check(status, "gn_chained_delete");
	}

	/**
	 * Read bytes of a chain into {@code dst[dstOffset, +len)}.
	 * @param manager native manager handle
	 * @param id first node buffer id
	 * @param offset offset within the chain (validated by the caller)
	 * @param dst destination array
	 * @param dstOffset destination offset
	 * @param len byte count
	 * @throws IOException if the kernel rejects the read twice
	 */
	void get(long manager, int id, int offset, byte[] dst, int dstOffset, int len)
			throws IOException {
		if (len <= 0) {
			return;
		}
		MemorySegment plane = scratch().dataAtLeast(len);
		int status = callGet(manager, id, offset, plane, len);
		if (status != GN_OK && isExpired()) {
			reopen(manager, id);
			status = callGet(manager, id, offset, plane, len);
		}
		check(status, "gn_chained_get");
		MemorySegment.copy(plane, 0, MemorySegment.ofArray(dst), dstOffset, len);
	}

	/**
	 * Write bytes of a chain from {@code src[srcOffset, +len)}.
	 * @param manager native manager handle
	 * @param id first node buffer id
	 * @param offset offset within the chain (validated by the caller)
	 * @param src source array
	 * @param srcOffset source offset
	 * @param len byte count
	 * @throws IOException if the kernel rejects the write twice
	 */
	void put(long manager, int id, int offset, byte[] src, int srcOffset, int len)
			throws IOException {
		if (len <= 0) {
			return;
		}
		MemorySegment plane = scratch().dataAtLeast(len);
		MemorySegment.copy(MemorySegment.ofArray(src), srcOffset, plane, 0, len);
		int status = callPut(manager, id, offset, plane, len);
		if (status != GN_OK && isExpired()) {
			reopen(manager, id);
			status = callPut(manager, id, offset, plane, len);
		}
		check(status, "gn_chained_put");
	}

	/**
	 * Read one byte of a chain.
	 * @param manager native manager handle
	 * @param id first node buffer id
	 * @param offset offset within the chain (validated by the caller)
	 * @return the byte value, zero-extended exactly like the Java read path
	 * @throws IOException if the kernel rejects the read twice
	 */
	byte getByte(long manager, int id, int offset) throws IOException {
		Scratch s = scratch();
		int status = callGetByte(manager, id, offset, s.outByte);
		if (status != GN_OK && isExpired()) {
			reopen(manager, id);
			status = callGetByte(manager, id, offset, s.outByte);
		}
		check(status, "gn_chained_get_byte");
		return s.outByte.get(ValueLayout.JAVA_BYTE, 0);
	}

	/**
	 * Write one byte of a chain.
	 * @param manager native manager handle
	 * @param id first node buffer id
	 * @param offset offset within the chain (validated by the caller)
	 * @param value the byte value
	 * @throws IOException if the kernel rejects the write twice
	 */
	void putByte(long manager, int id, int offset, byte value) throws IOException {
		int status = callPutByte(manager, id, offset, value);
		if (status != GN_OK && isExpired()) {
			reopen(manager, id);
			status = callPutByte(manager, id, offset, value);
		}
		check(status, "gn_chained_put_byte");
	}

	/* ==================== structural operations ==================== */

	/**
	 * Change the size of a chain in the kernel, exactly like
	 * {@link ChainedBuffer#setSize(int, boolean)} does in Java: grow copies the bytes below
	 * the old size, zero fills the rest of the first node and converts it into an index
	 * node when the new size no longer fits; shrink frees the tail nodes and writes the
	 * length field. The kernel keeps the id tables, so the caller adopts them afterwards.
	 * @param manager native manager handle
	 * @param id first node buffer id
	 * @param newSize new chain length in bytes
	 * @param preserveData true to keep the bytes below the new size at their offsets
	 * @throws IOException if the kernel rejects the request
	 */
	void setSize(long manager, int id, int newSize, boolean preserveData) throws IOException {
		check(callSetSize(manager, id, newSize, preserveData ? 1 : 0), "gn_chained_set_size");
	}

	/**
	 * Split a chain in the kernel. The bytes from {@code offset} are copied into a new
	 * chain, the nodes the source no longer needs are freed and the source is shrunk; the
	 * kernel then registers one reference for the new chain, which the caller owns.
	 * @param manager native manager handle
	 * @param id first node buffer id of the source chain
	 * @param offset first offset of the new chain
	 * @return first node buffer id of the new chain
	 * @throws IOException if the kernel rejects the request
	 */
	int split(long manager, int id, int offset) throws IOException {
		Scratch s = scratch();
		check(callSplit(manager, id, offset, s.outInt), "gn_chained_split");
		return s.outInt.get(ValueLayout.JAVA_INT, 0);
	}

	/**
	 * Append one chain to another in the kernel. The source chain is emptied: its index and
	 * data nodes are freed and the bytes moved, so the source handle is gone afterwards.
	 * @param manager native manager handle
	 * @param id first node buffer id of the destination chain
	 * @param sourceId first node buffer id of the source chain
	 * @throws IOException if the kernel rejects the request
	 */
	void append(long manager, int id, int sourceId) throws IOException {
		check(callAppend(manager, id, sourceId), "gn_chained_append");
	}

	/**
	 * Read the shape of a chain into {@code out[0..SHAPE_FIELDS)}: size, data space, data
	 * base offset, data node count, index node count and index slots per node.
	 * @param manager native manager handle
	 * @param id first node buffer id
	 * @param out destination array, at least {@link #SHAPE_FIELDS} long
	 * @throws IOException if the kernel rejects the request
	 */
	void shape(long manager, int id, int[] out) throws IOException {
		MemorySegment segment = scratch().intsAtLeast(SHAPE_FIELDS);
		check(callShape(manager, id, segment), "gn_chained_shape");
		MemorySegment.copy(segment, ValueLayout.JAVA_INT, 0, out, 0, SHAPE_FIELDS);
	}

	/**
	 * Read the id tables of a chain into {@code out}: the data node ids first, then the
	 * index node ids.
	 * @param manager native manager handle
	 * @param id first node buffer id
	 * @param out destination array, sized by the caller from {@link #shape}
	 * @throws IOException if the kernel rejects the request or reports more ids than fit
	 */
	void tables(long manager, int id, int[] out) throws IOException {
		Scratch s = scratch();
		MemorySegment segment = s.intsAtLeast(out.length);
		check(callTables(manager, id, segment, out.length, s.outInt), "gn_chained_tables");
		int len = s.outInt.get(ValueLayout.JAVA_INT, 0);
		if (len < 0 || len > out.length) {
			throw new IOException("gn_chained_tables: kernel reported " + len +
				" ids for an array of " + out.length);
		}
		MemorySegment.copy(segment, ValueLayout.JAVA_INT, 0, out, 0, len);
	}

	/* ==================== internals ==================== */

	/**
	 * Re-read a chain's id tables after the kernel invalidated the cached handle. Safe by
	 * contract: the tables come from the pages, so this is what a fresh
	 * {@link ChainedBuffer} would see. A failure here leaves the original error intact;
	 * the caller retries the operation and reports whatever the kernel says.
	 */
	private void reopen(long manager, int id) {
		try {
			int status = callOpen(manager, id);
			if (status != GN_OK) {
				Msg.debug(NativeChainedBackend.class, "gn_chained_open(" + id +
					") before the retry failed: " + lastError());
			}
		}
		catch (Throwable t) {
			Msg.debug(NativeChainedBackend.class,
				"native chained reopen failed: " + t);
		}
	}

	private boolean isExpired() {
		String text = lastError();
		return text.startsWith(EXPIRED_PREFIX) || text.startsWith(NOT_OPEN_PREFIX);
	}

	private int check(int status, String what) throws IOException {
		if (status != GN_OK) {
			String text = lastError();
			throw new IOException(
				what + ": " + (text.isEmpty() ? "native error " + status : text));
		}
		return status;
	}

	private Scratch scratch() {
		return scratch.get();
	}

	private int callCreate(long manager, int size, MemorySegment outId) {
		try {
			return (int) chainedCreate.invokeExact(manager, size, outId);
		}
		catch (Throwable t) {
			throw new IllegalStateException("native chained call failed: " + t, t);
		}
	}

	private int callOpen(long manager, int id) {
		try {
			return (int) chainedOpen.invokeExact(manager, id);
		}
		catch (Throwable t) {
			throw new IllegalStateException("native chained call failed: " + t, t);
		}
	}

	private int callClose(long manager, int id) {
		try {
			return (int) chainedClose.invokeExact(manager, id);
		}
		catch (Throwable t) {
			throw new IllegalStateException("native chained call failed: " + t, t);
		}
	}

	private int callDelete(long manager, int id) {
		try {
			return (int) chainedDelete.invokeExact(manager, id);
		}
		catch (Throwable t) {
			throw new IllegalStateException("native chained call failed: " + t, t);
		}
	}

	private int callGet(long manager, int id, int offset, MemorySegment dst, int len) {
		try {
			return (int) chainedGet.invokeExact(manager, id, offset, dst, len);
		}
		catch (Throwable t) {
			throw new IllegalStateException("native chained call failed: " + t, t);
		}
	}

	private int callPut(long manager, int id, int offset, MemorySegment src, int len) {
		try {
			return (int) chainedPut.invokeExact(manager, id, offset, src, len);
		}
		catch (Throwable t) {
			throw new IllegalStateException("native chained call failed: " + t, t);
		}
	}

	private int callGetByte(long manager, int id, int offset, MemorySegment outByte) {
		try {
			return (int) chainedGetByte.invokeExact(manager, id, offset, outByte);
		}
		catch (Throwable t) {
			throw new IllegalStateException("native chained call failed: " + t, t);
		}
	}

	private int callPutByte(long manager, int id, int offset, byte value) {
		try {
			return (int) chainedPutByte.invokeExact(manager, id, offset, value);
		}
		catch (Throwable t) {
			throw new IllegalStateException("native chained call failed: " + t, t);
		}
	}

	private int callSetSize(long manager, int id, int newSize, int preserveData) {
		try {
			return (int) chainedSetSize.invokeExact(manager, id, newSize, preserveData);
		}
		catch (Throwable t) {
			throw new IllegalStateException("native chained call failed: " + t, t);
		}
	}

	private int callSplit(long manager, int id, int offset, MemorySegment outId) {
		try {
			return (int) chainedSplit.invokeExact(manager, id, offset, outId);
		}
		catch (Throwable t) {
			throw new IllegalStateException("native chained call failed: " + t, t);
		}
	}

	private int callAppend(long manager, int id, int sourceId) {
		try {
			return (int) chainedAppend.invokeExact(manager, id, sourceId);
		}
		catch (Throwable t) {
			throw new IllegalStateException("native chained call failed: " + t, t);
		}
	}

	private int callShape(long manager, int id, MemorySegment out) {
		try {
			return (int) chainedShape.invokeExact(manager, id, out);
		}
		catch (Throwable t) {
			throw new IllegalStateException("native chained call failed: " + t, t);
		}
	}

	private int callTables(long manager, int id, MemorySegment dst, int cap,
			MemorySegment outLen) {
		try {
			return (int) chainedTables.invokeExact(manager, id, dst, cap, outLen);
		}
		catch (Throwable t) {
			throw new IllegalStateException("native chained call failed: " + t, t);
		}
	}

	/** Per-thread confined arena for the out-parameters, the byte plane and the int planes. */
	private static final class Scratch {
		private final Arena arena = Arena.ofConfined();
		private final MemorySegment outInt = arena.allocate(ValueLayout.JAVA_INT);
		private final MemorySegment outByte = arena.allocate(ValueLayout.JAVA_BYTE);
		private MemorySegment data;
		private MemorySegment ints;

		MemorySegment dataAtLeast(int len) {
			if (data == null || data.byteSize() < len) {
				data = arena.allocate(Math.max(len, 256));
			}
			return data;
		}

		MemorySegment intsAtLeast(int count) {
			long size = Math.max((long) count * Integer.BYTES, 64L);
			if (ints == null || ints.byteSize() < size) {
				ints = arena.allocate(size);
			}
			return ints;
		}
	}
}

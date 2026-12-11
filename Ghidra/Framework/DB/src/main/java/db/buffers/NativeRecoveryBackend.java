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
package db.buffers;

import ghidra.framework.Application;
import ghidra.util.Msg;
import ghidra.util.exception.AssertException;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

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
import java.util.NoSuchElementException;
import java.util.Properties;
import java.util.concurrent.atomic.AtomicBoolean;

/** FFM client for the twenty-five {@code gn_recovery_*} exports. */
final class NativeRecoveryBackend {
	private static final String DLL_NAME = "ghidra_native.dll";
	private static final String L0_PROP = "ghidra.db.nativeBufferMgr.enabled";
	private static final String B1_PROP = "ghidra.db.nativeManaged.enabled";
	private static final String DLL_PROP = "ghidra.db.nativeBufferMgr.dll";
	private static final String DLL_PROP_LEGACY = "ghidra.db.native.buffers.dll";
	private static final String BUILD_ID_RESOURCE = "/ghidra_native_build.properties";
	private static final String BUILD_ID_KEY = "ghidra.native.kernel.sha256";
	private static final int EXPECTED_MAJOR = 1;
	private static final int GN_OK = 0;
	private static final int GN_E_CLOSED = -3;
	private static final int GN_E_ILLEGAL_ARG = -4;
	private static final int GN_E_NO_SUCH_ELEMENT = -5;
	private static final int GN_E_CANCELLED = -6;
	private static final int GN_E_ILLEGAL_STATE = -7;
	private static final int GN_E_BAD_HANDLE = -100;
	private static final int MAX_BUFFER_BYTES = DataBuffer.MAX_BUFFER_SIZE;
	private static final int MAX_TEXT_BYTES = 1 << 20;

	private static final MemoryLayout GN_MONITOR = MemoryLayout.structLayout(
		ValueLayout.ADDRESS.withName("is_cancelled"), ValueLayout.ADDRESS.withName("ctx"));
	private static final long O_MON_FN =
		GN_MONITOR.byteOffset(PathElement.groupElement("is_cancelled"));
	private static final long O_MON_CTX = GN_MONITOR.byteOffset(PathElement.groupElement("ctx"));
	private static final ThreadLocal<TaskMonitor> CALL_MONITOR = new ThreadLocal<>();
	private static final FunctionDescriptor CANCEL_DESC =
		FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS);
	private static final MethodHandle CANCEL_STUB = findCancelStub();

	private static volatile NativeRecoveryBackend current;
	private static final AtomicBoolean WARNED = new AtomicBoolean();

	private final Arena arena;
	private final int abi;
	private final MethodHandle lastErrorH;
	private final MethodHandle createWriteH, openWriteH, openReadH;
	private final MethodHandle isValidForH, timestampH, sourceIdH, indexCountH;
	private final MethodHandle setIndexCountH, setFreeIndexListH;
	private final MethodHandle putBufferH, getBufferH, removeBufferH;
	private final MethodHandle getBufferIndexesH, getFreeIndexListH;
	private final MethodHandle getUserParamsH, getParameterNamesH, getUserParamH, setUserParamH,
		clearUserParamsH;
	private final MethodHandle setParameterOrderH, closeH, closeCancellableH, disposeH, applyH,
		invalidateH;

	private NativeRecoveryBackend(Arena arena, int abi, SymbolLookup lib) {
		this.arena = arena;
		this.abi = abi;
		Linker linker = Linker.nativeLinker();
		var i32 = ValueLayout.JAVA_INT;
		var i64 = ValueLayout.JAVA_LONG;
		var ptr = ValueLayout.ADDRESS;
		lastErrorH = bind(linker, lib, "gn_last_error", FunctionDescriptor.of(ptr));
		createWriteH = bind(linker, lib, "gn_recovery_create_write",
			FunctionDescriptor.of(i32, ptr, ptr, i64, i32, i32));
		openWriteH = bind(linker, lib, "gn_recovery_open_write",
			FunctionDescriptor.of(i32, ptr, ptr, i64));
		openReadH = bind(linker, lib, "gn_recovery_open_read", FunctionDescriptor.of(i32, ptr, ptr));
		isValidForH = bind(linker, lib, "gn_recovery_is_valid_for",
			FunctionDescriptor.of(i32, i64, i64, ptr));
		timestampH = bind(linker, lib, "gn_recovery_get_timestamp",
			FunctionDescriptor.of(i32, i64, ptr));
		sourceIdH = bind(linker, lib, "gn_recovery_get_source_id",
			FunctionDescriptor.of(i32, i64, ptr));
		indexCountH = bind(linker, lib, "gn_recovery_get_index_count",
			FunctionDescriptor.of(i32, i64, ptr));
		setIndexCountH = bind(linker, lib, "gn_recovery_set_index_count",
			FunctionDescriptor.of(i32, i64, i32));
		setFreeIndexListH = bind(linker, lib, "gn_recovery_set_free_index_list",
			FunctionDescriptor.of(i32, i64, ptr, i32));
		putBufferH = bind(linker, lib, "gn_recovery_put_buffer",
			FunctionDescriptor.of(i32, i64, i32, ptr, i32));
		getBufferH = bind(linker, lib, "gn_recovery_get_buffer",
			FunctionDescriptor.of(i32, i64, i32, ptr, i32, ptr, ptr));
		removeBufferH = bind(linker, lib, "gn_recovery_remove_buffer",
			FunctionDescriptor.of(i32, i64, i32));
		getBufferIndexesH = bind(linker, lib, "gn_recovery_get_buffer_indexes",
			FunctionDescriptor.of(i32, i64, ptr, i32, ptr));
		getFreeIndexListH = bind(linker, lib, "gn_recovery_get_free_index_list",
			FunctionDescriptor.of(i32, i64, ptr, i32, ptr));
		getUserParamsH = bind(linker, lib, "gn_recovery_get_user_params",
			FunctionDescriptor.of(i32, i64, ptr, i32, ptr, ptr));
		getParameterNamesH = bind(linker, lib, "gn_recovery_get_parameter_names",
			FunctionDescriptor.of(i32, i64, ptr, i32, ptr, ptr));
		getUserParamH = bind(linker, lib, "gn_recovery_get_user_param",
			FunctionDescriptor.of(i32, i64, ptr, ptr));
		setUserParamH = bind(linker, lib, "gn_recovery_set_user_param",
			FunctionDescriptor.of(i32, i64, ptr, i32));
		clearUserParamsH = bind(linker, lib, "gn_recovery_clear_user_params",
			FunctionDescriptor.of(i32, i64));
		setParameterOrderH = bind(linker, lib, "gn_recovery_set_parameter_order",
			FunctionDescriptor.of(i32, i64, ptr, i32));
		// Bind the legacy export too so loading proves the preserved 24-symbol surface.
		closeH = bind(linker, lib, "gn_recovery_close", FunctionDescriptor.of(i32, i64, ptr));
		closeCancellableH = bind(linker, lib, "gn_recovery_close_cancellable",
			FunctionDescriptor.of(i32, i64, ptr));
		disposeH = bind(linker, lib, "gn_recovery_dispose", FunctionDescriptor.of(i32, i64));
		applyH = bind(linker, lib, "gn_recovery_apply", FunctionDescriptor.of(i32, i64, i64, ptr));
		invalidateH = bind(linker, lib, "gn_recovery_invalidate",
			FunctionDescriptor.of(i32, ptr, i64, i32, i32));
	}

	/** Load once, rechecking both switches even when the backend is already cached. */
	static NativeRecoveryBackend tryLoad() {
		if (!requested()) {
			return null;
		}
		NativeRecoveryBackend loaded = current;
		if (loaded != null) {
			return loaded;
		}
		synchronized (NativeRecoveryBackend.class) {
			if (!requested()) {
				return null;
			}
			if (current != null) {
				return current;
			}
			Arena a = null;
			try {
				File dll = locateDll();
				if (dll == null || !verifyBuildId(dll)) {
					throw new IOException("native DLL/build-id unavailable");
				}
				a = Arena.ofShared();
				SymbolLookup lib = SymbolLookup.libraryLookup(dll.toPath(), a);
				MethodHandle abiH = Linker.nativeLinker().downcallHandle(
					lib.find("gn_abi_version").orElseThrow(), FunctionDescriptor.of(ValueLayout.JAVA_INT));
				int version = (int) abiH.invokeExact();
				if ((version >>> 16) != EXPECTED_MAJOR) {
					throw new IllegalStateException("ABI major mismatch: " + version);
				}
				current = new NativeRecoveryBackend(a, version, lib);
				Msg.info(NativeRecoveryBackend.class, "L1-B2 native recovery backend ACTIVE");
				return current;
			}
			catch (Throwable t) {
				if (a != null) {
					try { a.close(); } catch (Throwable ignored) { }
				}
				if (WARNED.compareAndSet(false, true)) {
					System.err.println("WARN native-db: native recovery backend disabled: " + t);
				}
				return null;
			}
		}
	}

	long createWrite(File file, long sourceId, int indexCount, int bufferSize) throws IOException {
		try (Arena a = Arena.ofConfined()) {
			MemorySegment out = a.allocate(ValueLayout.JAVA_LONG);
			int rc = call(createWriteH, out, a.allocateFrom(file.getAbsolutePath()), sourceId,
				indexCount, bufferSize);
			check(rc, "gn_recovery_create_write");
			return checkedHandle(out, "gn_recovery_create_write");
		}
	}

	void invalidate(File file, long sourceId, int indexCount, int bufferSize) throws IOException {
		try (Arena a = Arena.ofConfined()) {
			check(call(invalidateH, a.allocateFrom(file.getAbsolutePath()), sourceId, indexCount,
				bufferSize), "gn_recovery_invalidate");
		}
	}

	long openWrite(File file, long sourceId) throws IOException {
		try (Arena a = Arena.ofConfined()) {
			MemorySegment out = a.allocate(ValueLayout.JAVA_LONG);
			int rc = call(openWriteH, out, a.allocateFrom(file.getAbsolutePath()), sourceId);
			check(rc, "gn_recovery_open_write");
			return checkedHandle(out, "gn_recovery_open_write");
		}
	}

	long openRead(File file) throws IOException {
		try (Arena a = Arena.ofConfined()) {
			MemorySegment out = a.allocate(ValueLayout.JAVA_LONG);
			int rc = call(openReadH, out, a.allocateFrom(file.getAbsolutePath()));
			check(rc, "gn_recovery_open_read");
			return checkedHandle(out, "gn_recovery_open_read");
		}
	}

	boolean isValidFor(long handle, long sourceId) throws IOException {
		try (Arena a = Arena.ofConfined()) {
			MemorySegment out = a.allocate(ValueLayout.JAVA_INT);
			check(call(isValidForH, handle, sourceId, out), "gn_recovery_is_valid_for");
			return out.get(ValueLayout.JAVA_INT, 0) != 0;
		}
	}

	long getTimestamp(long handle) throws IOException {
		try (Arena a = Arena.ofConfined()) {
			MemorySegment out = a.allocate(ValueLayout.JAVA_LONG);
			check(call(timestampH, handle, out), "gn_recovery_get_timestamp");
			return out.get(ValueLayout.JAVA_LONG, 0);
		}
	}

	long getSourceId(long handle) throws IOException {
		try (Arena a = Arena.ofConfined()) {
			MemorySegment out = a.allocate(ValueLayout.JAVA_LONG);
			check(call(sourceIdH, handle, out), "gn_recovery_get_source_id");
			return out.get(ValueLayout.JAVA_LONG, 0);
		}
	}

	int getIndexCount(long handle) throws IOException {
		try (Arena a = Arena.ofConfined()) {
			MemorySegment out = a.allocate(ValueLayout.JAVA_INT);
			check(call(indexCountH, handle, out), "gn_recovery_get_index_count");
			return out.get(ValueLayout.JAVA_INT, 0);
		}
	}

	void setIndexCount(long handle, int count) throws IOException {
		check(call(setIndexCountH, handle, count), "gn_recovery_set_index_count");
	}

	void setFreeIndexList(long handle, int[] indexes) throws IOException {
		try (Arena a = Arena.ofConfined()) {
			MemorySegment data = indexes.length == 0 ? MemorySegment.NULL
				: a.allocateFrom(ValueLayout.JAVA_INT, indexes);
			check(call(setFreeIndexListH, handle, data, indexes.length),
				"gn_recovery_set_free_index_list");
		}
	}

	void putBuffer(long handle, int id, byte[] data) throws IOException {
		try (Arena a = Arena.ofConfined()) {
			MemorySegment plane = a.allocateFrom(ValueLayout.JAVA_BYTE, data);
			check(call(putBufferH, handle, id, plane, data.length), "gn_recovery_put_buffer");
		}
	}

	/** Two-phase buffer output; {@code null} means the source id is not in the map. */
	byte[] getBuffer(long handle, int id) throws IOException {
		try (Arena a = Arena.ofConfined()) {
			MemorySegment len = a.allocate(ValueLayout.JAVA_INT);
			MemorySegment found = a.allocate(ValueLayout.JAVA_BYTE);
			check(call(getBufferH, handle, id, MemorySegment.NULL, 0, len, found),
				"gn_recovery_get_buffer");
			if (found.get(ValueLayout.JAVA_BYTE, 0) == 0) {
				return null;
			}
			int size = len.get(ValueLayout.JAVA_INT, 0);
			if (size <= 0 || size > MAX_BUFFER_BYTES) {
				throw new IOException("gn_recovery_get_buffer: invalid length " + size);
			}
			MemorySegment data = a.allocate(size);
			check(call(getBufferH, handle, id, data, size, len, found),
				"gn_recovery_get_buffer");
			return data.asSlice(0, size).toArray(ValueLayout.JAVA_BYTE);
		}
	}

	void removeBuffer(long handle, int id) throws IOException {
		check(call(removeBufferH, handle, id), "gn_recovery_remove_buffer");
	}

	String[] getUserParameterNames(long handle) throws IOException {
		return packedNames(handle, getUserParamsH, "gn_recovery_get_user_params");
	}

	String[] getParameterNames(long handle) throws IOException {
		return packedNames(handle, getParameterNamesH, "gn_recovery_get_parameter_names");
	}

	private String[] packedNames(long handle, MethodHandle function, String what)
			throws IOException {
		try (Arena a = Arena.ofConfined()) {
			MemorySegment bytes = a.allocate(ValueLayout.JAVA_INT);
			MemorySegment count = a.allocate(ValueLayout.JAVA_INT);
			check(call(function, handle, MemorySegment.NULL, 0, bytes, count), what);
			int size = bytes.get(ValueLayout.JAVA_INT, 0);
			int names = count.get(ValueLayout.JAVA_INT, 0);
			if (size < 0 || size > MAX_TEXT_BYTES || names < 0) {
				throw new IOException(what + ": invalid output size");
			}
			if (names == 0) {
				return new String[0];
			}
			MemorySegment data = a.allocate(size);
			check(call(function, handle, data, size, bytes, count), what);
			byte[] packed = data.asSlice(0, size).toArray(ValueLayout.JAVA_BYTE);
			String[] result = new String[names];
			int offset = 0;
			for (int i = 0; i < names; i++) {
				int end = offset;
				while (end < packed.length && packed[end] != 0) { end++; }
				if (end == packed.length) {
					throw new IOException(what + ": unterminated name");
				}
				result[i] = new String(packed, offset, end - offset, StandardCharsets.UTF_8);
				offset = end + 1;
			}
			return result;
		}
	}

	int[] getBufferIndexes(long handle) throws IOException {
		return intList(handle, getBufferIndexesH, "gn_recovery_get_buffer_indexes");
	}

	int[] getFreeIndexList(long handle) throws IOException {
		return intList(handle, getFreeIndexListH, "gn_recovery_get_free_index_list");
	}

	private int[] intList(long handle, MethodHandle function, String what) throws IOException {
		try (Arena a = Arena.ofConfined()) {
			MemorySegment count = a.allocate(ValueLayout.JAVA_INT);
			check(call(function, handle, MemorySegment.NULL, 0, count), what);
			int size = count.get(ValueLayout.JAVA_INT, 0);
			if (size < 0 || size > MAX_BUFFER_BYTES / 4) {
				throw new IOException(what + ": invalid count " + size);
			}
			if (size == 0) {
				return new int[0];
			}
			MemorySegment data = a.allocate(size * 4L);
			check(call(function, handle, data, size, count), what);
			return data.asSlice(0, size * 4L).toArray(ValueLayout.JAVA_INT);
		}
	}

	int getParameter(long handle, String name) throws IOException, NoSuchElementException {
		try (Arena a = Arena.ofConfined()) {
			MemorySegment out = a.allocate(ValueLayout.JAVA_INT);
			int rc = call(getUserParamH, handle, a.allocateFrom(name), out);
			if (rc == GN_E_NO_SUCH_ELEMENT) {
				throw new NoSuchElementException(name);
			}
			check(rc, "gn_recovery_get_user_param");
			return out.get(ValueLayout.JAVA_INT, 0);
		}
	}

	void setParameter(long handle, String name, int value) throws IOException {
		try (Arena a = Arena.ofConfined()) {
			check(call(setUserParamH, handle, a.allocateFrom(name), value),
				"gn_recovery_set_user_param");
		}
	}

	void clearParameters(long handle) throws IOException {
		check(call(clearUserParamsH, handle), "gn_recovery_clear_user_params");
	}

	void setParameterOrder(long handle, String[] names) throws IOException {
		try (Arena a = Arena.ofConfined()) {
			int size = 1;
			for (String name : names) {
				size += StandardCharsets.UTF_8.encode(name).remaining() + 1;
			}
			MemorySegment packed = a.allocate(size);
			long offset = 0;
			for (String name : names) {
				java.nio.ByteBuffer encoded = StandardCharsets.UTF_8.encode(name);
				int length = encoded.remaining();
				MemorySegment.copy(encoded.array(), encoded.arrayOffset() + encoded.position(),
					packed, ValueLayout.JAVA_BYTE, offset, length);
				offset += length;
				packed.set(ValueLayout.JAVA_BYTE, offset, (byte) 0);
				offset++;
			}
			check(call(setParameterOrderH, handle, packed, names.length),
				"gn_recovery_set_parameter_order");
		}
	}

	void close(long handle, TaskMonitor monitor) throws IOException, CancelledException {
		try (Arena a = Arena.ofConfined()) {
			MemorySegment mon = monitorOrNull(a, monitor);
			CALL_MONITOR.set(monitor);
			try {
				int rc = call(closeCancellableH, handle, mon);
				if (rc == GN_E_CANCELLED) {
					throw new CancelledException(lastError());
				}
				check(rc, "gn_recovery_close_cancellable");
			}
			finally {
				CALL_MONITOR.remove();
			}
		}
	}

	void dispose(long handle) throws IOException {
		check(call(disposeH, handle), "gn_recovery_dispose");
	}

	void apply(long handle, long bm, TaskMonitor monitor) throws IOException, CancelledException {
		try (Arena a = Arena.ofConfined()) {
			MemorySegment mon = monitorOrNull(a, monitor);
			CALL_MONITOR.set(monitor);
			try {
				int rc = call(applyH, handle, bm, mon);
				if (rc == GN_E_CANCELLED) {
					throw new CancelledException(lastError());
				}
				check(rc, "gn_recovery_apply");
			}
			finally {
				CALL_MONITOR.remove();
			}
		}
	}

	int abiVersion() { return abi; }

	private static long checkedHandle(MemorySegment out, String what) throws IOException {
		long handle = out.get(ValueLayout.JAVA_LONG, 0);
		if (handle == 0) {
			throw new IOException(what + ": native returned a null handle");
		}
		return handle;
	}

	private int call(MethodHandle handle, Object... args) {
		try {
			return (int) handle.invokeWithArguments(args);
		}
		catch (Throwable t) {
			throw new IllegalStateException("native recovery call failed: " + t, t);
		}
	}

	private void check(int rc, String what) throws IOException {
		if (rc == GN_OK) {
			return;
		}
		String message = lastError();
		if (rc == GN_E_ILLEGAL_ARG && "Parm name too long".equals(message)) {
			throw new IllegalArgumentException("Parameter name is too long");
		}
		if (rc == GN_E_ILLEGAL_STATE && (message == null || message.isEmpty())) {
			throw new AssertException();
		}
		if (rc == GN_E_CLOSED || rc == GN_E_BAD_HANDLE) {
			throw new IllegalStateException(what + ": " + message);
		}
		throw new IOException((message == null || message.isEmpty()) ? what : message);
	}

	private String lastError() {
		try {
			MemorySegment p = (MemorySegment) lastErrorH.invokeExact();
			if (p == null || p.address() == 0) { return ""; }
			MemorySegment text = p.reinterpret(4096);
			int n = 0;
			while (n < 4096 && text.get(ValueLayout.JAVA_BYTE, n) != 0) { n++; }
			return new String(text.asSlice(0, n).toArray(ValueLayout.JAVA_BYTE),
				StandardCharsets.UTF_8);
		}
		catch (Throwable t) { return ""; }
	}

	private static MethodHandle bind(Linker linker, SymbolLookup lib, String name,
			FunctionDescriptor descriptor) {
		return linker.downcallHandle(lib.find(name).orElseThrow(
			() -> new IllegalStateException("missing symbol: " + name)), descriptor);
	}

	private static boolean requested() {
		return enabled(L0_PROP) && enabled(B1_PROP);
	}

	private static boolean enabled(String property) {
		String value = System.getProperty(property);
		return value != null && (value.trim().equalsIgnoreCase("true") || value.trim().equals("1"));
	}

	private static File locateDll() {
		// The explicit property wins so a test or a developer override cannot be
		// shadowed by an installed copy found through the module registry.
		for (String property : new String[] { DLL_PROP, DLL_PROP_LEGACY }) {
			File file = new File(System.getProperty(property, ""));
			if (file.isFile()) { return file; }
		}
		try {
			File file = Application.getOSFile(DLL_NAME);
			if (file != null && file.isFile()) { return file; }
		}
		catch (Throwable ignored) { }
		File local = new File(DLL_NAME).getAbsoluteFile();
		return local.isFile() ? local : null;
	}

	private static boolean verifyBuildId(File dll) throws Exception {
		String expected;
		try (InputStream in = NativeRecoveryBackend.class.getResourceAsStream(BUILD_ID_RESOURCE)) {
			if (in == null) { throw new IOException("missing " + BUILD_ID_RESOURCE); }
			Properties properties = new Properties();
			properties.load(in);
			expected = properties.getProperty(BUILD_ID_KEY);
		}
		if (expected == null || expected.isBlank()) { throw new IOException("missing native build-id"); }
		MessageDigest digest = MessageDigest.getInstance("SHA-256");
		try (InputStream in = new java.io.FileInputStream(dll)) {
			byte[] bytes = new byte[65536];
			int n;
			while ((n = in.read(bytes)) > 0) { digest.update(bytes, 0, n); }
		}
		StringBuilder actual = new StringBuilder();
		for (byte b : digest.digest()) { actual.append(String.format("%02x", b & 0xff)); }
		if (!expected.trim().equalsIgnoreCase(actual.toString())) {
			throw new IOException("native build-id mismatch");
		}
		return true;
	}

	private static MethodHandle findCancelStub() {
		try {
			return MethodHandles.lookup().findStatic(NativeRecoveryBackend.class, "cancelStub",
				MethodType.methodType(int.class, MemorySegment.class));
		}
		catch (ReflectiveOperationException e) {
			return null;
		}
	}

	private static int cancelStub(MemorySegment ctx) {
		TaskMonitor monitor = CALL_MONITOR.get();
		return (monitor != null && monitor.isCancelled()) ? 1 : 0;
	}

	private static MemorySegment monitorOrNull(Arena a, TaskMonitor monitor) {
		if (monitor == null || monitor == TaskMonitor.DUMMY) {
			return MemorySegment.NULL;
		}
		MethodHandle stub = CANCEL_STUB;
		if (stub == null) {
			throw new IllegalStateException("cancel callback upcall stub is unavailable");
		}
		MemorySegment fn = Linker.nativeLinker().upcallStub(stub, CANCEL_DESC, a);
		MemorySegment mon = a.allocate(GN_MONITOR);
		mon.set(ValueLayout.ADDRESS, O_MON_FN, fn);
		mon.set(ValueLayout.ADDRESS, O_MON_CTX, MemorySegment.NULL);
		return mon;
	}
}

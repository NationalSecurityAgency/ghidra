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
package db.buffers;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileNotFoundException;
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
import java.util.NoSuchElementException;
import java.util.Properties;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import ghidra.util.Msg;
import ghidra.util.exception.ClosedException;

/**
 * FFM client for the ten {@code gn_version_handler_*} exports (L1 B3).
 * <p>
 * Loading follows {@link NativeRecoveryBackend}: both native switches must be on,
 * the DLL is located and its SHA-256 must match the published build id, and any
 * failure disables the backend instead of failing the caller. There is no
 * product switch for B3; the same
 * {@code ghidra.db.nativeBufferMgr.enabled} / {@code ghidra.db.nativeManaged.enabled}
 * pair gates it.
 * <p>
 * Every export uses the two-phase convention: call once with a null buffer and
 * capacity 0 to learn the length/count, allocate, call again. No Rust-owned
 * allocation leaves a call, so the only long-lived native objects are the
 * library arena and the handler handles tracked here.
 */
final class NativeVersionBackend {

	private static final String DLL_NAME = "ghidra_native.dll";
	private static final String L0_PROP = "ghidra.db.nativeBufferMgr.enabled";
	private static final String B1_PROP = "ghidra.db.nativeManaged.enabled";
	private static final String DLL_PROP = "ghidra.db.nativeBufferMgr.dll";
	private static final String DLL_PROP_LEGACY = "ghidra.db.native.buffers.dll";
	private static final String BUILD_ID_RESOURCE = "/ghidra_native_build.properties";
	private static final String BUILD_ID_KEY = "ghidra.native.kernel.sha256";
	private static final int EXPECTED_MAJOR = 1;

	private static final int GN_OK = 0;
	private static final int GN_E_IO = -1;
	private static final int GN_E_CLOSED = -3;
	private static final int GN_E_ILLEGAL_ARG = -4;
	private static final int GN_E_NO_SUCH_ELEMENT = -5;
	private static final int GN_E_FILE_NOT_FOUND = -8;
	private static final int GN_E_BAD_HANDLE = -100;

	private static final int MAX_BUFFER_BYTES = DataBuffer.MAX_BUFFER_SIZE;
	private static final int MAX_TEXT_BYTES = 1 << 20;
	private static final int MAX_LIST_COUNT = 1 << 20;

	private static volatile NativeVersionBackend current;
	private static final AtomicBoolean WARNED = new AtomicBoolean();
	/** Times a native open was attempted; observation only, never reset. */
	private static final AtomicLong OPEN_ATTEMPTS = new AtomicLong();
	/** Live native handler handles; observation only. */
	private static final AtomicInteger OPEN_HANDLES = new AtomicInteger();

	/** Keeps the loaded library (and every bound symbol) alive for the JVM lifetime. */
	private final Arena arena;
	private final MethodHandle lastErrorH;
	private final MethodHandle openH, originalFileIdH, originalCountH, freeIndexesH;
	private final MethodHandle oldParameterNamesH, oldParameterH, oldBufferH;
	private final MethodHandle forwardModMapH, closeH, disposeH;

	/** Metadata of one original buffer; {@code empty} buffers have id -1 and size 0. */
	static final class OldBuffer {
		private final int id;
		private final int size;
		private final boolean empty;

		OldBuffer(int id, int size, boolean empty) {
			this.id = id;
			this.size = size;
			this.empty = empty;
		}

		int id() {
			return id;
		}

		int size() {
			return size;
		}

		boolean empty() {
			return empty;
		}
	}

	private NativeVersionBackend(Arena arena, SymbolLookup lib) {
		this.arena = arena;
		Linker linker = Linker.nativeLinker();
		var i32 = ValueLayout.JAVA_INT;
		var i64 = ValueLayout.JAVA_LONG;
		var ptr = ValueLayout.ADDRESS;
		lastErrorH = bind(linker, lib, "gn_last_error", FunctionDescriptor.of(ptr));
		openH = bind(linker, lib, "gn_version_handler_open",
			FunctionDescriptor.of(i32, ptr, ptr, i32, i64, i32, i32));
		originalFileIdH = bind(linker, lib, "gn_version_handler_get_original_file_id",
			FunctionDescriptor.of(i32, i64, ptr));
		originalCountH = bind(linker, lib, "gn_version_handler_get_original_buffer_count",
			FunctionDescriptor.of(i32, i64, ptr));
		freeIndexesH = bind(linker, lib, "gn_version_handler_get_free_indexes",
			FunctionDescriptor.of(i32, i64, ptr, i32, ptr));
		oldParameterNamesH = bind(linker, lib, "gn_version_handler_get_old_parameter_names",
			FunctionDescriptor.of(i32, i64, ptr, i32, ptr, ptr));
		oldParameterH = bind(linker, lib, "gn_version_handler_get_old_parameter",
			FunctionDescriptor.of(i32, i64, ptr, ptr));
		oldBufferH = bind(linker, lib, "gn_version_handler_get_old_buffer",
			FunctionDescriptor.of(i32, i64, i32, ptr, i32, ptr, ptr, ptr));
		forwardModMapH = bind(linker, lib, "gn_version_handler_get_forward_mod_map",
			FunctionDescriptor.of(i32, i64, ptr, i32, ptr));
		closeH = bind(linker, lib, "gn_version_handler_close", FunctionDescriptor.of(i32, i64));
		disposeH = bind(linker, lib, "gn_version_handler_dispose", FunctionDescriptor.of(i32, i64));
	}

	/**
	 * Load once, rechecking both switches even when the backend is already cached.
	 * @return the backend, or null when native version files are disabled or the
	 * DLL/build id is unusable
	 */
	static NativeVersionBackend tryLoad() {
		if (!requested()) {
			return null;
		}
		NativeVersionBackend loaded = current;
		if (loaded != null) {
			return loaded;
		}
		synchronized (NativeVersionBackend.class) {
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
					lib.find("gn_abi_version").orElseThrow(),
					FunctionDescriptor.of(ValueLayout.JAVA_INT));
				int version = (int) abiH.invokeExact();
				if ((version >>> 16) != EXPECTED_MAJOR) {
					throw new IllegalStateException("ABI major mismatch: " + version);
				}
				current = new NativeVersionBackend(a, lib);
				Msg.info(NativeVersionBackend.class, "L1-B3 native version backend ACTIVE");
				return current;
			}
			catch (Throwable t) {
				if (a != null) {
					try {
						a.close();
					}
					catch (Throwable ignored) {
						// best effort
					}
				}
				if (WARNED.compareAndSet(false, true)) {
					System.err.println("WARN native-db: native version backend disabled: " + t);
				}
				return null;
			}
		}
	}

	/** @return number of native open attempts so far (test observation only) */
	static long nativeOpenAttempts() {
		return OPEN_ATTEMPTS.get();
	}

	/** @return number of native handler handles currently open (test observation only) */
	static int openHandleCount() {
		return OPEN_HANDLES.get();
	}

	/**
	 * Open the chain whose version files are {@code paths}, in ascending version
	 * order.
	 * @param paths version file paths, {@code targetVer - origVer} of them
	 * @param targetFileId file ID of the buffer file the chain was applied to
	 * @param targetVer target version
	 * @param origVer older version to reconstruct
	 * @return native handle
	 * @throws IOException if the chain is missing or corrupt
	 */
	long open(String[] paths, long targetFileId, int targetVer, int origVer) throws IOException {
		OPEN_ATTEMPTS.incrementAndGet();
		try (Arena a = Arena.ofConfined()) {
			MemorySegment out = a.allocate(ValueLayout.JAVA_LONG);
			MemorySegment array = a.allocate(ValueLayout.ADDRESS, paths.length);
			for (int i = 0; i < paths.length; i++) {
				array.setAtIndex(ValueLayout.ADDRESS, i, a.allocateFrom(paths[i]));
			}
			check(call(openH, out, array, paths.length, targetFileId, targetVer, origVer),
				"gn_version_handler_open");
			long handle = out.get(ValueLayout.JAVA_LONG, 0);
			if (handle == 0) {
				throw new IOException("gn_version_handler_open: native returned a null handle");
			}
			OPEN_HANDLES.incrementAndGet();
			return handle;
		}
	}

	long getOriginalFileId(long handle) throws IOException {
		try (Arena a = Arena.ofConfined()) {
			MemorySegment out = a.allocate(ValueLayout.JAVA_LONG);
			check(call(originalFileIdH, handle, out),
				"gn_version_handler_get_original_file_id");
			return out.get(ValueLayout.JAVA_LONG, 0);
		}
	}

	int getOriginalBufferCount(long handle) throws IOException {
		try (Arena a = Arena.ofConfined()) {
			MemorySegment out = a.allocate(ValueLayout.JAVA_INT);
			check(call(originalCountH, handle, out),
				"gn_version_handler_get_original_buffer_count");
			return out.get(ValueLayout.JAVA_INT, 0);
		}
	}

	int[] getFreeIndexes(long handle) throws IOException {
		try (Arena a = Arena.ofConfined()) {
			MemorySegment len = a.allocate(ValueLayout.JAVA_INT);
			check(call(freeIndexesH, handle, MemorySegment.NULL, 0, len),
				"gn_version_handler_get_free_indexes");
			int count = len.get(ValueLayout.JAVA_INT, 0);
			if (count < 0 || count > MAX_LIST_COUNT) {
				throw new IOException(
					"gn_version_handler_get_free_indexes: invalid count " + count);
			}
			if (count == 0) {
				return new int[0];
			}
			long bytes = (long) count * Integer.BYTES;
			MemorySegment data = a.allocate(bytes);
			check(call(freeIndexesH, handle, data, count, len),
				"gn_version_handler_get_free_indexes");
			return data.asSlice(0, bytes).toArray(ValueLayout.JAVA_INT);
		}
	}

	/**
	 * First-version-file parameter names in on-disk storage order, including the
	 * reserved {@code ~VF.*} keys.
	 * @param handle native handle
	 * @return names in storage order
	 * @throws IOException if the names cannot be read
	 */
	String[] getOldParameterNames(long handle) throws IOException {
		try (Arena a = Arena.ofConfined()) {
			MemorySegment bytes = a.allocate(ValueLayout.JAVA_INT);
			MemorySegment count = a.allocate(ValueLayout.JAVA_INT);
			check(call(oldParameterNamesH, handle, MemorySegment.NULL, 0, bytes, count),
				"gn_version_handler_get_old_parameter_names");
			int size = bytes.get(ValueLayout.JAVA_INT, 0);
			int names = count.get(ValueLayout.JAVA_INT, 0);
			if (size < 0 || size > MAX_TEXT_BYTES || names < 0 || names > MAX_LIST_COUNT ||
				(names > 0 && size == 0)) {
				throw new IOException(
					"gn_version_handler_get_old_parameter_names: invalid output");
			}
			if (names == 0) {
				return new String[0];
			}
			MemorySegment data = a.allocate(size);
			check(call(oldParameterNamesH, handle, data, size, bytes, count),
				"gn_version_handler_get_old_parameter_names");
			byte[] packed = data.asSlice(0, size).toArray(ValueLayout.JAVA_BYTE);
			// NUL-terminated UTF-8; the count names consume every byte, so the
			// trailing NUL of the last name never produces an empty element.
			String[] result = new String[names];
			int offset = 0;
			for (int i = 0; i < names; i++) {
				int end = offset;
				while (end < packed.length && packed[end] != 0) {
					end++;
				}
				if (end == packed.length) {
					throw new IOException(
						"gn_version_handler_get_old_parameter_names: unterminated name");
				}
				result[i] = new String(packed, offset, end - offset, StandardCharsets.UTF_8);
				offset = end + 1;
			}
			return result;
		}
	}

	int getOldParameter(long handle, String name) throws IOException {
		try (Arena a = Arena.ofConfined()) {
			MemorySegment out = a.allocate(ValueLayout.JAVA_INT);
			check(call(oldParameterH, handle, a.allocateFrom(name), out),
				"gn_version_handler_get_old_parameter");
			return out.get(ValueLayout.JAVA_INT, 0);
		}
	}

	/**
	 * Two-phase original buffer read. With {@code data == null} only the metadata
	 * is fetched; otherwise {@code data.length} must equal the reported size and
	 * the payload is copied into it.
	 * @param handle native handle
	 * @param index original buffer index
	 * @param data payload target, or null for a metadata-only query
	 * @return buffer metadata, or null when the chain never modified the index
	 * @throws IOException if the buffer cannot be read
	 */
	OldBuffer getOldBuffer(long handle, int index, byte[] data) throws IOException {
		try (Arena a = Arena.ofConfined()) {
			MemorySegment sizeOut = a.allocate(ValueLayout.JAVA_INT);
			MemorySegment idOut = a.allocate(ValueLayout.JAVA_INT);
			MemorySegment emptyOut = a.allocate(ValueLayout.JAVA_INT);
			int rc = call(oldBufferH, handle, index, MemorySegment.NULL, 0, sizeOut, idOut,
				emptyOut);
			if (rc == GN_E_NO_SUCH_ELEMENT) {
				lastError(); // consumed: an unmodified index is not an error
				return null;
			}
			check(rc, "gn_version_handler_get_old_buffer");
			OldBuffer meta = new OldBuffer(idOut.get(ValueLayout.JAVA_INT, 0),
				sizeOut.get(ValueLayout.JAVA_INT, 0), emptyOut.get(ValueLayout.JAVA_INT, 0) != 0);
			if (data == null || meta.empty()) {
				return meta;
			}
			int size = meta.size();
			if (size < 0 || size > MAX_BUFFER_BYTES) {
				throw new IOException(
					"gn_version_handler_get_old_buffer: invalid buffer size " + size);
			}
			if (data.length != size) {
				throw new IllegalArgumentException("Bad buffer size");
			}
			MemorySegment payload = a.allocate(size);
			check(call(oldBufferH, handle, index, payload, size, sizeOut, idOut, emptyOut),
				"gn_version_handler_get_old_buffer");
			OldBuffer read = new OldBuffer(idOut.get(ValueLayout.JAVA_INT, 0),
				sizeOut.get(ValueLayout.JAVA_INT, 0), emptyOut.get(ValueLayout.JAVA_INT, 0) != 0);
			if (read.empty() || read.size() != size || read.id() != meta.id()) {
				throw new IOException("version file changed during read");
			}
			MemorySegment.copy(payload, 0, MemorySegment.ofArray(data), 0, size);
			return meta;
		}
	}

	byte[] getForwardModMap(long handle) throws IOException {
		try (Arena a = Arena.ofConfined()) {
			MemorySegment len = a.allocate(ValueLayout.JAVA_INT);
			check(call(forwardModMapH, handle, MemorySegment.NULL, 0, len),
				"gn_version_handler_get_forward_mod_map");
			int size = len.get(ValueLayout.JAVA_INT, 0);
			if (size < 0 || size > MAX_TEXT_BYTES) {
				throw new IOException(
					"gn_version_handler_get_forward_mod_map: invalid length " + size);
			}
			if (size == 0) {
				return new byte[0];
			}
			MemorySegment data = a.allocate(size);
			check(call(forwardModMapH, handle, data, size, len),
				"gn_version_handler_get_forward_mod_map");
			return data.asSlice(0, size).toArray(ValueLayout.JAVA_BYTE);
		}
	}

	/**
	 * Close the native handler. Idempotent; the handle stays owned by the caller so
	 * it can still be disposed.
	 * @param handle native handle
	 * @throws IOException if the native close fails
	 */
	void close(long handle) throws IOException {
		check(call(closeH, handle), "gn_version_handler_close");
		OPEN_HANDLES.decrementAndGet();
	}

	/**
	 * Release the native handler slot. Idempotent and safe after {@link #close(long)}.
	 * @param handle native handle
	 * @throws IOException if the native dispose fails
	 */
	void dispose(long handle) throws IOException {
		check(call(disposeH, handle), "gn_version_handler_dispose");
	}

	/**
	 * Translate a native status code. The message is the verbatim
	 * {@code gn_last_error()} text for error codes which carry one.
	 * @param rc native status code
	 * @param what export name, used only when no text is available
	 * @throws IOException for {@code GN_E_IO} and file access failures
	 */
	private void check(int rc, String what) throws IOException {
		if (rc == GN_OK) {
			return;
		}
		String message = lastError();
		switch (rc) {
			case GN_E_FILE_NOT_FOUND:
				throw new FileNotFoundException(message);
			case GN_E_IO:
				throw new IOException(message);
			case GN_E_ILLEGAL_ARG:
				throw new IllegalArgumentException(message.isEmpty() ? what : message);
			case GN_E_NO_SUCH_ELEMENT:
				throw new NoSuchElementException(message);
			case GN_E_CLOSED:
				throw new ClosedException();
			case GN_E_BAD_HANDLE:
				throw new IllegalStateException(message.isEmpty() ? what : message);
			default:
				throw new RuntimeException(
					message.isEmpty() ? what + ": native error " + rc : message);
		}
	}

	private int call(MethodHandle handle, Object... args) {
		try {
			return (int) handle.invokeWithArguments(args);
		}
		catch (Throwable t) {
			throw new IllegalStateException("native version call failed: " + t, t);
		}
	}

	private String lastError() {
		try {
			MemorySegment p = (MemorySegment) lastErrorH.invokeExact();
			if (p == null || p.address() == 0) {
				return "";
			}
			MemorySegment text = p.reinterpret(4096);
			int n = 0;
			while (n < 4096 && text.get(ValueLayout.JAVA_BYTE, n) != 0) {
				n++;
			}
			return new String(text.asSlice(0, n).toArray(ValueLayout.JAVA_BYTE),
				StandardCharsets.UTF_8);
		}
		catch (Throwable t) {
			return "";
		}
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
			if (file.isFile()) {
				return file;
			}
		}
		try {
			File file = ghidra.framework.Application.getOSFile(DLL_NAME);
			if (file != null && file.isFile()) {
				return file;
			}
		}
		catch (Throwable ignored) {
			// not running inside a Ghidra application
		}
		File local = new File(DLL_NAME).getAbsoluteFile();
		return local.isFile() ? local : null;
	}

	private static boolean verifyBuildId(File dll) throws Exception {
		String expected;
		try (InputStream in = NativeVersionBackend.class.getResourceAsStream(BUILD_ID_RESOURCE)) {
			if (in == null) {
				throw new IOException("missing " + BUILD_ID_RESOURCE);
			}
			Properties properties = new Properties();
			properties.load(in);
			expected = properties.getProperty(BUILD_ID_KEY);
		}
		if (expected == null || expected.isBlank()) {
			throw new IOException("missing native build-id");
		}
		MessageDigest digest = MessageDigest.getInstance("SHA-256");
		try (InputStream in = new FileInputStream(dll)) {
			byte[] bytes = new byte[65536];
			int n;
			while ((n = in.read(bytes)) > 0) {
				digest.update(bytes, 0, n);
			}
		}
		StringBuilder actual = new StringBuilder();
		for (byte b : digest.digest()) {
			actual.append(String.format("%02x", b & 0xff));
		}
		if (!expected.trim().equalsIgnoreCase(actual.toString())) {
			throw new IOException("native build-id mismatch");
		}
		return true;
	}
}
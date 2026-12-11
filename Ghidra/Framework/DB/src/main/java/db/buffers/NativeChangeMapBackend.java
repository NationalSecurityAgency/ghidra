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

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.Properties;

/** FFM client for the nine {@code gn_changemap_*} exports. */
public final class NativeChangeMapBackend {
	private static final String DLL_NAME = "ghidra_native.dll";
	private static final String ENABLED_PROP = "ghidra.db.nativeBufferMgr.enabled";
	private static final String DLL_PROP = "ghidra.db.nativeBufferMgr.dll";
	private static final String DLL_PROP_LEGACY = "ghidra.db.native.buffers.dll";
	private static final String BUILD_ID_RESOURCE = "/ghidra_native_build.properties";
	private static final String BUILD_ID_KEY = "ghidra.native.kernel.sha256";
	private static final int EXPECTED_MAJOR = 1;
	private static final int GN_OK = 0;
	private static final int GN_E_ILLEGAL_STATE = -7;
	private static final int GN_E_CANCELLED = -6;
	private static final int GN_E_CLOSED = -3;
	private static final int GN_E_BAD_HANDLE = -100;
	private static final long MAX_MOD_DATA = 1L << 30;

	private static volatile NativeChangeMapBackend current;
	private final Arena arena;
	private final int abi;
	private final MethodHandle lastErrorH;
	private final MethodHandle createWriteH, openReadH, setParamOrderH, bufferChangedH;
	private final MethodHandle getModDataH, isValidForH, closeH, abortH, disposeH;

	private NativeChangeMapBackend(Arena arena, int abi, SymbolLookup lib) {
		this.arena = arena;
		this.abi = abi;
		Linker linker = Linker.nativeLinker();
		var i32 = ValueLayout.JAVA_INT;
		var i64 = ValueLayout.JAVA_LONG;
		var ptr = ValueLayout.ADDRESS;
		lastErrorH = bind(linker, lib, "gn_last_error", FunctionDescriptor.of(ptr));
		createWriteH = bind(linker, lib, "gn_changemap_create_write",
			FunctionDescriptor.of(i32, ptr, ptr, i64, i64, i32, i64, i64));
		openReadH = bind(linker, lib, "gn_changemap_open_read",
			FunctionDescriptor.of(i32, ptr, ptr, i64, i64));
		setParamOrderH = bind(linker, lib, "gn_changemap_set_param_order",
			FunctionDescriptor.of(i32, i64, ptr, i32));
		bufferChangedH = bind(linker, lib, "gn_changemap_buffer_changed",
			FunctionDescriptor.of(i32, i64, i64, i32));
		getModDataH = bind(linker, lib, "gn_changemap_get_mod_data",
			FunctionDescriptor.of(i32, i64, ptr, i64, ptr));
		isValidForH = bind(linker, lib, "gn_changemap_is_valid_for",
			FunctionDescriptor.of(i32, i64, i64, ptr));
		closeH = bind(linker, lib, "gn_changemap_close", FunctionDescriptor.of(i32, i64, ptr));
		abortH = bind(linker, lib, "gn_changemap_abort", FunctionDescriptor.of(i32, i64));
		disposeH = bind(linker, lib, "gn_changemap_dispose", FunctionDescriptor.of(i32, i64));
	}

	/** Load once under the L0 switch; absence or ABI mismatch disables the facade. */
	public static NativeChangeMapBackend tryLoad() {
		if (!enabled()) {
			return null;
		}
		NativeChangeMapBackend loaded = current;
		if (loaded != null) {
			return loaded;
		}
		synchronized (NativeChangeMapBackend.class) {
			if (!enabled()) {
				return null;
			}
			if (current != null) {
				return current;
			}
			Arena a = null;
			try {
				File dll = locateDll();
				if (dll == null || !verifyBuildId(dll)) {
					return null;
				}
				a = Arena.ofShared();
				SymbolLookup lib = SymbolLookup.libraryLookup(dll.toPath(), a);
				MethodHandle abiH = Linker.nativeLinker().downcallHandle(
					lib.find("gn_abi_version").orElseThrow(), FunctionDescriptor.of(ValueLayout.JAVA_INT));
				int version = (int) abiH.invokeExact();
				if ((version >>> 16) != EXPECTED_MAJOR) {
					throw new IllegalStateException("ABI major mismatch: " + version);
				}
				current = new NativeChangeMapBackend(a, version, lib);
				Msg.info(NativeChangeMapBackend.class, "L1-B1 native change-map backend ACTIVE");
				return current;
			}
			catch (Throwable t) {
				if (a != null) {
					try { a.close(); } catch (Throwable ignored) { }
				}
				System.err.println("WARN native-db: native change-map backend disabled: " + t);
				return null;
			}
		}
	}

	public long createWrite(File file, long oldId, int oldCount, int oldVersion,
			long newId, int newCount) throws IOException {
		try (Arena a = Arena.ofConfined()) {
			MemorySegment out = a.allocate(ValueLayout.JAVA_LONG);
			int rc = call(createWriteH, out, a.allocateFrom(file.getAbsolutePath()), oldId,
				oldCount, oldVersion, newId, newCount);
			check(rc, "gn_changemap_create_write");
			long handle = out.get(ValueLayout.JAVA_LONG, 0);
			if (handle == 0) {
				throw new IOException("gn_changemap_create_write: native returned a null handle");
			}
			return handle;
		}
	}

	public long openRead(File file, long targetId, int targetCount) throws IOException {
		try (Arena a = Arena.ofConfined()) {
			MemorySegment out = a.allocate(ValueLayout.JAVA_LONG);
			int rc = call(openReadH, out, a.allocateFrom(file.getAbsolutePath()), targetId, targetCount);
			check(rc, "gn_changemap_open_read");
			long handle = out.get(ValueLayout.JAVA_LONG, 0);
			if (handle == 0) {
				throw new IOException("gn_changemap_open_read: native returned a null handle");
			}
			return handle;
		}
	}

	/** {@code names} must be Java Hashtable.keys() enumeration order, never sorted. */
	public void setParamOrder(long handle, String[] names) throws IOException {
		try (Arena a = Arena.ofConfined()) {
			int bytes = 1;
			for (String name : names) {
				bytes += StandardCharsets.UTF_8.encode(name).remaining() + 1;
			}
			MemorySegment packed = a.allocate(bytes);
			long offset = 0;
			for (String name : names) {
				java.nio.ByteBuffer encodedName = StandardCharsets.UTF_8.encode(name);
				byte[] encoded = new byte[encodedName.remaining()];
				encodedName.get(encoded);
				MemorySegment.copy(encoded, 0, packed, ValueLayout.JAVA_BYTE, offset, encoded.length);
				offset += encoded.length;
				packed.set(ValueLayout.JAVA_BYTE, offset, (byte) 0);
				offset++;
			}
			check(call(setParamOrderH, handle, packed, names.length), "gn_changemap_set_param_order");
		}
	}

	public void bufferChanged(long handle, int index, boolean empty) throws IOException {
		check(call(bufferChangedH, handle, index, empty ? 1 : 0), "gn_changemap_buffer_changed");
	}

	public byte[] getModData(long handle) throws IOException {
		try (Arena a = Arena.ofConfined()) {
			MemorySegment len = a.allocate(ValueLayout.JAVA_LONG);
			check(call(getModDataH, handle, MemorySegment.NULL, 0L, len), "gn_changemap_get_mod_data");
			long size = len.get(ValueLayout.JAVA_LONG, 0);
			if (size < 0 || size > MAX_MOD_DATA) {
				throw new IOException("gn_changemap_get_mod_data: invalid length " + size);
			}
			if (size == 0) {
				return new byte[0];
			}
			MemorySegment data = a.allocate(size);
			check(call(getModDataH, handle, data, size, len), "gn_changemap_get_mod_data");
			return data.asSlice(0, size).toArray(ValueLayout.JAVA_BYTE);
		}
	}

	public boolean isValidFor(long handle, long targetId) throws IOException {
		try (Arena a = Arena.ofConfined()) {
			MemorySegment valid = a.allocate(ValueLayout.JAVA_INT);
			check(call(isValidForH, handle, targetId, valid), "gn_changemap_is_valid_for");
			return valid.get(ValueLayout.JAVA_INT, 0) != 0;
		}
	}

	/** Native close mirrors tmp+rename and swallows cancellation. */
	public void close(long handle) throws IOException {
		check(call(closeH, handle, MemorySegment.NULL), "gn_changemap_close");
	}

	public void abort(long handle) throws IOException {
		check(call(abortH, handle), "gn_changemap_abort");
	}

	public void dispose(long handle) throws IOException {
		check(call(disposeH, handle), "gn_changemap_dispose");
	}

	public int abiVersion() { return abi; }

	private int call(MethodHandle handle, Object... args) {
		try {
			return (int) handle.invokeWithArguments(args);
		}
		catch (Throwable t) {
			throw new IllegalStateException("native change-map call failed: " + t, t);
		}
	}

	private void check(int rc, String what) throws IOException {
		if (rc == GN_OK || rc == GN_E_CANCELLED) {
			return;
		}
		String message = lastError();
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
			return new String(text.asSlice(0, n).toArray(ValueLayout.JAVA_BYTE), StandardCharsets.UTF_8);
		}
		catch (Throwable t) { return ""; }
	}

	private static MethodHandle bind(Linker linker, SymbolLookup lib, String name,
			FunctionDescriptor descriptor) {
		return linker.downcallHandle(lib.find(name).orElseThrow(
			() -> new IllegalStateException("missing symbol: " + name)), descriptor);
	}

	private static boolean enabled() {
		String value = System.getProperty(ENABLED_PROP);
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
		try (InputStream in = NativeChangeMapBackend.class.getResourceAsStream(BUILD_ID_RESOURCE)) {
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
}

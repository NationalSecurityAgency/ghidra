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
import java.io.InputStream;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.lang.ref.Cleaner;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.util.Properties;

import ghidra.framework.Application;
import ghidra.util.Msg;

/**
 * FFM client for the {@code gn_addr_map_*} exports (UC-C1). This class owns no
 * address-map state: it forwards an immutable snapshot supplied by
 * {@code AddressMapDB} and returns primitives. The Rust side owns the key
 * arithmetic, the base-address search and the range splitting.
 * <p>
 * The feature is gated by {@code ghidra.db.nativeAddressMap.enabled} (default
 * false); when the switch is off, or the DLL/build-id/symbols are unavailable,
 * {@link #get()} returns {@code null} and the Java {@code AddressMapDB} path is
 * used unchanged. Once a snapshot is open, a forwarding failure is an exception;
 * there is no per-call fallback.
 */
public final class NativeAddressMap {

	public static final int OP_CREATE = 0;
	public static final int OP_MATCH = 1;
	public static final int OP_MATCH_OR_NEXT = 2;
	public static final int OP_MATCH_OR_PREVIOUS = 3;

	public static final int STATUS_OK = 0;
	public static final int STATUS_NEED_CREATE = 1;
	public static final int STATUS_INVALID = 2;
	public static final int STATUS_ILLEGAL_CLASS = 3;

	public static final int DESC_FLAG_HASH = 1 << 0;
	public static final int DESC_FLAG_OLD_NAMESPACE = 1 << 1;
	public static final int DESC_FLAG_EXT_FROM = 1 << 2;
	public static final int DESC_FLAG_MEMORY = 1 << 3;

	public static final int DECODE_FLAG_TRUNCATED = 1 << 0;
	public static final int DECODE_FLAG_EXT_FROM = 1 << 1;

	public static final int KIND_OLD = 0;
	public static final int KIND_ABSOLUTE = 1;
	public static final int KIND_RELOCATABLE = 2;
	public static final int KIND_REGISTER = 3;
	public static final int KIND_STACK = 4;
	public static final int KIND_EXTERNAL = 5;
	public static final int KIND_VARIABLE = 6;
	public static final int KIND_HASH = 7;
	public static final int KIND_NO_ADDRESS = 15;

	private static final String DLL_NAME = "ghidra_native.dll";
	private static final String ENABLED_PROP = "ghidra.db.nativeAddressMap.enabled";
	private static final String DLL_PROP = "ghidra.db.nativeAddressMap.dll";
	private static final String DLL_PROP_SHARED = "ghidra.db.nativeBufferMgr.dll";
	private static final String DLL_PROP_LEGACY = "ghidra.db.native.buffers.dll";
	private static final String BUILD_ID_RESOURCE = "/ghidra_native_build.properties";
	private static final String BUILD_ID_KEY = "ghidra.native.kernel.sha256";
	private static final int EXPECTED_MAJOR = 1;
	private static final int GN_OK = 0;

	private static final Cleaner CLEANER = Cleaner.create();
	private static volatile Loader loader;
	private static volatile boolean loadAttempted;

	private final MethodHandle openH;
	private final MethodHandle reloadH;
	private final MethodHandle encodeH;
	private final MethodHandle encodeAbsoluteH;
	private final MethodHandle decodeH;
	private final MethodHandle keyRangeH;
	private final MethodHandle closeH;

	private NativeAddressMap(Loader loader) {
		this.openH = loader.openH;
		this.reloadH = loader.reloadH;
		this.encodeH = loader.encodeH;
		this.encodeAbsoluteH = loader.encodeAbsoluteH;
		this.decodeH = loader.decodeH;
		this.keyRangeH = loader.keyRangeH;
		this.closeH = loader.closeH;
	}

	/** @return true when the feature switch is on (the DLL may still be absent) */
	public static boolean isRequested() {
		return Boolean.getBoolean(ENABLED_PROP);
	}

	/**
	 * @return the loaded client, or {@code null} when the switch is off, the DLL
	 *         cannot be found, the build-id does not match or a symbol is missing
	 */
	public static NativeAddressMap get() {
		if (!isRequested()) {
			return null;
		}
		Loader current = loader;
		if (current != null) {
			return current.client;
		}
		synchronized (NativeAddressMap.class) {
			if (loader == null && !loadAttempted) {
				loadAttempted = true;
				loader = load();
			}
			return loader == null ? null : loader.client;
		}
	}

	private static Loader load() {
		Arena arena = null;
		try {
			File dll = locateDll();
			if (dll == null) {
				Msg.debug(NativeAddressMap.class, "native address map: DLL not found");
				return null;
			}
			if (!verifyBuildId(dll)) {
				Msg.debug(NativeAddressMap.class,
					"native address map: build-id mismatch for " + dll);
				return null;
			}
			arena = Arena.ofShared();
			SymbolLookup symbols = SymbolLookup.libraryLookup(dll.toPath(), arena);
			MethodHandle abiH = bind(symbols, "gn_abi_version",
				FunctionDescriptor.of(ValueLayout.JAVA_INT));
			int abi = (int) abiH.invokeExact();
			if ((abi >>> 16) != EXPECTED_MAJOR) {
				Msg.debug(NativeAddressMap.class, "native address map: wrong ABI 0x" +
					Integer.toHexString(abi) + " in " + dll);
				arena.close();
				return null;
			}
			Loader loaded = new Loader(arena, symbols);
			Msg.info(NativeAddressMap.class,
				"native address map ACTIVE dll=" + dll.getAbsolutePath() + " abi=0x" +
					Integer.toHexString(abi));
			return loaded;
		}
		catch (Throwable t) {
			Msg.debug(NativeAddressMap.class, "native address map load failed: " + t);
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
		// A caller-supplied hash lets tests point at a freshly built DLL without
		// rewriting the packaged resource. Production leaves this unset and uses
		// the build-id resource, which is the only compatibility claim.
		String expected = System.getProperty("ghidra.db.nativeAddressMap.expectedSha256");
		if (expected == null || expected.isBlank()) {
			expected = readExpectedBuildId();
		}
		if (expected == null) {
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
			return false;
		}
	}

	private static String readExpectedBuildId() {
		try (InputStream in = NativeAddressMap.class.getResourceAsStream(BUILD_ID_RESOURCE)) {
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

	/** Open a snapshot. The caller owns the returned handle. */
	public Handle open(byte[] snapshot) {
		try (Arena arena = Arena.ofConfined()) {
			MemorySegment blob = copyToNative(arena, snapshot);
			MemorySegment out = arena.allocate(ValueLayout.JAVA_LONG);
			int rc = (int) openH.invokeExact(blob, snapshot.length, out);
			check(rc, "gn_addr_map_open");
			return new Handle(this, out.get(ValueLayout.JAVA_LONG, 0));
		}
		catch (RuntimeException e) {
			throw e;
		}
		catch (Throwable t) {
			throw new IllegalStateException("native address map open failed: " + t, t);
		}
	}

	private static MemorySegment copyToNative(Arena arena, byte[] bytes) {
		MemorySegment segment = arena.allocate(bytes.length, 1);
		MemorySegment.copy(bytes, 0, segment, ValueLayout.JAVA_BYTE, 0, bytes.length);
		return segment;
	}

	private void check(int rc, String operation) {
		if (rc == GN_OK) {
			return;
		}
		String message = operation + " failed: " + rc;
		throw new IllegalStateException(message);
	}

	/** One open snapshot. Thread-safe through the caller's synchronization. */
	public static final class Handle {

		private final NativeAddressMap owner;
		private final Cleaner.Cleanable cleanable;
		private long id;

		private Handle(NativeAddressMap owner, long id) {
			this.owner = owner;
			this.id = id;
			this.cleanable = CLEANER.register(this, new CloseAction(owner.closeH, id));
		}

		/** Replace the snapshot after a base-address or image-base change. */
		public void reload(byte[] snapshot) {
			try (Arena arena = Arena.ofConfined()) {
				MemorySegment blob = copyToNative(arena, snapshot);
				int rc = (int) owner.reloadH.invokeExact(id, blob, snapshot.length);
				owner.check(rc, "gn_addr_map_reload");
			}
			catch (RuntimeException e) {
				throw e;
			}
			catch (Throwable t) {
				throw new IllegalStateException("native address map reload failed: " + t, t);
			}
		}

		/** Relative encoding ({@code AddressMapDB.getKey}). */
		public KeyResult encode(Desc desc, int indexOperation) {
			return encode(owner.encodeH, desc, indexOperation, "gn_addr_map_encode");
		}

		/** Absolute encoding ({@code AddressMapDB.getAbsoluteEncoding}). */
		public KeyResult encodeAbsolute(Desc desc, int indexOperation) {
			return encode(owner.encodeAbsoluteH, desc, indexOperation,
				"gn_addr_map_encode_absolute");
		}

		private KeyResult encode(MethodHandle method, Desc desc, int indexOperation,
				String operation) {
			try (Arena arena = Arena.ofConfined()) {
				MemorySegment outKey = arena.allocate(ValueLayout.JAVA_LONG);
				MemorySegment outStatus = arena.allocate(ValueLayout.JAVA_INT);
				int rc = (int) method.invokeExact(id, desc.rank, desc.type, desc.offset,
					desc.flags, desc.namespace, indexOperation, outKey, outStatus);
				owner.check(rc, operation);
				return new KeyResult(outStatus.get(ValueLayout.JAVA_INT, 0),
					outKey.get(ValueLayout.JAVA_LONG, 0));
			}
			catch (RuntimeException e) {
				throw e;
			}
			catch (Throwable t) {
				throw new IllegalStateException("native address map encode failed: " + t, t);
			}
		}

		/** Decode one key. The shell constructs the {@code Address}. */
		public Decoded decode(long key) {
			try (Arena arena = Arena.ofConfined()) {
				MemorySegment outOffset = arena.allocate(ValueLayout.JAVA_LONG);
				MemorySegment outKind = arena.allocate(ValueLayout.JAVA_INT);
				MemorySegment outBaseIndex = arena.allocate(ValueLayout.JAVA_INT);
				MemorySegment outNamespace = arena.allocate(ValueLayout.JAVA_LONG);
				MemorySegment outFlags = arena.allocate(ValueLayout.JAVA_INT);
				int rc = (int) owner.decodeH.invokeExact(id, key, outOffset, outKind,
					outBaseIndex, outNamespace, outFlags);
				owner.check(rc, "gn_addr_map_decode");
				Decoded decoded = new Decoded();
				decoded.offset = outOffset.get(ValueLayout.JAVA_LONG, 0);
				decoded.kind = outKind.get(ValueLayout.JAVA_INT, 0);
				decoded.baseIndex = outBaseIndex.get(ValueLayout.JAVA_INT, 0);
				decoded.namespace = outNamespace.get(ValueLayout.JAVA_LONG, 0);
				decoded.flags = outFlags.get(ValueLayout.JAVA_INT, 0);
				return decoded;
			}
			catch (RuntimeException e) {
				throw e;
			}
			catch (Throwable t) {
				throw new IllegalStateException("native address map decode failed: " + t, t);
			}
		}

		/** Key ranges of one address range. */
		public long[][] keyRanges(Desc start, Desc end, boolean absolute) {
			try (Arena arena = Arena.ofConfined()) {
				MemorySegment count = arena.allocate(ValueLayout.JAVA_INT);
				int rc = (int) owner.keyRangeH.invokeExact(id,
					start.rank, start.type, start.offset, start.flags, start.namespace,
					end.rank, end.type, end.offset, end.flags, end.namespace,
					(byte) (absolute ? 1 : 0), MemorySegment.NULL, 0, count);
				owner.check(rc, "gn_addr_map_key_range(count)");
				int pairs = count.get(ValueLayout.JAVA_INT, 0);
				long[][] result = new long[pairs][];
				if (pairs == 0) {
					return result;
				}
				MemorySegment out = arena.allocate(ValueLayout.JAVA_LONG, (long) pairs * 2);
				rc = (int) owner.keyRangeH.invokeExact(id,
					start.rank, start.type, start.offset, start.flags, start.namespace,
					end.rank, end.type, end.offset, end.flags, end.namespace,
					(byte) (absolute ? 1 : 0), out, pairs * 2, count);
				owner.check(rc, "gn_addr_map_key_range(fill)");
				for (int i = 0; i < pairs; i++) {
					result[i] = new long[] {
						out.get(ValueLayout.JAVA_LONG, i * 16L),
						out.get(ValueLayout.JAVA_LONG, i * 16L + 8)
					};
				}
				return result;
			}
			catch (RuntimeException e) {
				throw e;
			}
			catch (Throwable t) {
				throw new IllegalStateException("native address map key range failed: " + t, t);
			}
		}

		/** Close the native slot. Idempotent. */
		public void close() {
			if (id != 0) {
				id = 0;
				cleanable.clean();
			}
		}
	}

	private static final class CloseAction implements Runnable {
		private final MethodHandle closeH;
		private final long id;

		CloseAction(MethodHandle closeH, long id) {
			this.closeH = closeH;
			this.id = id;
		}

		@Override
		public void run() {
			try {
				closeH.invokeExact(id);
			}
			catch (Throwable t) {
				// the process is shutting down or the handle is already gone
			}
		}
	}

	private static final class Loader {
		final Arena arena;
		final NativeAddressMap client;
		final MethodHandle openH;
		final MethodHandle reloadH;
		final MethodHandle encodeH;
		final MethodHandle encodeAbsoluteH;
		final MethodHandle decodeH;
		final MethodHandle keyRangeH;
		final MethodHandle closeH;

		Loader(Arena arena, SymbolLookup symbols) {
			this.arena = arena;
			this.openH = bind(symbols, "gn_addr_map_open",
				FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS,
					ValueLayout.JAVA_INT, ValueLayout.ADDRESS));
			this.reloadH = bind(symbols, "gn_addr_map_reload",
				FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
					ValueLayout.ADDRESS, ValueLayout.JAVA_INT));
			this.encodeH = bind(symbols, "gn_addr_map_encode",
				FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
					ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
					ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG, ValueLayout.JAVA_INT,
					ValueLayout.ADDRESS, ValueLayout.ADDRESS));
			this.encodeAbsoluteH = bind(symbols, "gn_addr_map_encode_absolute",
				FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
					ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
					ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG, ValueLayout.JAVA_INT,
					ValueLayout.ADDRESS, ValueLayout.ADDRESS));
			this.decodeH = bind(symbols, "gn_addr_map_decode",
				FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
					ValueLayout.JAVA_LONG, ValueLayout.ADDRESS, ValueLayout.ADDRESS,
					ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.ADDRESS));
			this.keyRangeH = bind(symbols, "gn_addr_map_key_range",
				FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
					ValueLayout.JAVA_INT, ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG,
					ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG, ValueLayout.JAVA_INT,
					ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG, ValueLayout.JAVA_INT,
					ValueLayout.JAVA_LONG, ValueLayout.JAVA_BYTE, ValueLayout.ADDRESS,
					ValueLayout.JAVA_INT, ValueLayout.ADDRESS));
			this.closeH = bind(symbols, "gn_addr_map_close",
				FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_LONG));
			this.client = new NativeAddressMap(this);
		}
	}

	/** Primitive address descriptor crossing the ABI. */
	public static final class Desc {
		public int rank;
		public int type;
		public long offset;
		public int flags;
		public long namespace;
	}

	/** Result of an encode call. */
	public static final class KeyResult {
		public final int status;
		public final long key;

		public KeyResult(int status, long key) {
			this.status = status;
			this.key = key;
		}
	}

	/** Primitive decode result; the shell builds the {@code Address}. */
	public static final class Decoded {
		public int kind;
		public int baseIndex = -1;
		public long offset;
		public long namespace;
		public int flags;
	}
}

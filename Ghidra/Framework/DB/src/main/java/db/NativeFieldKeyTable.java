/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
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
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.nio.charset.StandardCharsets;

import db.buffers.BufferMgr;
import ghidra.util.Msg;

/**
 * LS-3 T2 (DA134): a kernel handle over one variable-string field-key
 * (index backing) table, for maintaining its entries from
 * {@link FieldIndexTable} instead of the Java B-tree.
 * <p>
 * The caller owns root bookkeeping: every write returns the (possibly
 * new, post-split) root buffer id, and the caller mirrors it into the
 * backing table's persisted record. Opening is by root id, exactly like
 * the read-side {@link NativeRawKeyCursor}; a {@code null} result means
 * "stay on Java" for any reason (no DLL, no native manager, kernel
 * refusal) and is never an error worth failing the write over.
 * <p>
 * Bodies are always empty here -- index records carry no fields -- so
 * the put path passes a null body pointer with length 0.
 */
final class NativeFieldKeyTable implements AutoCloseable {

	private static final String DLL_NAME = "ghidra_native.dll";
	private static final String BUILD_ID_RESOURCE = "/ghidra_native_build.properties";

	private static final int GN_OK = 0;

	private final long table;
	private int rootBufferId;
	private boolean closed;

	// Perfopt (third cut): reusable downcall scratch. Shared (not confined):
	// FieldIndexTable maintenance is NOT single-threaded -- the writer is
	// opened on one thread and driven from others (analysis worker pools),
	// and a confined Arena throws WrongThreadException there (observed
	// 2026-12-13: 719-1056 maintenance fallbacks/leg). A shared Arena has no
	// owner thread, so the scratch segments stay usable from any thread;
	// invokeExact consumes the key bytes synchronously and the caller runs
	// under DBHandle lock, so no segment is ever live across two calls.
	private final Arena scratch;
	private MemorySegment keySeg;
	private int keySegCapacity;
	private final MemorySegment outRoot;
	private final MemorySegment outResult;

	private NativeFieldKeyTable(long table, int rootBufferId) {
		this.table = table;
		this.rootBufferId = rootBufferId;
		this.scratch = Arena.ofShared();
		this.outRoot = scratch.allocate(ValueLayout.JAVA_INT);
		this.outResult = scratch.allocate(ValueLayout.JAVA_BYTE);
	}

	int rootBufferId() {
		return rootBufferId;
	}

	/**
	 * Open a kernel handle over the field-key table rooted at
	 * {@code rootBufferId} (negative for a new, empty table).
	 * @return the handle, or null when the native path is unavailable
	 */
	static NativeFieldKeyTable open(BufferMgr bmgr, int rootBufferId, byte keyType,
			int schemaVersion) {
		Loader loader = load();
		if (loader == null) {
			return null;
		}
		long bmgrHandle = bmgr == null ? 0 : bmgr.getNativeHandle();
		if (bmgrHandle == 0) {
			return null;
		}
		Arena arena = Arena.ofConfined();
		try {
			MemorySegment outTable = arena.allocate(ValueLayout.JAVA_LONG);
			int rc;
			try {
				rc = (int) loader.openH.invokeExact(bmgrHandle, rootBufferId, keyType,
					schemaVersion, MemorySegment.NULL, 0, outTable);
			}
			catch (Throwable t) {
				Msg.debug(NativeFieldKeyTable.class,
					"gn_table_open (field-key) failed: " + t);
				return null;
			}
			if (rc != GN_OK) {
				Msg.debug(NativeFieldKeyTable.class,
					"gn_table_open (field-key) refused: " + loader.message(rc));
				return null;
			}
			long table = outTable.get(ValueLayout.JAVA_LONG, 0);
			if (table == 0) {
				return null;
			}
			return new NativeFieldKeyTable(table, rootBufferId);
		}
		finally {
			arena.close();
		}
	}

	/**
	 * Insert one index entry (empty body).
	 * @param keyBytes full stored key encoding {@code [len][value][pk]}
	 * @return the root id after the insert (may differ after a split)
	 * @throws IOException if the kernel refuses or the downcall fails
	 */
	int put(byte[] keyBytes) throws IOException {
		Loader loader = load();
		int rc;
		try {
			rc = (int) loader.putFieldkeyH.invokeExact(table, keySegment(keyBytes),
				keyBytes.length, MemorySegment.NULL, 0, outRoot, outResult);
		}
		catch (Throwable t) {
			throw abiFailure(loader, "gn_table_put_fieldkey", t);
		}
		check(loader, rc, "gn_table_put_fieldkey");
		rootBufferId = outRoot.get(ValueLayout.JAVA_INT, 0);
		return rootBufferId;
	}

	/** Key scratch segment, grown on demand and reused across downcalls. */
	private MemorySegment keySegment(byte[] keyBytes) {
		if (keySeg == null || keyBytes.length > keySegCapacity) {
			keySeg = scratch.allocate(keyBytes.length);
			keySegCapacity = keyBytes.length;
		}
		MemorySegment.copy(MemorySegment.ofArray(keyBytes), 0, keySeg, 0, keyBytes.length);
		return keySeg;
	}

	/**
	 * Delete one index entry.
	 * @param keyBytes full stored key encoding {@code [len][value][pk]}
	 * @return the root id after the delete
	 * @throws IOException if the kernel refuses or the downcall fails
	 */
	int delete(byte[] keyBytes) throws IOException {
		Loader loader = load();
		int rc;
		try {
			rc = (int) loader.deleteFieldkeyH.invokeExact(table, keySegment(keyBytes),
				keyBytes.length, outRoot, outResult);
		}
		catch (Throwable t) {
			throw abiFailure(loader, "gn_table_delete_fieldkey", t);
		}
		check(loader, rc, "gn_table_delete_fieldkey");
		rootBufferId = outRoot.get(ValueLayout.JAVA_INT, 0);
		return rootBufferId;
	}

	@Override
	public void close() {
		if (closed) {
			return;
		}
		closed = true;
		try {
			Loader loader = load();
			if (loader != null && table != 0) {
				try {
					loader.closeH.invokeExact(table);
				}
				catch (Throwable t) {
					Msg.debug(NativeFieldKeyTable.class,
						"gn_table_close (field-key) failed: " + t);
				}
			}
		}
		finally {
			try {
				scratch.close();
			}
			catch (Throwable t) {
				Msg.debug(NativeFieldKeyTable.class, "field-key scratch close failed: " + t);
			}
		}
	}

	private static void check(Loader loader, int rc, String call) throws IOException {
		if (rc != GN_OK) {
			throw new IOException(call + " failed: " + loader.message(rc));
		}
	}

	private static IOException abiFailure(Loader loader, String call, Throwable t) {
		return new IOException(call + " native invocation failed (" + loader.dllPath +
			"): " + t, t);
	}

	/* ==================== loading ==================== */

	private static Loader lib;
	private static boolean loadAttempted;

	private static Loader load() {
		if (!loadAttempted) {
			synchronized (NativeFieldKeyTable.class) {
				if (!loadAttempted) {
					lib = loadLib();
					loadAttempted = true;
				}
			}
		}
		return lib;
	}

	private static Loader loadLib() {
		Arena arena = null;
		try {
			File dll = NativeDll.locate(DLL_NAME);
			if (dll == null || !NativeDll.verifyBuildId(dll, BUILD_ID_RESOURCE)) {
				Msg.debug(NativeFieldKeyTable.class,
					"LS-3 native field-key table: no usable DLL, staying on the Java path");
				return null;
			}
			arena = Arena.ofShared();
			SymbolLookup symbols = SymbolLookup.libraryLookup(dll.toPath(), arena);
			return new Loader(dll.getAbsolutePath(), symbols);
		}
		catch (Throwable t) {
			Msg.debug(NativeFieldKeyTable.class, "LS-3 native field-key table load failed: " + t);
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

	/** Downcall handles of the field-key write exports; one per DLL lifetime. */
	private static final class Loader {
		final String dllPath;
		final MethodHandle lastErrorH;
		final MethodHandle openH;
		final MethodHandle closeH;
		final MethodHandle putFieldkeyH;
		final MethodHandle deleteFieldkeyH;

		Loader(String dllPath, SymbolLookup symbols) {
			this.dllPath = dllPath;
			ValueLayout.OfInt i32 = ValueLayout.JAVA_INT;
			ValueLayout.OfLong i64 = ValueLayout.JAVA_LONG;
			ValueLayout.OfByte u8 = ValueLayout.JAVA_BYTE;
			var ptr = ValueLayout.ADDRESS;

			this.lastErrorH = NativeDll.bind(symbols, "gn_last_error",
				FunctionDescriptor.of(ptr));
			this.openH = NativeDll.bind(symbols, "gn_table_open",
				FunctionDescriptor.of(i32, i64, i32, u8, i32, ptr, i32, ptr));
			this.closeH = NativeDll.bind(symbols, "gn_table_close",
				FunctionDescriptor.of(i32, i64));
			this.putFieldkeyH = NativeDll.bind(symbols, "gn_table_put_fieldkey",
				FunctionDescriptor.of(i32, i64, ptr, i32, ptr, i32, ptr, ptr));
			this.deleteFieldkeyH = NativeDll.bind(symbols, "gn_table_delete_fieldkey",
				FunctionDescriptor.of(i32, i64, ptr, i32, ptr, ptr));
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

		String message(int rc) {
			return "error " + rc + (lastError().isEmpty() ? "" : ": " + lastError());
		}
	}
}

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
import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

import db.buffers.BufferMgr;
import ghidra.util.Msg;

/**
 * LS-4 M1: a raw-key cursor over one index backing table.
 * <p>
 * An index table's key is an {@link IndexField} - the indexed value followed by
 * the primary key - so {@code gn_table_iter_*} (one {@code int64_t} key per
 * entry) rejects it with {@code GN_E_ILLEGAL_ARG}. {@code gn_table_raw_iter_*}
 * hands the node's own bytes back instead; this class owns the two handles
 * (table and cursor) and parses the page format
 * {@code [keyLen:uint32][key][bodyLen:int32][body]}, all big-endian.
 * <p>
 * One cursor walks one direction, matching the kernel's contract: a page
 * requested in the other direction is refused rather than silently served.
 * Bidirectional Java iterators therefore open a second cursor when they step
 * backwards (see {@code db.NativeIndexFieldIterator}).
 * <p>
 * {@code gn_table_iter_close} is not idempotent, so {@link #close()} closes the
 * cursor exactly once and then closes and disposes the table handle.
 */
final class NativeRawKeyCursor implements AutoCloseable {

	private static final String DLL_NAME = "ghidra_native.dll";
	private static final String BUILD_ID_RESOURCE = "/ghidra_native_build.properties";

	private static final int GN_OK = 0;
	private static final int GN_E_ILLEGAL_ARG = -4;
	private static final int GN_E_BUFFER_TOO_SMALL = -9;

	private static final byte DIRECTION_FORWARD = 0;
	private static final byte DIRECTION_REVERSE = 1;

	/** Bound flags of {@code gn_table_raw_iter_open_range}. */
	static final byte UNBOUNDED = 0;
	static final byte INCLUSIVE = 1;
	static final byte EXCLUSIVE = 2;

	private static final int PAGE_BYTES = 4096;
	private static final int PAGE_BYTES_MAX = 1 << 20;

	/**
	 * Big-endian i32 that does not assume alignment: a page entry is {@code [len][key][len][body]},
	 * so the second length sits at 4 + key length, which is unaligned for any key whose width is
	 * not a multiple of four (a one-byte {@code ByteField} key, for example).
	 */
	private static final ValueLayout.OfInt I32_BE = ValueLayout.JAVA_INT.withOrder(ByteOrder.BIG_ENDIAN)
			.withByteAlignment(1);

	private static Loader lib;
	private static boolean loadAttempted;

	private final Arena arena;
	private final long table;
	private final List<byte[]> pageKeys = new ArrayList<>();

	/** Set via {@link #openForTable(long, byte[])}: the table handle is owned by
	 * the caller (FieldIndexTable's cached point-query handle) and close()
	 * releases only the cursor (Perfopt third cut). */
	private final boolean sharedTable;

	private final byte direction;

	private long cursor;
	private MemorySegment page;
	private MemorySegment pageEntries;
	private MemorySegment pageBytes;
	private int pageIndex;
	private boolean closed;

	private NativeRawKeyCursor(Arena arena, long table, long cursor, boolean descending) {
		this(arena, table, cursor, descending, false);
	}

	private NativeRawKeyCursor(Arena arena, long table, long cursor, boolean descending,
			boolean sharedTable) {
		this.arena = arena;
		this.table = table;
		this.cursor = cursor;
		this.direction = descending ? DIRECTION_REVERSE : DIRECTION_FORWARD;
		this.sharedTable = sharedTable;
	}

	/**
	 * Open a bounded range cursor on an already-open table handle (Perfopt
	 * third cut). Skips the per-call {@code gn_table_open} the one-shot
	 * {@link #open} performs; the caller owns the table handle and must close
	 * it. The cursor's own Arena still holds the bound-segment scratch.
	 * @param table already-open table handle
	 * @param min lower bound bytes, null for no bound
	 * @param minFlags {@link #UNBOUNDED}, {@link #INCLUSIVE} or {@link #EXCLUSIVE}
	 * @param max upper bound bytes, null for no bound
	 * @param maxFlags as above
	 * @param descending true to scan from the last key down
	 * @return an open cursor sharing the table handle
	 * @throws IOException if the kernel refuses the open
	 */
	static NativeRawKeyCursor openForTable(long table, byte[] min, byte minFlags, byte[] max,
			byte maxFlags, boolean descending) throws IOException {
		Loader loader = load();
		if (loader == null) {
			throw new IOException("native raw-key cursor is unavailable (DLL, build-id or symbol missing)");
		}
		if (table == 0) {
			throw new IOException("openForTable needs an open table handle");
		}
		Arena arena = Arena.ofConfined();
		long cursor = 0;
		try {
			MemorySegment outCursor = arena.allocate(ValueLayout.JAVA_LONG);
			MemorySegment minSeg = min == null ? MemorySegment.NULL
					: arena.allocateFrom(ValueLayout.JAVA_BYTE, min);
			MemorySegment maxSeg = max == null ? MemorySegment.NULL
					: arena.allocateFrom(ValueLayout.JAVA_BYTE, max);
			int rc;
			try {
				if (min == null && max == null) {
					rc = descending
							? (int) loader.rawIterOpenReverseH.invokeExact(table, outCursor)
							: (int) loader.rawIterOpenH.invokeExact(table, outCursor);
				}
				else {
					rc = (int) loader.rawIterOpenRangeH.invokeExact(table, minSeg,
						min == null ? 0 : min.length, minFlags, maxSeg,
						max == null ? 0 : max.length, maxFlags,
						descending ? DIRECTION_REVERSE : DIRECTION_FORWARD, outCursor);
				}
			}
			catch (Throwable t) {
				throw abiFailure(loader, "gn_table_raw_iter_open", t);
			}
			check(loader, rc, "gn_table_raw_iter_open");
			cursor = outCursor.get(ValueLayout.JAVA_LONG, 0);
			if (cursor == 0) {
				throw new IOException("gn_table_raw_iter_open returned an empty cursor handle");
			}
			return new NativeRawKeyCursor(arena, table, cursor, descending, true);
		}
		catch (IOException | RuntimeException e) {
			if (cursor != 0) {
				closeQuietly(loader, 0, cursor);
			}
			arena.close();
			throw e;
		}
	}

	/**
	 * Open a table handle for {@link #openForTable(long, byte[], byte, byte[], byte, boolean)}
	 * point queries (Perfopt third cut). The caller owns the returned handle
	 * and must {@link #closeTableHandle(long) close} it.
	 * @return the table handle, or 0 when the kernel refuses the open
	 */
	static long openTableHandle(BufferMgr bmgr, int rootBufferId, byte keyType,
			int schemaVersion) throws IOException {
		Loader loader = load();
		if (loader == null) {
			return 0;
		}
		long bmgrHandle = bmgr == null ? 0 : bmgr.getNativeHandle();
		if (bmgrHandle == 0) {
			// DA158: with the switch on by default a Java BufferMgr (no native
			// handle) must degrade whole to the Java path, exactly like the
			// write-maintenance and scan gates do; returning 0 is the
			// caller's keep-the-Java-path signal, not a failure.
			return 0;
		}
		try (Arena arena = Arena.ofConfined()) {
			MemorySegment outTable = arena.allocate(ValueLayout.JAVA_LONG);
			int rc;
			try {
				rc = (int) loader.openH.invokeExact(bmgrHandle, rootBufferId, keyType,
					schemaVersion, MemorySegment.NULL, 0, outTable);
			}
			catch (Throwable t) {
				throw abiFailure(loader, "gn_table_open", t);
			}
			check(loader, rc, "gn_table_open");
			return outTable.get(ValueLayout.JAVA_LONG, 0);
		}
	}

	/** Close a table handle obtained from {@link #openTableHandle}. */
	static void closeTableHandle(long table) {
		if (table == 0) {
			return;
		}
		closeQuietly(load(), table, 0);
	}

	/**
	 * Open a raw-key cursor.
	 * @param bmgr buffer manager holding the table (native handle required)
	 * @param rootBufferId current root buffer of the index table, -1 when empty
	 * @param keyType encoded key field type ({@link IndexField#getFieldType()})
	 * @param schemaVersion index table schema version
	 * @param fieldTypes encoded non-key fields (empty for an index table)
	 * @param min lower bound bytes, null for no bound
	 * @param minFlags {@link #UNBOUNDED}, {@link #INCLUSIVE} or {@link #EXCLUSIVE}
	 * @param max upper bound bytes, null for no bound
	 * @param maxFlags as above
	 * @param descending true to scan from the last key down
	 * @return an open cursor
	 * @throws IOException if the DLL is unavailable or the kernel refuses the open
	 */
	static NativeRawKeyCursor open(BufferMgr bmgr, int rootBufferId, byte keyType,
			int schemaVersion, byte[] fieldTypes, byte[] min, byte minFlags, byte[] max,
			byte maxFlags, boolean descending) throws IOException {
		Loader loader = load();
		if (loader == null) {
			throw new IOException("native raw-key cursor is unavailable (DLL, build-id or symbol missing)");
		}
		long bmgrHandle = bmgr == null ? 0 : bmgr.getNativeHandle();
		if (bmgrHandle == 0) {
			throw new IOException("native raw-key cursor needs a native buffer manager");
		}
		Arena arena = Arena.ofConfined();
		long table = 0;
		long cursor = 0;
		try {
			MemorySegment outTable = arena.allocate(ValueLayout.JAVA_LONG);
			MemorySegment types = MemorySegment.NULL;
			int typesLength = 0;
			if (fieldTypes != null && fieldTypes.length > 0) {
				types = arena.allocateFrom(ValueLayout.JAVA_BYTE, fieldTypes);
				typesLength = fieldTypes.length;
			}
			int rc;
			try {
				rc = (int) loader.openH.invokeExact(bmgrHandle, rootBufferId, keyType,
					schemaVersion, types, typesLength, outTable);
			}
			catch (Throwable t) {
				throw abiFailure(loader, "gn_table_open", t);
			}
			check(loader, rc, "gn_table_open");
			table = outTable.get(ValueLayout.JAVA_LONG, 0);
			if (table == 0) {
				throw new IOException("gn_table_open returned an empty table handle");
			}

			MemorySegment outCursor = arena.allocate(ValueLayout.JAVA_LONG);
			MemorySegment minSeg = min == null ? MemorySegment.NULL
					: arena.allocateFrom(ValueLayout.JAVA_BYTE, min);
			MemorySegment maxSeg = max == null ? MemorySegment.NULL
					: arena.allocateFrom(ValueLayout.JAVA_BYTE, max);
			try {
				if (min == null && max == null) {
					rc = descending
							? (int) loader.rawIterOpenReverseH.invokeExact(table, outCursor)
							: (int) loader.rawIterOpenH.invokeExact(table, outCursor);
				}
				else {
					rc = (int) loader.rawIterOpenRangeH.invokeExact(table, minSeg,
						min == null ? 0 : min.length, minFlags, maxSeg,
						max == null ? 0 : max.length, maxFlags,
						descending ? DIRECTION_REVERSE : DIRECTION_FORWARD, outCursor);
				}
			}
			catch (Throwable t) {
				throw abiFailure(loader, "gn_table_raw_iter_open", t);
			}
			check(loader, rc, "gn_table_raw_iter_open");
			cursor = outCursor.get(ValueLayout.JAVA_LONG, 0);
			if (cursor == 0) {
				throw new IOException("gn_table_raw_iter_open returned an empty cursor handle");
			}
			return new NativeRawKeyCursor(arena, table, cursor, descending);
		}
		catch (IOException | RuntimeException e) {
			closeQuietly(loader, table, cursor);
			arena.close();
			throw e;
		}
	}

	/**
	 * Fetch the next key in the cursor's direction.
	 * @return the next key, or null at the end of the stream
	 * @throws IOException if the kernel call fails
	 */
	byte[] nextKey() throws IOException {
		while (pageIndex >= pageKeys.size()) {
			if (!fetchPage()) {
				return null;
			}
		}
		return pageKeys.get(pageIndex++);
	}

	private boolean fetchPage() throws IOException {
		if (closed) {
			throw new IOException("raw-key cursor is closed");
		}
		if (cursor == 0) {
			return false;
		}
		Loader loader = lib;
		int capacity = page == null ? PAGE_BYTES : (int) page.byteSize();
		if (pageEntries == null) {
			pageEntries = arena.allocate(ValueLayout.JAVA_INT);
			pageBytes = arena.allocate(ValueLayout.JAVA_INT);
		}
		while (true) {
			if (page == null || page.byteSize() != capacity) {
				page = arena.allocate(capacity);
			}
			int rc;
			try {
				rc = (int) loader.rawIterNextH.invokeExact(cursor, direction, page,
					capacity, pageEntries, pageBytes);
			}
			catch (Throwable t) {
				throw abiFailure(loader, "gn_table_raw_iter_next_page", t);
			}
			if (rc == GN_E_BUFFER_TOO_SMALL && capacity < PAGE_BYTES_MAX) {
				capacity = Math.min(PAGE_BYTES_MAX, capacity * 4);
				continue;
			}
			if (rc == GN_E_ILLEGAL_ARG) {
				// The kernel reports a direction mismatch this way as well; a page in the
				// wrong direction is a programming error, not an end of stream.
				throw new IOException("gn_table_raw_iter_next_page: " +
					loader.lastError());
			}
			check(loader, rc, "gn_table_raw_iter_next_page");
			int count = pageEntries.get(ValueLayout.JAVA_INT, 0);
			pageKeys.clear();
			pageIndex = 0;
			if (count == 0) {
				cursor = 0; // stream ended; close() skips the cursor now
				return false;
			}
			parsePage(count);
			return !pageKeys.isEmpty();
		}
	}

	private void parsePage(int count) throws IOException {
		long offset = 0;
		long limit = page.byteSize();
		for (int i = 0; i < count; i++) {
			if (offset + 4 > limit) {
				throw new IOException("raw-key page truncated before entry " + i);
			}
			int keyLength = page.get(I32_BE, offset);
			offset += 4;
			if (keyLength < 0 || offset + keyLength + 4 > limit) {
				throw new IOException("raw-key page entry " + i + " has a bad key length " +
					keyLength);
			}
			pageKeys.add(page.asSlice(offset, keyLength).toArray(ValueLayout.JAVA_BYTE));
			offset += keyLength;
			int bodyLength = page.get(I32_BE, offset);
			offset += 4;
			if (bodyLength < 0 || offset + bodyLength > limit) {
				throw new IOException("raw-key page entry " + i + " has a bad body length " +
					bodyLength);
			}
			// An index row carries no body; the bytes are skipped, never decoded.
			offset += bodyLength;
		}
	}

	/**
	 * Direction this cursor serves, as the {@code direction} byte the kernel expects.
	 * @return {@code 0} when ascending
	 */
	byte direction() {
		return direction;
	}

	@Override
	public void close() {
		if (closed) {
			return;
		}
		closed = true;
		if (sharedTable) {
			// Perfopt third cut: the table handle is caller-owned
			// (FieldIndexTable's cached point-query handle); release only the
			// cursor. closeQuietly with table=0 skips close+dispose.
			closeQuietly(lib, 0, cursor);
		}
		else {
			closeQuietly(lib, table, cursor);
		}
		cursor = 0;
		arena.close();
	}

	private static void closeQuietly(Loader loader, long table, long cursor) {
		if (loader == null) {
			return;
		}
		if (cursor != 0) {
			try {
				int rc = (int) loader.iterCloseH.invokeExact(cursor);
				if (rc != GN_OK) {
					Msg.debug(NativeRawKeyCursor.class, "gn_table_iter_close failed: " +
						loader.message(rc));
				}
			}
			catch (Throwable t) {
				Msg.debug(NativeRawKeyCursor.class, "gn_table_iter_close failed: " + t);
			}
		}
		if (table != 0) {
			try {
				int rc = (int) loader.closeH.invokeExact(table);
				if (rc != GN_OK) {
					Msg.debug(NativeRawKeyCursor.class, "gn_table_close failed: " +
						loader.message(rc));
				}
			}
			catch (Throwable t) {
				Msg.debug(NativeRawKeyCursor.class, "gn_table_close failed: " + t);
			}
			try {
				// invokeExact in statement position would instantiate a void call site; the
		// export returns i32, so the result must be consumed.
		int code = (int) loader.disposeH.invokeExact(table);
		if (code != GN_OK) {
			Msg.debug(NativeRawKeyCursor.class, "gn_table_dispose returned " + code);
		}
			}
			catch (Throwable t) {
				Msg.debug(NativeRawKeyCursor.class, "gn_table_dispose failed: " + t);
			}
		}
	}

	private static IOException abiFailure(Loader loader, String call, Throwable t) {
		return new IOException(call + " threw " + t, t);
	}

	private static void check(Loader loader, int rc, String call) throws IOException {
		if (rc != GN_OK) {
			throw new IOException(call + " failed: " + loader.message(rc));
		}
	}

	/**
	 * True when the DLL, its build id and the raw-key symbols are all present.
	 * @return true when {@link #open} can succeed
	 */
	static boolean isAvailable() {
		return load() != null;
	}

	static String dllPath() {
		Loader loader = load();
		return loader == null ? null : loader.dllPath;
	}

	private static Loader load() {
		if (!loadAttempted) {
			synchronized (NativeRawKeyCursor.class) {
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
				Msg.debug(NativeRawKeyCursor.class,
					"LS-4 raw-key cursor: no usable DLL, index iteration stays on the Java path");
				return null;
			}
			arena = Arena.ofShared();
			SymbolLookup symbols = SymbolLookup.libraryLookup(dll.toPath(), arena);
			Loader loader = new Loader(dll.getAbsolutePath(), symbols);
			Msg.debug(NativeRawKeyCursor.class,
				"LS-4 raw-key cursor ACTIVE dll=" + dll.getAbsolutePath());
			return loader;
		}
		catch (Throwable t) {
			Msg.debug(NativeRawKeyCursor.class, "LS-4 raw-key cursor load failed: " + t);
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

	/** Downcall handles of the raw-key exports; one instance for the DLL's lifetime. */
	private static final class Loader {

		final String dllPath;
		final MethodHandle lastErrorH;
		final MethodHandle openH;
		final MethodHandle closeH;
		final MethodHandle disposeH;
		final MethodHandle rawIterOpenH;
		final MethodHandle rawIterOpenReverseH;
		final MethodHandle rawIterOpenRangeH;
		final MethodHandle rawIterNextH;
		final MethodHandle iterCloseH;

		Loader(String dllPath, SymbolLookup symbols) {
			this.dllPath = dllPath;
			ValueLayout.OfInt i32 = ValueLayout.JAVA_INT;
			ValueLayout.OfLong i64 = ValueLayout.JAVA_LONG;
			ValueLayout.OfByte u8 = ValueLayout.JAVA_BYTE;
			var ptr = ValueLayout.ADDRESS;

			this.lastErrorH = NativeDll.bind(symbols, "gn_last_error", FunctionDescriptor.of(ptr));
			this.openH = NativeDll.bind(symbols, "gn_table_open",
				FunctionDescriptor.of(i32, i64, i32, u8, i32, ptr, i32, ptr));
			this.closeH = NativeDll.bind(symbols, "gn_table_close", FunctionDescriptor.of(i32, i64));
			this.disposeH = NativeDll.bind(symbols, "gn_table_dispose",
				FunctionDescriptor.of(i32, i64));
			this.rawIterOpenH = NativeDll.bind(symbols, "gn_table_raw_iter_open",
				FunctionDescriptor.of(i32, i64, ptr));
			this.rawIterOpenReverseH = NativeDll.bind(symbols, "gn_table_raw_iter_open_reverse",
				FunctionDescriptor.of(i32, i64, ptr));
			this.rawIterOpenRangeH = NativeDll.bind(symbols, "gn_table_raw_iter_open_range",
				FunctionDescriptor.of(i32, i64, ptr, i32, u8, ptr, i32, u8, u8, ptr));
			this.rawIterNextH = NativeDll.bind(symbols, "gn_table_raw_iter_next_page",
				FunctionDescriptor.of(i32, i64, u8, ptr, i32, ptr, ptr));
			this.iterCloseH = NativeDll.bind(symbols, "gn_table_iter_close",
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

		String message(int rc) {
			return "error " + rc + (lastError().isEmpty() ? "" : ": " + lastError());
		}
	}
}

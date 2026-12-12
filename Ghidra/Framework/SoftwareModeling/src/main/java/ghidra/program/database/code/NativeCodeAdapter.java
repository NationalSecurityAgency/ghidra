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
package ghidra.program.database.code;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;

import db.NativeCodeView;
import db.NativeMemoryView;
import db.Table;
import ghidra.program.database.map.AddressMap;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.util.Msg;

/**
 * The single projection adapter for the ProgramDB code tables (LS-2 code-M1).
 * <p>
 * This class is the only place in {@code ghidra.program.database.code} that talks
 * to {@link db.NativeCodeView}. It translates an address key into a projected row
 * and lets {@link CodeManager.CodeUnitFactory} construct the public object. It
 * deliberately holds no storage semantics of its own: no record decoding, no
 * page cache and no address-key arithmetic beyond the plan produced by
 * {@link AddressMap#getKeyRanges(AddressSetView, boolean, boolean)}.
 * <p>
 * Iteration uses the native multi-range cursors. Forward iteration streams a
 * bounded batch; reverse iteration materialises the ascending rows and replays
 * them in reverse because the M1 cursor only scans forward. The equivalence
 * contract is row content and order, not speed.
 */
final class NativeCodeAdapter {

	/** Rows requested per cursor downcall. */
	private static final int BATCH = 256;

	private static final String[] TABLE_NAMES = {
		"Instructions", "Data", "Comments", "Prototypes", "ContextTable"
	};

	private final NativeCodeView view;
	private final db.DBHandle dbHandle;
	private final AddressMap addrMap;
	private final CodeManager codeMgr;
	private final CodeManager.CodeUnitFactory factory;
	private final CodeUnitCache cache;

	/** Minimal cursor seam shared by the native iterator and test doubles. */
	interface Cursor<R> extends AutoCloseable {
		R[] next(int max) throws IOException;

		boolean hasMore();

		@Override
		void close();
	}

	@FunctionalInterface
	interface CursorSource<R> {
		Cursor<R> create(long[] ranges) throws IOException;
	}

	@FunctionalInterface
	interface MergePageSource {
		NativeCodeView.MergePage page(long bm, long lo, long hi, long resumeKey, int resumeRank,
			long expectedGen, int batch) throws IOException;
	}

	private final CursorSource<NativeCodeView.Inst> instCursorSource;
	private final CursorSource<NativeCodeView.DataRow> dataCursorSource;
	private final MergePageSource mergePageSource;

	private long nativePointReads;
	private long nativeIterationBatches;
	private long nativeIterationRows;

	private NativeCodeAdapter(NativeCodeView view, db.DBHandle dbHandle, AddressMap addrMap,
			CodeManager codeMgr, CodeManager.CodeUnitFactory factory, CodeUnitCache cache) {
		this.view = view;
		this.dbHandle = dbHandle;
		this.addrMap = addrMap;
		this.codeMgr = codeMgr;
		this.factory = factory;
		this.cache = cache;
		this.instCursorSource = ranges -> new NativeInstCursor(view.instIter(ranges));
		this.dataCursorSource = ranges -> new NativeDataCursor(view.dataIter(ranges));
		this.mergePageSource = (bm, lo, hi, resumeKey, resumeRank, expectedGen, batch) ->
			view.unitMergePage(bm, lo, hi, resumeKey, resumeRank, expectedGen, batch);
	}

	/** Test-only adapter whose native sources are injected. */
	NativeCodeAdapter(CodeManager codeMgr,
			CursorSource<NativeCodeView.Inst> instCursorSource,
			CursorSource<NativeCodeView.DataRow> dataCursorSource,
			MergePageSource mergePageSource) {
		this.view = null;
		this.dbHandle = null;
		this.addrMap = null;
		this.codeMgr = codeMgr;
		this.factory = null;
		this.cache = null;
		this.instCursorSource = instCursorSource;
		this.dataCursorSource = dataCursorSource;
		this.mergePageSource = mergePageSource;
	}

	/** Wrap native cursors in the package-visible seam used by iterators. */
	private static class NativeInstCursor implements Cursor<NativeCodeView.Inst> {
		private final NativeCodeView.InstCursor cursor;

		NativeInstCursor(NativeCodeView.InstCursor cursor) {
			this.cursor = cursor;
		}

		@Override
		public NativeCodeView.Inst[] next(int max) throws IOException {
			return cursor.next(max);
		}

		@Override
		public boolean hasMore() {
			return cursor.hasMore();
		}

		@Override
		public void close() {
			cursor.close();
		}
	}

	private static class NativeDataCursor implements Cursor<NativeCodeView.DataRow> {
		private final NativeCodeView.DataCursor cursor;

		NativeDataCursor(NativeCodeView.DataCursor cursor) {
			this.cursor = cursor;
		}

		@Override
		public NativeCodeView.DataRow[] next(int max) throws IOException {
			return cursor.next(max);
		}

		@Override
		public boolean hasMore() {
			return cursor.hasMore();
		}

		@Override
		public void close() {
			cursor.close();
		}
	}

	/**
	 * Bind the five code tables and return an adapter, or {@code null} when the
	 * feature is off, the DLL is unavailable or any of the five tables is not
	 * backed by native storage. A {@code null} result is a whole-feature
	 * fallback; there is no per-record fallback after this point.
	 * @param handle database handle holding the five tables
	 * @param addrMap address map for key-range plans
	 * @param codeMgr owning code manager
	 * @param factory object factory for projected rows
	 * @param cache code unit cache used to preserve object identity
	 * @return the adapter or {@code null}
	 */
	static NativeCodeAdapter bind(db.DBHandle handle, AddressMap addrMap,
			CodeManager codeMgr, CodeManager.CodeUnitFactory factory, CodeUnitCache cache) {
		if (!NativeCodeView.isRequested()) {
			return null;
		}
		NativeCodeView view = NativeCodeView.create();
		if (view == null) {
			return null;
		}
		try {
			Table[] tables = new Table[TABLE_NAMES.length];
			for (int i = 0; i < TABLE_NAMES.length; i++) {
				tables[i] = handle.getTable(TABLE_NAMES[i]);
				if (tables[i] == null) {
					Msg.debug(NativeCodeAdapter.class,
						"native code adapter: table not present: " + TABLE_NAMES[i]);
					return null;
				}
			}
			view.bind(tables[0], tables[1], tables[2], tables[3], tables[4]);
			return new NativeCodeAdapter(view, handle, addrMap, codeMgr, factory, cache);
		}
		catch (IOException | RuntimeException e) {
			Msg.debug(NativeCodeAdapter.class,
				"native code adapter: bind failed, keeping the Java path: " + e);
			return null;
		}
	}

	/**
	 * Re-resolve the five table handles from the live database after a transaction
	 * boundary.
	 * <p>
	 * A rollback, undo, redo or restore calls {@code DBHandle.reloadTables()},
	 * which drops every table's native storage. The handles captured by
	 * {@link #bind} die with that storage, and Rust then reports
	 * {@code GN_E_BAD_HANDLE}. This method asks the tables for their current
	 * handles again; a surviving table re-selects its native storage lazily, so
	 * the projection keeps serving native rows instead of failing on the first
	 * read after the boundary.
	 * <p>
	 * If any code table can no longer be resolved or is no longer native, the
	 * whole feature is unusable: the caller drops this adapter and increments
	 * {@code fallbackWarnings} rather than mixing native and Java rows.
	 * @return true when the view was rebound to the current table generation
	 */
	boolean rebind() {
		try {
			Table[] current = new Table[TABLE_NAMES.length];
			for (int i = 0; i < TABLE_NAMES.length; i++) {
				current[i] = dbHandle.getTable(TABLE_NAMES[i]);
				if (current[i] == null) {
					Msg.debug(NativeCodeAdapter.class,
						"native code adapter: table not present after transaction boundary: " +
							TABLE_NAMES[i]);
					return false;
				}
			}
			view.bind(current[0], current[1], current[2], current[3], current[4]);
			return true;
		}
		catch (IOException | RuntimeException e) {
			Msg.debug(NativeCodeAdapter.class,
				"native code adapter: rebind failed after transaction boundary: " + e);
			return false;
		}
	}

	/**
	 * @return true when the feature switch is on, regardless of whether the
	 *         tables are native
	 */
	static boolean isRequested() {
		return NativeCodeView.isRequested();
	}

	/* ==================== counters ==================== */

	long nativePointReads() {
		return nativePointReads;
	}

	long nativeIterationBatches() {
		return nativeIterationBatches;
	}

	long nativeIterationRows() {
		return nativeIterationRows;
	}

	/* ==================== code-unit merge starts (DA126) ==================== */

	/** Merge row kind: an instruction record start. */
	static final int MERGE_KIND_INST = 0;
	/** Merge row kind: a defined-data record start. */
	static final int MERGE_KIND_DATA = 1;
	/** Merge row kind: an initialized-projection segment start. */
	static final int MERGE_KIND_MEMORY = 2;

	/**
	 * One merged code-unit start row as the code package consumes it: the
	 * row's long key plus its stream kind. Payloads (proto/datatype ids)
	 * stay behind the adapter boundary; object construction goes through
	 * the cache exactly as the record iterators do it today.
	 */
	record MergedRow(long key, int kind) {
	}

	/**
	 * The merged start sequence over {@code [loKey, hiKey]} (DA126):
	 * instructions, defined data and initialized-projection segments in
	 * the kernel's single ordering, fetched page by page under one
	 * projection generation reading. Any failure -- the projection moved
	 * mid-fetch, a kernel refusal -- returns {@code null} and the caller
	 * keeps the whole Java merge path; a torn mix is never returned.
	 * @param loKey inclusive lower key bound
	 * @param hiKey inclusive upper key bound
	 * @param bm native buffer-manager handle for the projection, or 0 for
	 *   table streams only
	 * @return the merged rows, or {@code null} when the merge is unusable
	 */
	List<MergedRow> mergedUnitRows(long loKey, long hiKey, long bm) {
		long expectedGen;
		if (bm == 0) {
			expectedGen = -1L; // u64::MAX on the wire: skip the check
		}
		else {
			NativeMemoryView memView = NativeMemoryView.tryLoad();
			if (memView == null) {
				return null;
			}
			expectedGen = memView.initializedGeneration(bm);
			if (expectedGen < 0) {
				return null;
			}
		}
		List<MergedRow> all = new ArrayList<>();
		// Counters describe delivered native work, so they are only committed
		// once the whole merge has succeeded (J-M4). A page that fails while
		// its rows are being constructed must not inflate them.
		long batchesFetched = 0;
		long rowsFetched = 0;
		long resumeKey = loKey;
		int resumeRank = NativeCodeView.UNIT_RESUME_START;
		try {
			while (true) {
				NativeCodeView.MergePage page = mergePageSource.page(bm, loKey, hiKey,
					resumeKey, resumeRank, expectedGen, BATCH);
				++batchesFetched;
				rowsFetched += page.rows().size();
				for (NativeCodeView.UnitRow row : page.rows()) {
					all.add(new MergedRow(row.key(), row.kind()));
				}
				if (!page.hasMore()) {
					break;
				}
				if (page.rows().isEmpty()) {
					Msg.debug(NativeCodeAdapter.class,
						"merge page made no progress; keeping the Java path");
					codeMgr.noteNativeFallback("code unit merge made no progress");
					return null;
				}
				resumeKey = page.nextKey();
				resumeRank = page.nextRank();
			}
		}
		catch (IOException | RuntimeException e) {
			codeMgr.noteNativeFallback("code unit merge");
			Msg.debug(NativeCodeAdapter.class,
				"unit merge fetch failed, keeping the Java path: " + e);
			return null;
		}
		nativeIterationBatches += batchesFetched;
		nativeIterationRows += rowsFetched;
		return all;
	}

	/* ==================== instructions ==================== */

	InstructionDB getInstructionAt(long key) throws IOException {
		NativeCodeView.Inst row = view.instGet(key);
		++nativePointReads;
		return row.found() ? instruction(row) : null;
	}

	InstructionDB getInstructionBefore(Address address) throws IOException {
		List<KeyRange> ranges = addrMap.getKeyRanges(null, false, false);
		int index = addrMap.findKeyRange(ranges, address);
		if (index >= 0) {
			long key = addrMap.getKey(address, false);
			if (key != AddressMap.INVALID_ADDRESS_KEY) {
				KeyRange range = ranges.get(index);
				NativeCodeView.Inst row =
					boundaryInst(range.minKey, range.maxKey, key, false, false);
				if (row.found()) {
					return instruction(row);
				}
			}
			--index;
		}
		else {
			index = -index - 2;
		}
		for (; index >= 0; --index) {
			KeyRange range = ranges.get(index);
			NativeCodeView.Inst row =
				boundaryInst(range.minKey, range.maxKey, range.maxKey, true, false);
			if (row.found()) {
				return instruction(row);
			}
		}
		return null;
	}

	InstructionDB getInstructionAfter(Address address) throws IOException {
		List<KeyRange> ranges = addrMap.getKeyRanges(null, false, false);
		int index = addrMap.findKeyRange(ranges, address);
		if (index >= 0) {
			long key = addrMap.getKey(address, false);
			if (key != AddressMap.INVALID_ADDRESS_KEY) {
				KeyRange range = ranges.get(index);
				NativeCodeView.Inst row =
					boundaryInst(range.minKey, range.maxKey, key, false, true);
				if (row.found()) {
					return instruction(row);
				}
			}
			++index;
		}
		else {
			index = -index - 1;
		}
		for (; index < ranges.size(); ++index) {
			KeyRange range = ranges.get(index);
			NativeCodeView.Inst row =
				boundaryInst(range.minKey, range.maxKey, range.minKey, true, true);
			if (row.found()) {
				return instruction(row);
			}
		}
		return null;
	}

	InstructionIterator iterateInstructions(Address start, boolean forward) throws IOException {
		return new ProjectedInstructionIterator(startRanges(start, forward), forward);
	}

	/** Test-only forward iterators that bypass address-map range planning. */
	InstructionIterator iterateInstructionsForTest(long[] ranges) throws IOException {
		return new ProjectedInstructionIterator(ranges, true);
	}

	DataIterator iterateDataForTest(long[] ranges) throws IOException {
		return new ProjectedDataIterator(ranges, true);
	}

	InstructionIterator iterateInstructions(AddressSetView set, boolean forward)
			throws IOException {
		return new ProjectedInstructionIterator(setRanges(set), forward);
	}

	private NativeCodeView.Inst boundaryInst(long min, long max, long start, boolean inclusive,
			boolean forward) throws IOException {
		NativeCodeView.Inst row = view.instBoundary(min, max, start, inclusive, forward);
		++nativePointReads;
		return row;
	}

	private InstructionDB instruction(NativeCodeView.Inst row) {
		long key = row.key();
		CodeUnitDB cached = cache.getRaw(key);
		if (cached instanceof InstructionDB instruction && instruction.isValid()) {
			return instruction;
		}
		InstructionDB instruction = factory.instantiateInstruction(key, row.protoId(), row.flags());
		cache.add(instruction);
		return instruction;
	}

	/* ==================== data ==================== */

	DataDB getDataAt(long key) throws IOException {
		NativeCodeView.DataRow row = view.dataGet(key);
		++nativePointReads;
		return row.found() ? data(row) : null;
	}

	DataDB getDataBefore(Address address) throws IOException {
		List<KeyRange> ranges = addrMap.getKeyRanges(null, false, false);
		int index = addrMap.findKeyRange(ranges, address);
		if (index >= 0) {
			long key = addrMap.getKey(address, false);
			if (key != AddressMap.INVALID_ADDRESS_KEY) {
				KeyRange range = ranges.get(index);
				NativeCodeView.DataRow row =
					boundaryData(range.minKey, range.maxKey, key, false, false);
				if (row.found()) {
					return data(row);
				}
			}
			--index;
		}
		else {
			index = -index - 2;
		}
		for (; index >= 0; --index) {
			KeyRange range = ranges.get(index);
			NativeCodeView.DataRow row =
				boundaryData(range.minKey, range.maxKey, range.maxKey, true, false);
			if (row.found()) {
				return data(row);
			}
		}
		return null;
	}

	DataDB getDataAfter(Address address) throws IOException {
		List<KeyRange> ranges = addrMap.getKeyRanges(null, false, false);
		int index = addrMap.findKeyRange(ranges, address);
		if (index >= 0) {
			long key = addrMap.getKey(address, false);
			if (key != AddressMap.INVALID_ADDRESS_KEY) {
				KeyRange range = ranges.get(index);
				NativeCodeView.DataRow row =
					boundaryData(range.minKey, range.maxKey, key, false, true);
				if (row.found()) {
					return data(row);
				}
			}
			++index;
		}
		else {
			index = -index - 1;
		}
		for (; index < ranges.size(); ++index) {
			KeyRange range = ranges.get(index);
			NativeCodeView.DataRow row =
				boundaryData(range.minKey, range.maxKey, range.minKey, true, true);
			if (row.found()) {
				return data(row);
			}
		}
		return null;
	}

	DataIterator iterateData(Address start, boolean forward) throws IOException {
		return new ProjectedDataIterator(startRanges(start, forward), forward);
	}

	DataIterator iterateData(AddressSetView set, boolean forward) throws IOException {
		return new ProjectedDataIterator(setRanges(set), forward);
	}

	private NativeCodeView.DataRow boundaryData(long min, long max, long start, boolean inclusive,
			boolean forward) throws IOException {
		NativeCodeView.DataRow row = view.dataBoundary(min, max, start, inclusive, forward);
		++nativePointReads;
		return row;
	}

	private DataDB data(NativeCodeView.DataRow row) {
		long key = row.key();
		CodeUnitDB cached = cache.getRaw(key);
		if (cached instanceof DataDB data && data.isValid()) {
			return data;
		}
		DataDB data = factory.instantiateData(key, row.datatypeId());
		cache.add(data);
		return data;
	}

	/* ==================== comments ==================== */

	/**
	 * Read one comment column. A missing record and a null column both yield
	 * {@code null}; an empty column yields {@code ""}, matching
	 * {@code DBRecord.getString(int)}.
	 * @param key encoded address key
	 * @param type comment type (its ordinal is the table column)
	 * @return the comment text or {@code null}
	 * @throws IOException on a projection failure
	 */
	String getComment(long key, CommentType type) throws IOException {
		String[] row = getComments(key);
		return row == null ? null : row[type.ordinal()];
	}

	/**
	 * Read every comment column for one address.
	 * @param key encoded address key
	 * @return the five column values, or {@code null} when no record exists
	 * @throws IOException on a projection failure
	 */
	String[] getComments(long key) throws IOException {
		NativeCodeView.Comment row = comment(key);
		if (!row.found()) {
			return null;
		}
		return new String[] {
			string(row.eol()), string(row.pre()), string(row.post()), string(row.plate()),
			string(row.repeatable())
		};
	}

	private static String string(byte[] column) {
		return column == null ? null : new String(column, StandardCharsets.UTF_8);
	}

	private NativeCodeView.Comment comment(long key) throws IOException {
		NativeCodeView.Comment row = view.commentGet(key);
		++nativePointReads;
		return row;
	}

	/* ==================== prototypes ==================== */

	/** One projected {@code Prototypes} row, independent of the FFI record type. */
	record ProtoRow(long protoId, long addressKey, byte[] bytes, boolean inDelaySlot) {
	}

	/** One projected {@code ContextTable} row; {@code found=false} means no record. */
	record ContextRow(long protoId, String value, boolean found) {
	}

	/**
	 * Stream every prototype row into a {@link PrototypeManager}. The manager
	 * decides whether the language may parse it; this method only projects rows.
	 * @param pm manager that owns the prototype arrays
	 * @throws IOException on a projection failure
	 */
	void loadPrototypes(PrototypeManager pm) throws IOException {
		streamPrototypes(row -> pm.addNativePrototype(row.protoId(), row.bytes(), row.addressKey(),
			row.inDelaySlot()));
	}

	/**
	 * @return every prototype row in ascending prototype-ID order
	 * @throws IOException on a projection failure
	 */
	List<ProtoRow> prototypeRows() throws IOException {
		List<ProtoRow> rows = new ArrayList<>();
		streamPrototypes(rows::add);
		return rows;
	}

	private void streamPrototypes(ProtoSink sink) throws IOException {
		try (NativeCodeView.ProtoCursor it = view.protoIter(fullRanges())) {
			while (true) {
				NativeCodeView.Proto[] batch = it.next(BATCH);
				++nativeIterationBatches;
				if (batch.length == 0) {
					break;
				}
				nativeIterationRows += batch.length;
				for (NativeCodeView.Proto row : batch) {
					if (row.found()) {
						sink.accept(new ProtoRow(row.protoId(), row.address(), row.bytes(),
							row.inDelaySlot()));
					}
				}
				if (!it.hasMore()) {
					break;
				}
			}
		}
	}

	/** @return the stored byte length for a prototype, or 0 when absent */
	int getPrototypeLength(long protoId) throws IOException {
		NativeCodeView.Proto row = view.protoGet(protoId);
		++nativePointReads;
		return (row.found() && row.bytes() != null) ? row.bytes().length : 0;
	}

	/* ==================== context ==================== */

	/**
	 * Stream the register context strings into the manager before prototypes are
	 * parsed, so parsing never falls back to the Java context table.
	 * @param pm manager that owns the prototype arrays
	 * @throws IOException on a projection failure
	 */
	void loadContextTable(PrototypeManager pm) throws IOException {
		try (NativeCodeView.ContextCursor it = view.contextIter(fullRanges())) {
			while (true) {
				NativeCodeView.Context[] batch = it.next(BATCH);
				++nativeIterationBatches;
				if (batch.length == 0) {
					break;
				}
				nativeIterationRows += batch.length;
				for (NativeCodeView.Context row : batch) {
					if (row.found()) {
						String value = row.context() == null ? null
								: new String(row.context(), StandardCharsets.UTF_8);
						pm.addNativeContext(row.key(), value);
					}
				}
				if (!it.hasMore()) {
					break;
				}
			}
		}
	}

	/**
	 * @return every context row in ascending prototype-ID order
	 * @throws IOException on a projection failure
	 */
	List<ContextRow> contextRows() throws IOException {
		List<ContextRow> rows = new ArrayList<>();
		try (NativeCodeView.ContextCursor it = view.contextIter(fullRanges())) {
			while (true) {
				NativeCodeView.Context[] batch = it.next(BATCH);
				++nativeIterationBatches;
				if (batch.length == 0) {
					break;
				}
				nativeIterationRows += batch.length;
				for (NativeCodeView.Context row : batch) {
					String value = row.context() == null ? null
							: new String(row.context(), StandardCharsets.UTF_8);
					rows.add(new ContextRow(row.key(), value, row.found()));
				}
				if (!it.hasMore()) {
					break;
				}
			}
		}
		return rows;
	}

	/**
	 * Prototype and context tables are keyed by prototype ID, not by address, so
	 * their cursor covers the entire key domain.
	 * @return a single full-range pair
	 */
	private static long[] fullRanges() {
		return new long[] { Long.MIN_VALUE, Long.MAX_VALUE };
	}

	private interface ProtoSink {
		void accept(ProtoRow row);
	}

	/* ==================== key-range plans ==================== */

	/**
	 * Range plan for {@code getRecords(Address, forward)}. The first (forward) or
	 * last (reverse) range is clamped by the anchor key exactly like
	 * {@code AddressKeyRecordIterator}.
	 */
	private long[] startRanges(Address start, boolean forward) {
		List<KeyRange> ranges = addrMap.getKeyRanges(null, false, false);
		if (ranges.isEmpty()) {
			return new long[0];
		}
		int index = addrMap.findKeyRange(ranges, start);
		if (forward) {
			int first = index >= 0 ? index : -index - 1;
			if (first >= ranges.size()) {
				return new long[0];
			}
			long low = ranges.get(first).minKey;
			if (index >= 0) {
				long key = addrMap.getKey(start, false);
				if (key != AddressMap.INVALID_ADDRESS_KEY) {
					low = Math.max(low, key);
				}
			}
			return pairs(ranges, first, ranges.size() - 1, low, ranges.get(ranges.size() - 1).maxKey);
		}
		int last = index >= 0 ? index : -index - 2;
		if (last < 0) {
			return new long[0];
		}
		long high = ranges.get(last).maxKey;
		if (index >= 0) {
			long key = addrMap.getKey(start, false);
			if (key != AddressMap.INVALID_ADDRESS_KEY) {
				high = Math.min(high, key);
			}
		}
		return pairs(ranges, 0, last, ranges.get(0).minKey, high);
	}

	private long[] setRanges(AddressSetView set) {
		if (set == null) {
			return pairs(addrMap.getKeyRanges(null, false, false), 0,
				Integer.MAX_VALUE, Long.MIN_VALUE, Long.MAX_VALUE);
		}
		return pairs(addrMap.getKeyRanges(set, false, false), 0, Integer.MAX_VALUE, Long.MIN_VALUE,
			Long.MAX_VALUE);
	}

	private static long[] pairs(List<KeyRange> ranges, int first, int last, long low, long high) {
		int lastIndex = Math.min(last, ranges.size() - 1);
		if (first > lastIndex) {
			return new long[0];
		}
		int count = lastIndex - first + 1;
		long[] out = new long[count * 2];
		for (int i = 0; i < count; i++) {
			KeyRange range = ranges.get(first + i);
			out[2 * i] = (i == 0) ? Math.max(range.minKey, low) : range.minKey;
			out[2 * i + 1] = (first + i == lastIndex) ? Math.min(range.maxKey, high) : range.maxKey;
		}
		return out;
	}

	/* ==================== iterators ==================== */

	private final class ProjectedInstructionIterator implements InstructionIterator {
		private final boolean forward;
		private final ArrayDeque<InstructionDB> buffer = new ArrayDeque<>();
		private Cursor<NativeCodeView.Inst> cursor;
		private boolean finished;
		private boolean failed;
		private UncheckedIOException failureCause;

		ProjectedInstructionIterator(long[] ranges, boolean forward) throws IOException {
			this.forward = forward;
			if (ranges.length == 0) {
				finished = true;
				return;
			}
			if (forward) {
				cursor = instCursorSource.create(ranges);
			}
			else {
				fillReverse(ranges);
			}
		}

		private void fillReverse(long[] ranges) throws IOException {
			List<InstructionDB> rows = new ArrayList<>();
			try (Cursor<NativeCodeView.Inst> it = instCursorSource.create(ranges)) {
				while (true) {
					NativeCodeView.Inst[] batch = it.next(BATCH);
					++nativeIterationBatches;
					if (batch.length == 0) {
						break;
					}
					nativeIterationRows += batch.length;
					for (NativeCodeView.Inst row : batch) {
						rows.add(instruction(row));
					}
				}
			}
			for (int i = rows.size() - 1; i >= 0; --i) {
				buffer.add(rows.get(i));
			}
			finished = true;
		}

		private void fill() {
			if (finished || failed || !buffer.isEmpty()) {
				return;
			}
			try {
				while (buffer.isEmpty() && cursor != null) {
					NativeCodeView.Inst[] batch = cursor.next(BATCH);
					++nativeIterationBatches;
					if (batch.length == 0) {
						cursor.close();
						cursor = null;
						finished = true;
						break;
					}
					nativeIterationRows += batch.length;
					for (NativeCodeView.Inst row : batch) {
						buffer.add(instruction(row));
					}
					if (!cursor.hasMore()) {
						cursor.close();
						cursor = null;
						finished = true;
					}
				}
			}
			catch (IOException | RuntimeException e) {
				// Iterator's hasNext()/next() have no checked exception in their
				// signatures. UncheckedIOException is the standard way to carry
				// the original failure through this boundary without faking a
				// clean end of iteration. Runtime failures are wrapped the same
				// way so both cases share one cursor-cleanup path.
				UncheckedIOException failure =
					new UncheckedIOException("native instruction iteration failed",
						e instanceof IOException ioe ? ioe : new IOException(e));
				failureCause = failure;
				failed = true;
				if (cursor != null) {
					try {
						cursor.close();
					}
					catch (RuntimeException closeFailure) {
						failure.addSuppressed(closeFailure);
					}
					cursor = null;
				}
				codeMgr.noteNativeFallback("instruction iteration");
				try {
					codeMgr.dbError(failureCause.getCause());
				}
				catch (RuntimeException dbFailure) {
					// dbError may escalate to a fatal DomainObjectException. Keep
					// that as context without replacing the iterator contract.
					failure.addSuppressed(dbFailure);
				}
			}
		}

		@Override
		public boolean hasNext() {
			fill();
			if (failed) {
				throw failureCause;
			}
			return !buffer.isEmpty();
		}

		@Override
		public Instruction next() {
			fill();
			if (failed) {
				throw failureCause;
			}
			return buffer.poll(); // null only on a normal, exhausted iteration
		}

		@Override
		public void remove() {
			throw new UnsupportedOperationException();
		}

		@Override
		public Iterator<Instruction> iterator() {
			return this;
		}
	}

	private final class ProjectedDataIterator implements DataIterator {
		private final ArrayDeque<DataDB> buffer = new ArrayDeque<>();
		private Cursor<NativeCodeView.DataRow> cursor;
		private boolean finished;
		private boolean failed;
		private UncheckedIOException failureCause;

		ProjectedDataIterator(long[] ranges, boolean forward) throws IOException {
			if (ranges.length == 0) {
				finished = true;
				return;
			}
			if (forward) {
				cursor = dataCursorSource.create(ranges);
			}
			else {
				fillReverse(ranges);
			}
		}

		private void fillReverse(long[] ranges) throws IOException {
			List<DataDB> rows = new ArrayList<>();
			try (Cursor<NativeCodeView.DataRow> it = dataCursorSource.create(ranges)) {
				while (true) {
					NativeCodeView.DataRow[] batch = it.next(BATCH);
					++nativeIterationBatches;
					if (batch.length == 0) {
						break;
					}
					nativeIterationRows += batch.length;
					for (NativeCodeView.DataRow row : batch) {
						rows.add(data(row));
					}
				}
			}
			for (int i = rows.size() - 1; i >= 0; --i) {
				buffer.add(rows.get(i));
			}
			finished = true;
		}

		private void fill() {
			if (finished || failed || !buffer.isEmpty()) {
				return;
			}
			try {
				while (buffer.isEmpty() && cursor != null) {
					NativeCodeView.DataRow[] batch = cursor.next(BATCH);
					++nativeIterationBatches;
					if (batch.length == 0) {
						cursor.close();
						cursor = null;
						finished = true;
						break;
					}
					nativeIterationRows += batch.length;
					for (NativeCodeView.DataRow row : batch) {
						buffer.add(data(row));
					}
					if (!cursor.hasMore()) {
						cursor.close();
						cursor = null;
						finished = true;
					}
				}
			}
			catch (IOException | RuntimeException e) {
				// See ProjectedInstructionIterator.fill(): Iterator methods
				// cannot throw a checked IOException, so surface the original
				// failure as UncheckedIOException and close the native cursor.
				UncheckedIOException failure =
					new UncheckedIOException("native data iteration failed",
						e instanceof IOException ioe ? ioe : new IOException(e));
				failureCause = failure;
				failed = true;
				if (cursor != null) {
					try {
						cursor.close();
					}
					catch (RuntimeException closeFailure) {
						failure.addSuppressed(closeFailure);
					}
					cursor = null;
				}
				codeMgr.noteNativeFallback("data iteration");
				try {
					codeMgr.dbError(failureCause.getCause());
				}
				catch (RuntimeException dbFailure) {
					// See ProjectedInstructionIterator.fill(): dbError may
					// escalate fatally; preserve UncheckedIOException here.
					failure.addSuppressed(dbFailure);
				}
			}
		}

		@Override
		public boolean hasNext() {
			fill();
			if (failed) {
				throw failureCause;
			}
			return !buffer.isEmpty();
		}

		@Override
		public Data next() {
			fill();
			if (failed) {
				throw failureCause;
			}
			return buffer.poll(); // null only on a normal, exhausted iteration
		}

		@Override
		public void remove() {
			throw new UnsupportedOperationException();
		}

		@Override
		public Iterator<Data> iterator() {
			return this;
		}
	}
}

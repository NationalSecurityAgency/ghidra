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

import java.io.IOException;
import java.util.NoSuchElementException;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Index field iterator served by the native kernel instead of the Java B-tree.
 * <p>
 * The rows come from {@link NativeRawKeyCursor}: an index row's key is the
 * {@link IndexField} bytes (indexed value followed by the primary key) and its
 * body is empty, so nothing is decoded that the kernel did not hand over
 * verbatim.
 * <p>
 * A bounded scan translates its numeric bounds into one byte range: the kernel
 * compares a signed key family by value, not by raw bytes, so
 * {@code -7..3} stays a single contiguous range even though the encoded bytes
 * of negative values sit above the non-negative ones.
 * <p>
 * The stream runs in both directions. A {@code before} iterator starts at the
 * low end and steps up with {@link #next()}; a {@code !before} iterator starts at
 * the high end and steps down with {@link #previous()}. Turning around mid-scan
 * reopens the kernel cursor with an exclusive bound on the last key handed out,
 * so the next row is the neighbour of the current one rather than the start of
 * the range.
 * <p>
 * This is a read-only view. {@link #delete()} refuses loudly instead of silently
 * falling back, because a caller that deletes through it would change a table the
 * native path does not write.
 */
public class NativeIndexFieldIterator implements DBFieldIterator {

	/**
	 * Switch for the native index-row path. On by default (DA158): with the
	 * switch off every row comes from the Java B-tree and the database bytes
	 * never change.
	 */
	public static final String ENABLED_PROPERTY = "ghidra.db.nativeL2IndexRow.enabled";

	private static final AtomicLong SERVED_ROWS = new AtomicLong();
	private static final AtomicLong POINT_QUERIES = new AtomicLong();
	private static final AtomicLong MAINTENANCE_WRITES = new AtomicLong();
	private static final AtomicLong UNSUPPORTED_ITERATORS = new AtomicLong();
	private static final AtomicLong FALLBACK_WARNINGS = new AtomicLong();
	private static final AtomicLong DELETE_REFUSED = new AtomicLong();
	private static final AtomicLong TURNAROUNDS = new AtomicLong();

	// 拒绝明细：分析周期里到底哪些表/列、因为哪一条规则没被服务。只读诊断用，
	// 不改变任何语义；`unsupportedBreakdown()` 返回按次数降序的前若干行。
	private static final java.util.concurrent.ConcurrentHashMap<String, AtomicLong> UNSUPPORTED_REASONS =
		new java.util.concurrent.ConcurrentHashMap<>();
	private static final java.util.concurrent.ConcurrentHashMap<String, AtomicLong> UNSUPPORTED_COLUMNS =
		new java.util.concurrent.ConcurrentHashMap<>();

	/**
	 * @return true when the native index-row path is switched on
	 */
	public static boolean isEnabled() {
		return Boolean.parseBoolean(System.getProperty(ENABLED_PROPERTY, "true").trim());
	}

	public static long servedRows() {
		return SERVED_ROWS.get();
	}

	/**
	 * Point queries ({@code findPrimaryKeys}) the kernel has answered for
	 * fixed-width index values (DA129). The scan stream's per-value
	 * de-duplication cannot serve these -- they need every primary key of
	 * one value -- so the point path reads the raw cursor directly and
	 * counts here instead of in {@link #servedRows()}.
	 */
	public static long pointQueries() {
		return POINT_QUERIES.get();
	}

	static void recordPointQuery() {
		POINT_QUERIES.incrementAndGet();
	}

	/**
	 * Index-maintenance writes (addEntry/deleteEntry) the kernel has
	 * applied (DA134). Counted separately from point queries so routing
	 * coverage is visible without serving-row attribution.
	 */
	public static long maintenanceWrites() {
		return MAINTENANCE_WRITES.get();
	}

	static void recordMaintenanceWrite() {
		MAINTENANCE_WRITES.incrementAndGet();
	}

	public static long unsupportedIterators() {
		return UNSUPPORTED_ITERATORS.get();
	}

	public static long fallbackWarnings() {
		return FALLBACK_WARNINGS.get();
	}

	static long deleteRefused() {
		return DELETE_REFUSED.get();
	}

	/**
	 * @return how often a scan reversed direction and had to reopen its cursor
	 */
	public static long turnarounds() {
		return TURNAROUNDS.get();
	}

	/**
	 * Counts an iterator the native path cannot serve, with the column and the rule
	 * that declined it. This is a narrowing, not a failure: the caller still gets
	 * its full stream from Java.
	 * @param id table and column, for the breakdown
	 * @param reason the rule that declined it
	 */
	public static void recordUnsupported(String id, String reason) {
		UNSUPPORTED_ITERATORS.incrementAndGet();
		UNSUPPORTED_REASONS.computeIfAbsent(reason, k -> new AtomicLong()).incrementAndGet();
		UNSUPPORTED_COLUMNS.computeIfAbsent(id + " reason=" + reason, k -> new AtomicLong())
			.incrementAndGet();
	}

	/**
	 * @return the refusal reasons and columns, highest count first, one per line
	 */
	public static String unsupportedBreakdown() {
		StringBuilder out = new StringBuilder();
		appendByCount(out, "REASON", UNSUPPORTED_REASONS);
		appendByCount(out, "COLUMN", UNSUPPORTED_COLUMNS);
		return out.toString();
	}

	private static void appendByCount(StringBuilder out, String kind,
			java.util.concurrent.ConcurrentHashMap<String, AtomicLong> counts) {
		counts.entrySet()
				.stream()
				.sorted((a, b) -> Long.compare(b.getValue().get(), a.getValue().get()))
				.forEach(e -> out.append(kind)
						.append(' ')
						.append(e.getKey())
						.append(" count=")
						.append(e.getValue())
						.append('\n'));
	}

	static void recordFallback() {
		FALLBACK_WARNINGS.incrementAndGet();
	}

	/** Count one row handed out by a sibling iterator sharing this path's counters. */
	static void recordServed() {
		SERVED_ROWS.incrementAndGet();
	}

	/** Count one direction reversal that reopened a sibling iterator's cursor. */
	static void recordTurnaround() {
		TURNAROUNDS.incrementAndGet();
	}

	/** A bound is absent: the range is open on that side. */
	static final byte BOUND_ABSENT = 0;
	/** A bound includes the byte range end. */
	static final byte BOUND_INCLUSIVE = 1;
	/** A bound excludes the byte range end. */
	static final byte BOUND_EXCLUSIVE = 2;

	/**
	 * Opens the kernel cursor for this scan. Passed in by the caller that owns the
	 * buffer manager and the table, so the cursor opens only when the first row is
	 * asked for.
	 */
	interface CursorOpener {

		NativeRawKeyCursor open(byte[] lower, byte lowerFlags, byte[] upper, byte upperFlags,
				boolean descending) throws IOException;
	}

	private final IndexField keyType;
	private final CursorOpener opener;
	private final byte[] lower;
	private final byte[] upper;
	private final boolean before;

	private NativeRawKeyCursor cursor;
	private boolean opened;
	private boolean openedAscending;
	/** True from prime() until the first row is handed out by take(). */
	private boolean primed;
	private byte[] pending;
	private IndexField pendingField;
	private boolean pendingAscending;
	private IndexField lastKey;
	private byte[] lastBytes;

	/**
	 * @param keyType index key type (indexed field plus primary key)
	 * @param opener opens the kernel cursor, per direction, on first use
	 * @param lower inclusive lower bound bytes, or null for no minimum
	 * @param upper inclusive upper bound bytes, or null for no maximum
	 * @param before true to start below the minimum and step up, false to start
	 *            above the maximum and step down
	 */
	NativeIndexFieldIterator(IndexField keyType, CursorOpener opener, byte[] lower, byte[] upper,
			boolean before) {
		this.keyType = keyType;
		this.opener = opener;
		this.lower = lower;
		this.upper = upper;
		this.before = before;
		this.pendingAscending = before;
	}

	/**
	 * Translate numeric index bounds into the byte bounds the kernel scans.
	 * <p>
	 * Bounds are inclusive on both sides, matching
	 * {@code IndexFieldIterator(minValue, maxValue, before)}: the lower bound uses
	 * the smallest primary key and the upper bound the largest, so every row with
	 * an indexed value inside the range is inside the single byte range.
	 *
	 * @param keyType index key type (indexed field plus primary key)
	 * @param minField inclusive minimum indexed value, or null for no minimum
	 * @param maxField inclusive maximum indexed value, or null for no maximum
	 * @return {lower, upper}, each null when that side is unbounded
	 */
	static byte[][] bounds(IndexField keyType, Field minField, Field maxField) {
		// The kernel compares a signed key component by value, so the extremes have to be
		// the field type's own min/max, not the bytewise ones: for a long record id the
		// highest byte pattern (0xffff...ff) is -1, which would exclude every real row.
		Field primaryKey = keyType.getPrimaryKey();
		byte[] lower = minField != null
				? boundBytes(keyType,
						keyType.newIndexField(minField, primaryKey.getMinValue()))
				: null;
		byte[] upper = maxField != null
				? boundBytes(keyType,
						keyType.newIndexField(maxField, primaryKey.getMaxValue()))
				: null;
		return new byte[][] { lower, upper };
	}

	/**
	 * One bound in stored-key format. Fixed-width keys are their
	 * {@code getBinaryData()} verbatim; a variable-length value additionally
	 * needs its storage length prefix, which {@code getBinaryData()} omits
	 * for {@code StringField} (DA130): the kernel rows and bounds must
	 * share the length-prefixed encoding or seeks compare garbage.
	 */
	private static byte[] boundBytes(IndexField keyType, IndexField field) {
		if (!keyType.isVariableLength()) {
			return field.getBinaryData();
		}
		byte[] value = field.getIndexedField().getBinaryData();
		byte[] pk = field.getPrimaryKey().getBinaryData();
		int valueLen = value == null ? 0 : value.length;
		byte[] out = new byte[4 + valueLen + pk.length];
		int lenField = value == null ? -1 : valueLen;
		out[0] = (byte) (lenField >>> 24);
		out[1] = (byte) (lenField >>> 16);
		out[2] = (byte) (lenField >>> 8);
		out[3] = (byte) lenField;
		if (value != null) {
			System.arraycopy(value, 0, out, 4, valueLen);
		}
		System.arraycopy(pk, 0, out, 4 + valueLen, pk.length);
		return out;
	}

	@Override
	public boolean hasNext() throws IOException {
		return advance(true);
	}

	@Override
	public Field next() throws IOException {
		return take(true);
	}

	@Override
	public boolean hasPrevious() throws IOException {
		return advance(false);
	}

	@Override
	public Field previous() throws IOException {
		return take(false);
	}

	@Override
	public boolean delete() throws IOException {
		DELETE_REFUSED.incrementAndGet();
		throw new UnsupportedOperationException("native index rows are read only");
	}

	/**
	 * DA150: probe the scan at construction time by opening the kernel cursor
	 * and fetching the first row in the starting direction. A locked root
	 * page fails here -- while the caller's construction-time fallback is
	 * still available -- instead of surfacing from the first
	 * {@code hasNext()} of an apparently native iterator.
	 * <p>
	 * Perfopt (second cut): the probed cursor and its pending first row are
	 * <em>kept</em>. The first real {@code advance(before)} finds the pending
	 * row and consumes it without reopening; backwards queries after a
	 * handed-out row still go through {@link #position(boolean)}turnarounds.
	 * Only the freshly-primed state differs from the old close-and-reset
	 * probe: previously {@code hasPrevious()} on a fresh iterator was false
	 * because {@code !opened}; now {@code opened} is true with
	 * {@code openedAscending == before} and no row handed out yet, so the
	 * {@code !opened && ascending != before} fast-path no longer triggers.
	 * The explicit fresh check in {@code advance} below preserves the old
	 * answer: on a fresh iterator the opposite direction has nothing.
	 * @return true when the starting direction has a row
	 * @throws IOException if the kernel cursor cannot be opened or read
	 */
	boolean prime() throws IOException {
		boolean hasRow = advance(before);
		primed = true;
		return hasRow;
	}

	/**
	 * Prime the row for one direction.
	 *
	 * @param ascending true to walk up the key order, false to walk down
	 * @return true when a row is pending in that direction
	 */
	private boolean advance(boolean ascending) throws IOException {
		if (pending != null && pendingAscending == ascending) {
			return true;
		}
		// Fresh opposite-direction probe must NOT discard the pending row in the
		// starting direction (prime kept it; hasPrevious() on a fresh iterator
		// would otherwise eat the first row). Return before clearing.
		if (ascending != before && primed) {
			return false;
		}
		pending = null;
		pendingField = null;
		if (ascending != before && !opened) {
			// A fresh iterator sits just before its first row ({@code before}) or just
			// past its last one: the other direction has nothing to hand out, and the
			// caller uses that to tell a fresh iterator from an exhausted one.
			// `primed` covers the kept-open probe (opened=true, nothing handed
			// out yet); `!opened` covers the lazy pre-prime path.
			return false;
		}
		if (!opened || openedAscending != ascending) {
			position(ascending);
		}
		else if (cursor == null) {
			return false;
		}
		// The Java iterator yields one row per distinct indexed value, not one row per
		// record: skip the remaining records which share the value we just returned.
		while (true) {
			byte[] bytes = cursor.nextKey();
			if (bytes == null) {
				closeCursor();
				return false;
			}
			IndexField candidate = decode(bytes);
			if (!candidate.hasSameIndexValue(lastKey)) {
				pending = bytes;
				pendingField = candidate;
				pendingAscending = ascending;
				return true;
			}
		}
	}

	/**
	 * Open or reopen the kernel cursor for one direction.
	 *
	 * @param ascending true to walk up the key order, false to walk down
	 */
	private void position(boolean ascending) throws IOException {
		closeCursor();
		byte[] low = lower;
		byte lowFlags = lower == null ? BOUND_ABSENT : BOUND_INCLUSIVE;
		byte[] high = upper;
		byte highFlags = upper == null ? BOUND_ABSENT : BOUND_INCLUSIVE;
		if (lastBytes != null) {
			// Resume beside the row last handed out, not at the start of the range.
			if (ascending) {
				low = lastBytes;
				lowFlags = BOUND_EXCLUSIVE;
			}
			else {
				high = lastBytes;
				highFlags = BOUND_EXCLUSIVE;
			}
			TURNAROUNDS.incrementAndGet();
		}
		cursor = opener.open(low, lowFlags, high, highFlags, !ascending);
		opened = true;
		openedAscending = ascending;
	}

	/**
	 * Hand out the pending row.
	 *
	 * @param ascending true for a step up, false for a step down
	 * @return the indexed value of the row, or null when that direction is exhausted
	 */
	private Field take(boolean ascending) throws IOException {
		if (!advance(ascending)) {
			return null;
		}
		byte[] bytes = pending;
		IndexField field = pendingField;
		pending = null;
		pendingField = null;
		primed = false;
		lastKey = field;
		lastBytes = bytes;
		SERVED_ROWS.incrementAndGet();
		// The Java iterator hands callers the indexed value, not the whole index key;
		// callers compare and use that value.
		return field.getIndexedField();
	}

	/**
	 * @param bytes raw index key bytes from the kernel
	 * @return the decoded index field
	 */
	private IndexField decode(byte[] bytes) {
		IndexField field = keyType.newField();
		field.setBinaryData(bytes);
		return field;
	}

	private void closeCursor() {
		if (cursor != null) {
			cursor.close();
			cursor = null;
		}
	}

	/**
	 * Release the kernel cursor. A stream read to the end closes itself.
	 */
	void close() {
		closeCursor();
	}
}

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
 * This is a read-only, forward-only view. {@link #previous()} and
 * {@link #delete()} refuse loudly instead of silently falling back, because a
 * caller that mixes the two would see a stream the kernel never produced.
 */
public class NativeIndexFieldIterator implements DBFieldIterator {

	/**
	 * Switch for the native index-row path. Off by default: with the switch off
	 * every row comes from the Java B-tree and the database bytes never change.
	 */
	public static final String ENABLED_PROPERTY = "ghidra.db.nativeL2IndexRow.enabled";

	private static final AtomicLong SERVED_ROWS = new AtomicLong();
	private static final AtomicLong UNSUPPORTED_ITERATORS = new AtomicLong();
	private static final AtomicLong FALLBACK_WARNINGS = new AtomicLong();
	private static final AtomicLong DELETE_REFUSED = new AtomicLong();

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
		return Boolean.getBoolean(ENABLED_PROPERTY);
	}

	public static long servedRows() {
		return SERVED_ROWS.get();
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

	/** A bound is absent: the range is open on that side. */
	static final byte BOUND_ABSENT = 0;
	/** A bound includes the byte range end. */
	static final byte BOUND_INCLUSIVE = 1;

	/**
	 * Opens the kernel cursor for this scan. Passed in by the caller that owns the
	 * buffer manager and the table, so the cursor opens only when the first row is
	 * asked for.
	 */
	interface CursorOpener {

		NativeRawKeyCursor open(byte[] lower, byte lowerFlags, byte[] upper, byte upperFlags)
				throws IOException;
	}

	private final IndexField keyType;
	private final CursorOpener opener;
	private final byte[] lower;
	private final byte[] upper;

	private NativeRawKeyCursor cursor;
	private boolean opened;
	private byte[] pending;
	private boolean drained;
	private IndexField lastKey;

	/**
	 * @param keyType index key type (indexed field plus primary key)
	 * @param opener opens the kernel cursor on first use
	 * @param lower inclusive lower bound bytes, or null for no minimum
	 * @param upper inclusive upper bound bytes, or null for no maximum
	 */
	NativeIndexFieldIterator(IndexField keyType, CursorOpener opener, byte[] lower, byte[] upper) {
		this.keyType = keyType;
		this.opener = opener;
		this.lower = lower;
		this.upper = upper;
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
		Field primaryKey = keyType.getPrimaryKey();
		int primaryLength = primaryKey.length();
		byte[] lowestKey = new byte[primaryLength];
		byte[] highestKey = new byte[primaryLength];
		java.util.Arrays.fill(highestKey, (byte) 0xff);
		Field primaryMin = primaryKey.newField();
		primaryMin.setBinaryData(lowestKey);
		Field primaryMax = primaryKey.newField();
		primaryMax.setBinaryData(highestKey);
		byte[] lower = minField != null ? keyType.newIndexField(minField, primaryMin).getBinaryData()
				: null;
		byte[] upper = maxField != null ? keyType.newIndexField(maxField, primaryMax).getBinaryData()
				: null;
		return new byte[][] { lower, upper };
	}

	@Override
	public boolean hasNext() throws IOException {
		if (pending != null) {
			return true;
		}
		if (drained) {
			return false;
		}
		// The Java iterator yields one row per distinct indexed value, not one row per
		// record: skip the remaining records which share the value we just returned.
		while (true) {
			byte[] bytes = nextKeyBytes();
			if (bytes == null) {
				drained = true;
				return false;
			}
			if (!decode(bytes).hasSameIndexValue(lastKey)) {
				pending = bytes;
				return true;
			}
		}
	}

	@Override
	public Field next() throws IOException {
		if (!hasNext()) {
			throw new NoSuchElementException("no more native index rows");
		}
		byte[] bytes = pending;
		pending = null;
		IndexField field = decode(bytes);
		lastKey = field;
		SERVED_ROWS.incrementAndGet();
		// The Java iterator hands callers the indexed value, not the whole index key;
		// callers compare and use that value.
		return field.getIndexedField();
	}

	@Override
	public boolean hasPrevious() throws IOException {
		return false;
	}

	@Override
	public Field previous() throws IOException {
		throw new UnsupportedOperationException("native index rows are forward only");
	}

	@Override
	public boolean delete() throws IOException {
		DELETE_REFUSED.incrementAndGet();
		throw new UnsupportedOperationException("native index rows are read only");
	}

	/**
	 * Read the next key, opening the cursor on first use.
	 *
	 * @return raw index key bytes or null when the range is exhausted
	 */
	private byte[] nextKeyBytes() throws IOException {
		if (!opened) {
			opened = true;
			cursor = opener.open(lower, lower == null ? BOUND_ABSENT : BOUND_INCLUSIVE, upper,
				upper == null ? BOUND_ABSENT : BOUND_INCLUSIVE);
		}
		if (cursor == null) {
			return null;
		}
		byte[] key = cursor.nextKey();
		if (key == null) {
			cursor.close();
			cursor = null;
		}
		return key;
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

	/**
	 * Release the kernel cursor. A stream read to the end closes itself.
	 */
	void close() {
		if (cursor != null) {
			cursor.close();
			cursor = null;
		}
	}

	private static boolean isNegative(byte[] bytes) {
		return bytes != null && (bytes[0] & 0x80) != 0;
	}




	/**
	 * Compare two indexed values of the same width the way the field type orders
	 * them: two's complement for a signed type, unsigned bytes otherwise.
	 */
}

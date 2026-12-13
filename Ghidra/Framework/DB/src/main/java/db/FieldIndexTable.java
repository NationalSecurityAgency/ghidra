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
import java.util.ArrayList;
import java.util.List;
import java.util.NoSuchElementException;

import ghidra.util.Msg;

/**
 * <code>FieldIndexTable</code> provides a simplified index table whose key is
 * a fixed or variable length {@link IndexField} which consists of a concatenation of
 * the index field value and associated primary table key.
 */
public class FieldIndexTable extends IndexTable {

	private static final Field[] fields = {};

	private static final String[] fieldNames = {};

	private final IndexField indexKeyType;

	/** Kernel maintenance handle for the backing index table (DA134), or
	 * null when the native route is off/unavailable. Reopened lazily
	 * whenever the backing root moves (split, rollback, Java fallback). */
	private NativeFieldKeyTable nativeWriter;

	/** Perfopt (third cut): cached point-query table handle (opened via
	 * {@code NativeRawKeyCursor.openTableHandle}), reused across the ~44k
	 * findPrimaryKeysNative calls instead of open/close per query. Guarded
	 * exactly like {@link #nativeWriter}: reopened lazily whenever the
	 * backing root moves, and dropped on any kernel failure so the next
	 * query falls back whole. 0 means "no cached handle". */
	private long nativePointQueryTable;
	private int nativePointQueryRoot = Integer.MIN_VALUE;

	/**
	 * Construct a new secondary index which is based upon a specific field column within the
	 * primary table.
	 * @param primaryTable primary table
	 * @param colIndex field column index
	 * @throws IOException thrown if IO error occurs
	 */
	FieldIndexTable(Table primaryTable, int colIndex) throws IOException {
		this(primaryTable, primaryTable.getDBHandle()
				.getMasterTable()
				.createTableRecord(
					primaryTable.getName(), getIndexTableSchema(primaryTable, colIndex), colIndex));
	}

	/**
	 * Construct a new or existing secondary index. An existing index must have
	 * its root ID specified within the tableRecord.
	 * @param primaryTable primary table.
	 * @param indexTableRecord specifies the index parameters.
	 * @throws IOException thrown if an IO error occurs
	 */
	FieldIndexTable(Table primaryTable, TableRecord indexTableRecord) throws IOException {
		super(primaryTable, indexTableRecord);
		indexKeyType = (IndexField) indexTable.getSchema().getKeyFieldType();
	}

	/**
	 * Generate index table schema for specified primaryTable and index column
	 * @param primaryTable primary table
	 * @param colIndex index column
	 * @return index table schema
	 */
	private static Schema getIndexTableSchema(Table primaryTable, int colIndex) {
		Schema primarySchema = primaryTable.getSchema();
		Field indexedField = primarySchema.getField(colIndex);
		Field primaryKeyType = primarySchema.getKeyFieldType();
		IndexField indexKeyField = new IndexField(indexedField, primaryKeyType);
		return new Schema(0, indexKeyField, "IndexKey", fields, fieldNames);
	}

	@Override
	Field[] findPrimaryKeys(Field indexValue) throws IOException {

		Field[] nativeKeys = findPrimaryKeysNative(indexValue);
		if (nativeKeys != null) {
			return nativeKeys;
		}

		IndexField indexField =
			indexKeyType.newIndexField(indexValue, getPrimaryTableKeyType().getMinValue());

		DBFieldIterator iter = indexTable.fieldKeyIterator(indexField);
		ArrayList<IndexField> list = new ArrayList<>(20);
		while (iter.hasNext()) {
			IndexField f = (IndexField) iter.next();
			if (!f.hasSameIndexValue(indexField)) {
				break;
			}
			if (indexField.usesTruncatedFieldValue()) {
				// Must check actual record if index value was truncated
				DBRecord rec = primaryTable.getRecord(f.getPrimaryKey());
				Field val = rec.getField(indexColumn);
				if (!indexValue.equals(val)) {
					continue;
				}
			}
			list.add(f);
		}
		Field[] keys = new Field[list.size()];
		for (int i = 0; i < keys.length; i++) {
			IndexField f = list.get(i);
			keys[i] = f.getPrimaryKey();
		}
		return keys;
	}

	@Override
	int getKeyCount(Field indexValue) throws IOException {
		return findPrimaryKeys(indexValue).length;
	}

	/**
	 * The kernel point-query route for {@link #findPrimaryKeys} (LS-3 T2
	 * step 1 fixed-width DA129; step 2 variable-length DA130): one bounded
	 * raw-key scan over {@code [value+minPk, value+maxPk]} returns every
	 * primary key carrying that value. The scan iterator cannot be reused
	 * here -- it de-duplicates by index value, and a point query needs all
	 * of them -- so this reads the raw cursor itself and decodes each key
	 * (variable keys via {@code read()}, since {@code setBinaryData}
	 * refuses them). Truncated values are rechecked against the primary
	 * record, exactly as the Java path does.
	 * <p>
	 * The only silent refusal is the switch being off (the pre-existing
	 * behaviour); any kernel failure is counted and falls back whole --
	 * the Java B-tree reads the same backing table, so the answer is
	 * never torn, only slower.
	 *
	 * @param indexValue the field value to search for
	 * @return the primary keys, or null to keep the Java path
	 */
	private Field[] findPrimaryKeysNative(Field indexValue) throws IOException {
		if (!NativeIndexFieldIterator.isEnabled()) {
			return null;
		}
		IndexField probe =
			indexKeyType.newIndexField(indexValue, getPrimaryTableKeyType().getMinValue());
		boolean recheckTruncated = probe.usesTruncatedFieldValue();
		byte[][] range = NativeIndexFieldIterator.bounds(indexKeyType, indexValue, indexValue);
		// Perfopt (third cut): open the bounded range cursor on the cached
		// table handle instead of open+close per query. The handle is keyed
		// on the backing root exactly like nativeWriter: maintenance splits
		// move the root, which retires this handle on the next query. Any
		// kernel failure drops it and keeps the whole Java fallback.
		long pointQueryTable = nativePointQueryTable();
		if (pointQueryTable == 0) {
			return null;
		}
		try (NativeRawKeyCursor cursor = NativeRawKeyCursor.openForTable(pointQueryTable,
				range[0], NativeRawKeyCursor.INCLUSIVE, range[1],
				NativeRawKeyCursor.INCLUSIVE, false)) {
			List<Field> keys = new ArrayList<>();
			byte[] bytes;
			while ((bytes = cursor.nextKey()) != null) {
				IndexField f = indexKeyType.newField();
				if (indexKeyType.isVariableLength()) {
					// setBinaryData refuses variable keys by design; read()
					// walks the length-prefixed value then the primary key.
					f.read(new BinaryDataBuffer(bytes), 0);
				}
				else {
					f.setBinaryData(bytes);
				}
				if (!f.hasSameIndexValue(probe)) {
					continue;
				}
				if (recheckTruncated) {
					// Stored keys carry at most 64 chars of the value: several
					// originals can share the probe's truncated form, so only
					// the exact primary record settles membership -- the same
					// recheck the Java path performs.
					DBRecord rec = primaryTable.getRecord(f.getPrimaryKey());
					if (rec == null || !indexValue.equals(rec.getField(indexColumn))) {
						continue;
					}
				}
				keys.add(f.getPrimaryKey());
			}
			NativeIndexFieldIterator.recordPointQuery();
			return keys.toArray(new Field[0]);
		}
		catch (IOException | RuntimeException e) {
			NativeIndexFieldIterator.recordFallback();
			Msg.warn(this,
				"native point query unavailable for " + indexTable.getName() + ": " +
					e.getMessage());
			// A stale cached handle must not poison every later query: drop
			// it (the next call reopens), mirroring closeNativeWriter().
			closeNativePointQueryTable();
			return null;
		}
	}

	/**
	 * The cached point-query table handle (Perfopt third cut), reopened
	 * lazily whenever the backing root moves. Returns 0 when the kernel
	 * refuses the open (the caller keeps the Java path, whole).
	 */
	private long nativePointQueryTable() throws IOException {
		int backingRoot = indexTable.getRootBufferId();
		if (nativePointQueryTable != 0 && nativePointQueryRoot == backingRoot) {
			return nativePointQueryTable;
		}
		closeNativePointQueryTable();
		nativePointQueryTable = NativeRawKeyCursor.openTableHandle(db.getBufferMgr(),
			backingRoot, indexKeyType.getFieldType(), indexTable.getSchema().getVersion());
		nativePointQueryRoot = backingRoot;
		return nativePointQueryTable;
	}

	private void closeNativePointQueryTable() {
		if (nativePointQueryTable != 0) {
			NativeRawKeyCursor.closeTableHandle(nativePointQueryTable);
			nativePointQueryTable = 0;
		}
		nativePointQueryRoot = Integer.MIN_VALUE;
	}

	/**
	 * Cursor opener on the cached point-query table handle (DA155).
	 * Every scan stream used to pay a fresh gn_table_open (root-page
	 * validation + handle insert) plus gn_table_close/dispose per cursor;
	 * the read-only raw-iter path needs only a cursor over the handle, so
	 * all three native iterators now share the root-keyed handle exactly
	 * like findPrimaryKeysNative, and a failed open drops the handle so the
	 * next use reopens instead of poisoning every later scan. The opener
	 * re-resolves the handle at first-advance time, so a root that moved
	 * since construction reopens at the new root rather than scanning a
	 * stale tree; NativeFallbackFieldIterator still rebuilds the Java
	 * stream on any consume-time IOException.
	 */
	private NativeIndexFieldIterator.CursorOpener sharedCursorOpener() {
		return (lower, lowerFlags, upper, upperFlags, descending) -> {
			long table = nativePointQueryTable();
			if (table == 0) {
				throw new IOException(
					"native shared table handle unavailable for " + indexTable.getName());
			}
			try {
				return NativeRawKeyCursor.openForTable(table, lower, lowerFlags, upper,
					upperFlags, descending);
			}
			catch (IOException | RuntimeException e) {
				closeNativePointQueryTable();
				throw e;
			}
		};
	}

	@Override
	void addEntry(DBRecord record) throws IOException {
		Field indexedField = record.getField(indexColumn);
		if (isSparseIndex && indexedField.isNull()) {
			return;
		}
		IndexField f = indexKeyType.newIndexField(indexedField, record.getKeyField());
		if (tryNativeMaintain(f, true)) {
			return;
		}
		DBRecord rec = indexTable.getSchema().createRecord(f);
		indexTable.putRecord(rec);
	}

	@Override
	void deleteEntry(DBRecord record) throws IOException {
		Field indexedField = record.getField(indexColumn);
		if (isSparseIndex && indexedField.isNull()) {
			return;
		}
		IndexField f = indexKeyType.newIndexField(indexedField, record.getKeyField());
		if (tryNativeMaintain(f, false)) {
			return;
		}
		indexTable.deleteRecord(f);
	}

	/**
	 * Route one index maintenance operation to the kernel (DA134,
	 * variable-length indexes only for now; fixed-width maintenance is a
	 * later batch). The kernel handle is cached per backing root: a root
	 * mismatch (split published by the kernel, Java fallback write, or a
	 * transaction rollback restoring the persisted root) reopens it, so
	 * the Java table record stays the single root authority. Any failure
	 * is counted and the caller keeps the whole Java path for this entry.
	 *
	 * @param f the full index key to insert or delete
	 * @param put true to add the entry, false to delete it
	 * @return true when the kernel applied the operation
	 */
	private boolean tryNativeMaintain(IndexField f, boolean put) {
		NativeFieldKeyTable writer = nativeWriter();
		if (writer == null) {
			return false;
		}
		try {
			byte[] keyBytes = writeKeyBytes(f);
			int newRoot = put ? writer.put(keyBytes) : writer.delete(keyBytes);
			indexTable.updateRootBufferIdFromNative(newRoot);
			NativeIndexFieldIterator.recordMaintenanceWrite();
			return true;
		}
		catch (IOException | RuntimeException e) {
			NativeIndexFieldIterator.recordFallback();
			Msg.warn(this, "native index maintenance unavailable for " +
				indexTable.getName() + ": " + e.getMessage());
			closeNativeWriter();
			return false;
		}
	}

	private NativeFieldKeyTable nativeWriter() {
		if (!NativeIndexFieldIterator.isEnabled()) {
			return null;
		}
		int keyType = indexKeyType.getFieldType() & 0xff;
		// Routed shapes (DA134 var + DA135 fixed + DA140 locator): every
		// IndexField shape whose component order the kernel defines
		// (String/Long var, Byte/Short/Int/Long/Boolean + Long fixed, and
		// their legacy implicit-id forms). Anything else keeps Java whole.
		boolean routed = switch (keyType) {
			case 0x30, 0x31, 0x32, 0x33, 0x34, 0x36, 0x80, 0x81, 0x82, 0x84 -> true;
			default -> false;
		};
		if (!routed) {
			return null;
		}
		int backingRoot = indexTable.getRootBufferId();
		if (nativeWriter != null && nativeWriter.rootBufferId() == backingRoot) {
			return nativeWriter;
		}
		closeNativeWriter();
		nativeWriter = NativeFieldKeyTable.open(db.getBufferMgr(), backingRoot,
			(byte) keyType, indexTable.getSchema().getVersion());
		return nativeWriter;
	}

	private void closeNativeWriter() {
		if (nativeWriter != null) {
			nativeWriter.close();
			nativeWriter = null;
		}
	}

	/**
	 * Release the cached native handles (Perfopt third cut). Native handles
	 * must never outlive the buffer-manager generation (Table.closeStorage
	 * contract): FieldIndexTable is not a Table, so DBHandle's close/reload
	 * walks cannot reach it -- instead each cached handle is keyed on the
	 * backing root and revalidated per use (nativeWriter()/nativePointQueryTable()),
	 * and any kernel refusal drops it. Called from invalidate() paths when
	 * the backing table is reset; a handle whose root no longer matches is
	 * retired before reuse, never used against a different root.
	 */
	void releaseNativeHandles() {
		closeNativeWriter();
		closeNativePointQueryTable();
	}

	/** The stored encoding of an index key: {@code Field.write} layout
	 * (length-prefixed value, then primary key), matching kernel bounds. */
	private static byte[] writeKeyBytes(IndexField f) throws IOException {
		byte[] buf = new byte[f.length()];
		BinaryDataBuffer buffer = new BinaryDataBuffer(buf);
		int len = f.write(buffer, 0);
		return len == buf.length ? buf : java.util.Arrays.copyOf(buf, len);
	}

	@Override
	DBFieldIterator indexIterator() throws IOException {
		DBFieldIterator nativeIterator = nativeIndexIterator(null, null, null, true);
		return nativeIterator != null ? nativeIterator : new IndexFieldIterator();
	}

	@Override
	DBFieldIterator indexIterator(Field minField, Field maxField, boolean before)
			throws IOException {
		DBFieldIterator nativeIterator = nativeIndexIterator(minField, maxField, null, before);
		return nativeIterator != null ? nativeIterator
				: new IndexFieldIterator(minField, maxField, before);
	}

	@Override
	DBFieldIterator indexIterator(Field minField, Field maxField, Field startField, boolean before)
			throws IOException {
		DBFieldIterator nativeIterator = nativeIndexIterator(minField, maxField, startField, before);
		return nativeIterator != null ? nativeIterator
				: new IndexFieldIterator(minField, maxField, startField, before);
	}

	/**
	 * Build the native index-row iterator for a scan, or null when the caller
	 * should use the Java B-tree.
	 * <p>
	 * The kernel compares a signed key family by value (its first byte is
	 * sign-flipped before the byte comparison), so a numeric index range is one
	 * contiguous byte range; a range that crosses zero needs no split. The
	 * translation of the numeric bounds into that byte range lives in
	 * {@link NativeIndexFieldIterator#bounds}.

	 * <p>
	 * Refused forms in M1: a variable-length indexed value (0x34), a start value, and a
	 * backward start ({@code before=false}). Each is counted, so the gap is visible in
	 * {@code unsupportedIterators()} instead of hiding behind Java rows.
	 *
	 * @param minField minimum index value, or null for the absolute minimum
	 * @param maxField maximum index value, or null for the absolute maximum
	 * @param startField value the stream starts at, or null to start at minField
	 * @param before true to start at startField inclusive, false to start after it
	 * @return native iterator, or null to fall back to Java
	 * @throws IOException if the kernel refuses the scan
	 */
	private String columnId() {
		return indexTable.getName() + "#" + indexColumn;
	}

	private DBFieldIterator nativeIndexIterator(Field minField, Field maxField, Field startField,
			boolean before) throws IOException {
		if (!NativeIndexFieldIterator.isEnabled()) {
			return null;
		}
		// A variable-length indexed value (0x34) has no fixed-width key, so the kernel
		// cannot place a bound on it yet: count it and leave the scan to Java.
		if (indexKeyType.isVariableLength()) {
			NativeIndexFieldIterator.recordUnsupported(columnId(), "variable_length");
			return null;
		}
		// A start value is a position, not a bound: it stays on Java.
		if (startField != null) {
			NativeIndexFieldIterator.recordUnsupported(columnId(), "start_field");
			return null;
		}
		try {
			byte[][] range = NativeIndexFieldIterator.bounds(indexKeyType, minField, maxField);
			NativeIndexFieldIterator iterator = new NativeIndexFieldIterator(indexKeyType,
				sharedCursorOpener(), range[0], range[1], before);
			// DA155: no eager prime. The wrapper below covers the first real
			// advance (DA151's consume-time fallback replays zero handed-out
			// rows there, so it stays continuous), and iterators that are
			// constructed but never advanced now pay nothing.
			// DA151: prime only proves the cursor opens once; the first real
			// advance reopens it and can still fail Locked. Wrap so a
			// consume-time IOException rebuilds the Java scan instead of
			// escaping into the caller's pass. startField is null here (see
			// the refusal above), so the three-argument Java form is the
			// same query the callers would have built.
			return new NativeFallbackFieldIterator(iterator,
				() -> new IndexFieldIterator(minField, maxField, before));
		}
		catch (RuntimeException e) {
			// The switch is on but the kernel cannot serve this table: count it and let
			// the Java B-tree answer, exactly as with the switch off.
			NativeIndexFieldIterator.recordFallback();
			Msg.warn(this, "native index rows unavailable for " + indexTable.getName() + ": " +
				e.getMessage());
			return null;
		}
	}

	/**
	 * Iterates over index field values within a specified range.
	 * NOTE: Index fields which have been truncated may be returned out of order.
	 */
	class IndexFieldIterator implements DBFieldIterator {

		private IndexField min;
		private IndexField max;
		private IndexField lastKey;
		private IndexField indexKey;
		private DBFieldIterator indexIterator;
		private boolean hasNext = false;
		private boolean hasPrev = false;

		/**
		 * Construct an index field iterator starting with the minimum index value.
		 * @throws IOException an IO error occurred
		 */
		IndexFieldIterator() throws IOException {
			this(null, null, true);
		}

		/**
		 * Construct an index field iterator.
		 * @param minValue minimum index value or null if no minimum
		 * @param maxValue maximum index value or null if no maximum
		 * @param before if true initial position is before minValue, else position
		 * after maxValue
		 * @throws IOException an IO error occurred
		 */
		IndexFieldIterator(Field minValue, Field maxValue, boolean before) throws IOException {

			if (primaryTable.getSchema().getField(indexColumn).isVariableLength()) {
				throw new UnsupportedOperationException(
					"Due to potential truncation issues, operation not permitted on variable length fields");
			}

			Field primaryKeyType = getPrimaryTableKeyType();
			min = minValue != null
					? indexKeyType.newIndexField(minValue, primaryKeyType.getMinValue())
					: null;
			max = maxValue != null
					? indexKeyType.newIndexField(maxValue, primaryKeyType.getMaxValue())
					: null;

			IndexField start = null;
			if (before && minValue != null) {
				start = min;
			}
			else if (!before && maxValue != null) {
				start = max;
			}

			if (start != null) {
				indexIterator = indexTable.fieldKeyIterator(min, max, start);
			}
			else {
				indexIterator = indexTable.fieldKeyIterator(min, max, before);
			}

			if (indexIterator.hasNext()) {
				indexIterator.next();
				if (before) {
					indexIterator.previous();
				}
			}
		}

		/**
		 * Construct an index field iterator.  The iterator is positioned at index
		 * value identified by startValue.
		 * @param minValue minimum index value or null if no minimum
		 * @param maxValue maximum index value or null if no maximum
		 * @param startValue initial index value position
		 * @param before if true initial position is before minValue, else position
		 * after maxValue
		 * @throws IOException an IO error occurred
		 */
		IndexFieldIterator(Field minValue, Field maxValue, Field startValue, boolean before)
				throws IOException {

			if (primaryTable.getSchema().getField(indexColumn).isVariableLength()) {
				throw new UnsupportedOperationException(
					"Due to potential truncation issues, operation not permitted on variable length fields");
			}

			if (startValue == null) {
				throw new IllegalArgumentException("starting index value required");
			}

			Field primaryKeyType = getPrimaryTableKeyType();
			min = minValue != null
					? indexKeyType.newIndexField(minValue, primaryKeyType.getMinValue())
					: null;
			max = maxValue != null
					? indexKeyType.newIndexField(maxValue, primaryKeyType.getMaxValue())
					: null;

			IndexField start = indexKeyType.newIndexField(startValue,
				before ? primaryKeyType.getMinValue() : primaryKeyType.getMaxValue());

			indexIterator = indexTable.fieldKeyIterator(min, max, start);

			if (indexIterator.hasNext()) {
				IndexField f = (IndexField) indexIterator.next();
				if (before || !f.getIndexedField().equals(startValue)) {
					indexIterator.previous();
				}
			}
		}

		@Override
		public boolean hasNext() throws IOException {
			if (hasNext) {
				return true;
			}
			hasPrev = false;  // TODO ???
			indexKey = (IndexField) indexIterator.next();
			int skipCnt = 0;
			while (indexKey != null && indexKey.hasSameIndexValue(lastKey)) {
				if (++skipCnt > 10) {
					// Reinit iterator to skip large number of same index value
					indexIterator =
						indexTable.fieldKeyIterator(min, max, indexKeyType.newIndexField(
							indexKey.getIndexedField(), getPrimaryTableKeyType().getMaxValue()));
					skipCnt = 0;
				}
				indexKey = (IndexField) indexIterator.next();
			}

			if (indexKey == null) {
				return false;
			}

			hasNext = true;
			return true;
		}

		@Override
		public boolean hasPrevious() throws IOException {
			if (hasPrev) {
				return true;
			}
			hasNext = false;  // TODO ???
			indexKey = (IndexField) indexIterator.previous();
			int skipCnt = 0;
			while (indexKey != null && indexKey.hasSameIndexValue(lastKey)) {
				if (++skipCnt > 10) {
					// Reinit iterator to skip large number of same index value
					indexIterator =
						indexTable.fieldKeyIterator(min, max, indexKeyType.newIndexField(
							indexKey.getIndexedField(), getPrimaryTableKeyType().getMinValue()));
					skipCnt = 0;
				}
				indexKey = (IndexField) indexIterator.previous();
			}

			if (indexKey == null) {
				return false;
			}

			hasPrev = true;
			return true;
		}

		@Override
		public Field next() throws IOException {
			if (hasNext || hasNext()) {
				hasNext = false;
				hasPrev = true;
				lastKey = indexKey;
				return indexKey.getIndexedField();
			}
			return null;
		}

		@Override
		public Field previous() throws IOException {
			if (hasPrev || hasPrevious()) {
				hasNext = true;
				hasPrev = false;
				lastKey = indexKey;
				return indexKey.getIndexedField();
			}
			return null;
		}

		/**
		 * Delete all primary records which have the current
		 * index value (lastKey).
		 * @see db.DBFieldIterator#delete()
		 */
		@Override
		public boolean delete() throws IOException {
			if (lastKey == null) {
				return false;
			}
			synchronized (db) {
				Field[] keys = findPrimaryKeys(lastKey.getIndexedField());
				for (Field key : keys) {
					primaryTable.deleteRecord(key);
				}
				lastKey = null;
				return true;
			}
		}
	}

	@Override
	boolean hasRecord(Field field) throws IOException {
		IndexField indexField =
			indexKeyType.newIndexField(field, getPrimaryTableKeyType().getMinValue());
		DBFieldIterator iter = indexTable.fieldKeyIterator(indexField);
		while (iter.hasNext()) {
			IndexField f = (IndexField) iter.next();
			if (!f.hasSameIndexValue(indexField)) {
				return false;
			}
			if (indexField.usesTruncatedFieldValue()) {
				// Must check actual record if index value was truncated
				DBRecord rec = primaryTable.getRecord(f.getPrimaryKey());
				Field val = rec.getField(indexColumn);
				if (!field.equals(val)) {
					continue; // skip
				}
			}
			return true;
		}
		return false;
	}

	@Override
	DBFieldIterator keyIterator() throws IOException {
		return new PrimaryKeyIterator();
	}

	/**
	 * Build a native single-value primary-key iterator, or null when the caller
	 * should use the Java B-tree. The before/after overloads are the
	 * {@code startField == endField} case of {@link #keyIterator(Field, Field, boolean)}:
	 * {@code before} walks up from the first primary key of the value, and
	 * {@code after} walks down from the last one. With an explicit primary key,
	 * the start position is immediately beside that exact index row. A null
	 * primary key means the minimum/maximum key for the indexed value, depending
	 * on direction.
	 */
	private DBFieldIterator nativeSingleValueKeyIterator(Field startField, Field primaryKey,
			boolean before) throws IOException {
		if (!NativeIndexFieldIterator.isEnabled()) {
			return null;
		}
		if (startField == null) {
			return null;
		}
		if (indexKeyType.isVariableLength()) {
			NativeIndexFieldIterator.recordUnsupported(columnId(), "variable_length");
			return null;
		}
		try {
			Field key = primaryKey != null ? primaryKey
					: before ? getPrimaryTableKeyType().getMinValue()
							: getPrimaryTableKeyType().getMaxValue();
			byte[] start = indexKeyType.newIndexField(startField, key).getBinaryData();
			NativePrimaryKeyIterator iterator = new NativePrimaryKeyIterator(indexKeyType,
				sharedCursorOpener(), null, null, start, before, primaryTable);
			// DA155: no eager prime -- see nativeIndexIterator; the wrapper's
			// first-advance fallback (zero rows handed out) covers the
			// locked-root-page case prime used to surface at construction.
			// DA151: wrap for consume-time fallback (see nativeIndexIterator).
			// before=true walks up from the start value (after=false), and
			// before=false walks down from it (after=true).
			return new NativeFallbackFieldIterator(iterator, () -> {
				if (primaryKey == null) {
					return new PrimaryKeyIterator(startField, !before);
				}
				return new PrimaryKeyIterator(null, null, startField, primaryKey, !before);
			});
		}
		catch (RuntimeException e) {
			NativeIndexFieldIterator.recordFallback();
			Msg.warn(this, "native primary keys unavailable for " + indexTable.getName() + ": " +
				e.getMessage());
			return null;
		}
	}

	// DA155: cursorOpener() (fresh gn_table_open per scan) is replaced by
	// sharedCursorOpener() above; there is no second opener path to audit.

	@Override
	DBFieldIterator keyIteratorBefore(Field startField) throws IOException {
		DBFieldIterator iterator = nativeSingleValueKeyIterator(startField, null, true);
		if (iterator != null) {
			return iterator;
		}
		return new PrimaryKeyIterator(startField, false);
	}

	@Override
	DBFieldIterator keyIteratorAfter(Field startField) throws IOException {
		DBFieldIterator iterator = nativeSingleValueKeyIterator(startField, null, false);
		if (iterator != null) {
			return iterator;
		}
		return new PrimaryKeyIterator(startField, true);
	}

	@Override
	DBFieldIterator keyIteratorBefore(Field startField, Field primaryKey) throws IOException {
		DBFieldIterator iterator = nativeSingleValueKeyIterator(startField, primaryKey, true);
		if (iterator != null) {
			return iterator;
		}
		return new PrimaryKeyIterator(null, null, startField, primaryKey, false);
	}

	@Override
	DBFieldIterator keyIteratorAfter(Field startField, Field primaryKey) throws IOException {
		DBFieldIterator iterator = nativeSingleValueKeyIterator(startField, primaryKey, false);
		if (iterator != null) {
			return iterator;
		}
		return new PrimaryKeyIterator(null, null, startField, primaryKey, true);
	}

	@Override
	DBFieldIterator keyIterator(Field startField, Field endField, boolean atStart)
			throws IOException {
		DBFieldIterator nativeIterator = nativePrimaryKeyIterator(startField, endField, atStart);
		return nativeIterator != null ? nativeIterator
				: new PrimaryKeyIterator(startField, endField, atStart ? startField : endField,
					atStart ? getPrimaryTableKeyType().getMinValue()
							: getPrimaryTableKeyType().getMaxValue(),
					!atStart);
	}

	/**
	 * Build the native primary-key iterator for a bounded scan, or null when the
	 * caller should use the Java B-tree.
	 * <p>
	 * Unlike {@link #nativeIndexIterator}, no start value is declined here:
	 * this overload carries no separate start field, only the range ends, and
	 * {@code atStart} selects which end the stream starts from. The translation
	 * of the numeric bounds into the byte range is shared with
	 * {@code nativeIndexIterator} through {@link NativeIndexFieldIterator#bounds},
	 * which already puts the smallest primary key at the low end and the
	 * largest at the high end, so both ends of the range are inside it.
	 * <p>
	 * Switch: the same {@code ghidra.db.nativeL2IndexRow.enabled} gate as the
	 * index-value path. One switch for the whole native index-row read path -
	 * a second switch would only split one on/off decision into two.
	 *
	 * @param startField minimum index value, or null for the absolute minimum
	 * @param endField maximum index value, or null for the absolute maximum
	 * @param atStart true to start at the minimum and step up, false to start at
	 *            the maximum and step down
	 * @return native iterator, or null to fall back to Java
	 * @throws IOException if the kernel refuses the scan
	 */
	private DBFieldIterator nativePrimaryKeyIterator(Field startField, Field endField,
			boolean atStart) throws IOException {
		if (!NativeIndexFieldIterator.isEnabled()) {
			return null;
		}
		// A variable-length indexed value (0x34) has no fixed-width key, so the kernel
		// cannot place a bound on it yet: count it and leave the scan to Java.
		if (indexKeyType.isVariableLength()) {
			NativeIndexFieldIterator.recordUnsupported(columnId(), "variable_length");
			return null;
		}
		try {
			byte[][] range = NativeIndexFieldIterator.bounds(indexKeyType, startField, endField);
			NativePrimaryKeyIterator iterator = new NativePrimaryKeyIterator(indexKeyType,
				sharedCursorOpener(), range[0], range[1], null, atStart, primaryTable);
			// DA155: no eager prime -- see nativeIndexIterator.
			// DA151: wrap for consume-time fallback; the factory is the same
			// expression keyIterator(startField, endField, atStart) builds.
			return new NativeFallbackFieldIterator(iterator, () -> new PrimaryKeyIterator(
				startField, endField, atStart ? startField : endField,
				atStart ? getPrimaryTableKeyType().getMinValue()
						: getPrimaryTableKeyType().getMaxValue(),
				!atStart));
		}
		catch (RuntimeException e) {
			// The switch is on but the kernel cannot serve this table: count it and let
			// the Java B-tree answer, exactly as with the switch off.
			NativeIndexFieldIterator.recordFallback();
			Msg.warn(this, "native primary keys unavailable for " + indexTable.getName() + ": " +
				e.getMessage());
			return null;
		}
	}

	@Override
	DBFieldIterator keyIterator(Field minField, Field maxField, Field startField, boolean before)
			throws IOException {
		return new PrimaryKeyIterator(minField, maxField, startField,
			before ? getPrimaryTableKeyType().getMinValue()
					: getPrimaryTableKeyType().getMaxValue(),
			!before);
	}

	/**
	 * Iterates over primary keys which correspond to index field values within a specified range.
	 * NOTE: Primary keys corresponding to index fields which have been truncated may be returned out of order.
	 */
	private class PrimaryKeyIterator implements DBFieldIterator {

		private IndexField min;
		private IndexField max;
		private DBFieldIterator indexIterator;

		private boolean hasNext = false;
		private boolean hasPrev = false;
		private IndexField key;
		private IndexField lastKey;

		/**
		 * Construct a key iterator starting with the minimum secondary key.
		 * @throws IOException thrown if IO error occurs
		 */
		PrimaryKeyIterator() throws IOException {
			indexIterator = indexTable.fieldKeyIterator();
		}

		/**
		 * Construct a key iterator.  The iterator is positioned immediately before
		 * the key associated with the first occurance of the startValue.
		 * @param startValue indexed field value.
		 * @param after if true the iterator is positioned immediately after
		 * the last occurance of the specified startValue position.
		 * @throws IOException thrown if IO error occurs
		 */
		PrimaryKeyIterator(Field startValue, boolean after) throws IOException {
			this(null, null, startValue, after ? getPrimaryTableKeyType().getMaxValue()
					: getPrimaryTableKeyType().getMinValue(),
				after);
		}

		/**
		 * Construct a key iterator.  The iterator is positioned immediately before
		 * or after the key associated with the specified startValue/primaryKey.
		 * @param minValue minimum index value or null if no minimum
		 * @param maxValue maximum index value or null if no maximum
		 * @param startValue starting index value.
		 * @param primaryKey starting primary key value (ignored if startValue is null).
		 * @param after if true iterator is positioned immediately after
		 * the startValue/primaryKey,
		 * otherwise immediately before.
		 * @throws IOException thrown if IO error occurs
		 */
		PrimaryKeyIterator(Field minValue, Field maxValue, Field startValue, Field primaryKey,
				boolean after) throws IOException {

			Field primaryKeyType = getPrimaryTableKeyType();
			min = minValue != null
					? indexKeyType.newIndexField(minValue, primaryKeyType.getMinValue())
					: null;
			max = maxValue != null
					? indexKeyType.newIndexField(maxValue, primaryKeyType.getMaxValue())
					: null;

			IndexField start = null;
			if (after && startValue == null && maxValue == null) {
				indexIterator = indexTable.fieldKeyIterator(min, max, !after);
				if (indexIterator.hasNext()) {
					indexIterator.next(); // must step beyond max indexed value
				}
			}
			else {
				start =
					startValue != null ? indexKeyType.newIndexField(startValue, primaryKey) : null;
				indexIterator = indexTable.fieldKeyIterator(min, max, start);
				if (indexIterator.hasNext()) {
					Field f = indexIterator.next();
					if (!after || !f.equals(start)) {
						indexIterator.previous();
					}
				}
			}
		}

		/**
		 * If min or max index values was truncated, a comparison of the actual
		 * indexed field value (i.e., primary table value) is done with the min and/or max values.
		 * @param f index field from index table iterator
		 * @return true if field value corresponding to f is outside the min/max range.
		 * It is assumed that the underlying table iterator will not return index values
		 * out of range which do not have the same truncated index value.
		 * @throws IOException thrown if IO error occurs
		 */
		private boolean indexValueOutOfRange(IndexField f) throws IOException {
			Field val = null;
			if (min != null && min.usesTruncatedFieldValue() && min.hasSameIndexValue(f)) {
				DBRecord rec = primaryTable.getRecord(f.getPrimaryKey());
				val = rec.getField(indexColumn);
				if (val.compareTo(min.getNonTruncatedIndexField()) < 0) {
					return true;
				}
			}
			if (max != null && max.usesTruncatedFieldValue() && max.hasSameIndexValue(f)) {
				if (val == null) {
					DBRecord rec = primaryTable.getRecord(f.getPrimaryKey());
					val = rec.getField(indexColumn);
				}
				if (val.compareTo(max.getNonTruncatedIndexField()) > 0) {
					return true;
				}
			}
			return false;
		}

		@Override
		public boolean hasNext() throws IOException {
			if (hasNext) {
				return true;
			}
			while (indexIterator.hasNext()) {
				hasPrev = false;
				key = (IndexField) indexIterator.next();
				if (!indexValueOutOfRange(key)) {
					hasNext = true;
					break;
				}
			}
			return hasNext;
		}

		@Override
		public boolean hasPrevious() throws IOException {
			if (hasPrev) {
				return true;
			}
			while (indexIterator.hasPrevious()) {
				hasNext = false;
				key = (IndexField) indexIterator.previous();
				if (!indexValueOutOfRange(key)) {
					hasPrev = true;
					break;
				}
			}
			return hasPrev;
		}

		@Override
		public Field next() throws IOException {
			if (hasNext()) {
				lastKey = key;
				hasNext = false;
				return key.getPrimaryKey();
			}
			throw new NoSuchElementException();
		}

		@Override
		public Field previous() throws IOException {
			if (hasPrevious()) {
				lastKey = key;
				hasPrev = false;
				return key.getPrimaryKey();
			}
			throw new NoSuchElementException();
		}

		@Override
		public boolean delete() throws IOException {
			if (lastKey != null) {
				Field primaryKey = lastKey.getPrimaryKey();
				lastKey = null;
				return primaryTable.deleteRecord(primaryKey);
			}
			return false;
		}
	}

}

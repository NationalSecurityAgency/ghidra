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

	static void recordUnsupported() {
		UNSUPPORTED_ITERATORS.incrementAndGet();
	}

	static void recordFallback() {
		FALLBACK_WARNINGS.incrementAndGet();
	}

	private final IndexField keyType;
	private final NativeRawKeyCursor cursor;
	private byte[] pending;
	private boolean drained;
	private IndexField lastKey;

	NativeIndexFieldIterator(IndexField keyType, NativeRawKeyCursor cursor) {
		this.keyType = keyType;
		this.cursor = cursor;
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
		while ((pending = cursor.nextKey()) != null) {
			if (!decode(pending).hasSameIndexValue(lastKey)) {
				return true;
			}
			pending = null;
		}
		drained = true;
		close();
		return false;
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
		cursor.close();
	}
}

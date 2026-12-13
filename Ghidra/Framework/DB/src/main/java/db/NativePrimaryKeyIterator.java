/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package db;

import java.io.IOException;
import java.util.NoSuchElementException;

import db.NativeIndexFieldIterator.CursorOpener;

/**
 * Primary-key iterator served by the native kernel instead of the Java B-tree.
 * <p>
 * This mirrors {@link NativeIndexFieldIterator} row for row, with one deliberate
 * difference: it hands out the primary key of <em>every</em> index row, so
 * several records sharing one indexed value come back one by one. The sibling
 * iterator instead yields a single {@link IndexField#getIndexedField()} per
 * distinct indexed value and skips the records behind it.
 * <p>
 * Direction handling is the same as the sibling's: a {@code before} iterator
 * starts at the low end and steps up with {@link #next()}; a {@code !before}
 * iterator starts at the high end and steps down with {@link #previous()}.
 * Turning around mid-scan reopens the kernel cursor with an exclusive bound on
 * the last key handed out, so the next row is the neighbour of the current one
 * rather than the start of the range.
 * <p>
 * {@link #next()} and {@link #previous()} follow the
 * {@link FieldIndexTable.PrimaryKeyIterator} contract: they throw
 * {@link NoSuchElementException} when their direction is exhausted. The
 * {@link DBFieldIterator} interface documents a null return, but every
 * production caller of a primary-key stream reads it with
 * {@code while (hasNext()) next()}, so mirroring the Java iterator is the
 * behaviour-preserving choice.
 */
public class NativePrimaryKeyIterator implements DBFieldIterator {

	private final IndexField keyType;
	private final CursorOpener opener;
	private final byte[] lower;
	private final byte[] upper;
	private final byte[] start;
	private final boolean before;
	private final Table primaryTable;

	private NativeRawKeyCursor cursor;
	private boolean opened;
	private boolean openedAscending;
	/** True from prime() until the first row is handed out by take(). */
	private boolean primed;
	private boolean startApplied;
	private byte[] pending;
	private boolean pendingAscending;
	private Field lastPrimaryKey;
	private byte[] lastBytes;

	/**
	 * @param keyType index key type (indexed field plus primary key)
	 * @param opener opens the kernel cursor, per direction, on first use
	 * @param lower inclusive lower bound bytes, or null for no minimum
	 * @param upper inclusive upper bound bytes, or null for no maximum
	 * @param start initial index key (indexed field plus primary key) for a single-value
	 *            iterator, null to start at the first row at the low end or the last row
	 *            at the high end
	 * @param before true to start below the first matching row and step up, false to
	 *            start above the last matching row and step down
	 * @param primaryTable table {@link #delete()} delegates to, mirroring
	 *            {@code PrimaryKeyIterator.delete()}
	 */
	NativePrimaryKeyIterator(IndexField keyType, CursorOpener opener, byte[] lower, byte[] upper,
			byte[] start, boolean before, Table primaryTable) {
		this.keyType = keyType;
		this.opener = opener;
		this.lower = lower;
		this.upper = upper;
		this.start = start;
		this.before = before;
		this.pendingAscending = before;
		this.primaryTable = primaryTable;
	}

	@Override
	public boolean hasNext() throws IOException {
		return advance(true);
	}

	@Override
	public Field next() throws IOException {
		if (!advance(true)) {
			throw new NoSuchElementException();
		}
		return take();
	}

	@Override
	public boolean hasPrevious() throws IOException {
		return advance(false);
	}

	@Override
	public Field previous() throws IOException {
		if (!advance(false)) {
			throw new NoSuchElementException();
		}
		return take();
	}

	/**
	 * Delete the primary record last handed out. The Java
	 * {@code PrimaryKeyIterator} deletes through the primary table and clears
	 * its last key, so a second call is a no-op returning false; keep both.
	 *
	 * @return true when the primary record was deleted
	 */
	@Override
	public boolean delete() throws IOException {
		if (lastPrimaryKey != null) {
			Field primaryKey = lastPrimaryKey;
			lastPrimaryKey = null;
			return primaryTable.deleteRecord(primaryKey);
		}
		return false;
	}

	/**
	 * DA150: probe the scan at construction time by opening the kernel cursor
	 * and fetching the first row in the starting direction. A locked root
	 * page fails here -- while the caller's construction-time fallback is
	 * still available -- instead of surfacing from the first
	 * {@code hasNext()} of an apparently native iterator.
	 * <p>
	 * Perfopt (second cut): the probed cursor and its pending first row are
	 * <em>kept</em>. A turnaround before any row was handed out re-opens through
	 * {@code position()} in the opposite direction; {@code position()} applies
	 * the start-bound substitution whenever no row has been handed out yet
	 * ({@code lastBytes == null}), regardless of the old {@code startApplied}
	 * gate -- otherwise the opposite-direction first call would scan the
	 * whole table from the far end instead of beside the start row. After a
	 * hand-out, {@code lastBytes != null} takes the exclusive-neighbour
	 * branch as before.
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
		// starting direction (prime kept it; hasPrevious() on a fresh range
		// iterator would otherwise eat the first row). Single-value iterators
		// (start != null) are exempt: both directions are live from the first
		// call, exactly as in the lazy path.
		if (ascending != before && start == null && primed) {
			return false;
		}
		pending = null;
		if (!opened && ascending != before && start == null) {
			// A fresh range iterator sits just before its first row ({@code before}) or
			// just past its last one: the other direction has nothing to hand out, and
			// the caller uses that to tell a fresh iterator from an exhausted one. A
			// single-value iterator has a start row in the middle of the range, so both
			// directions are live from the first call.
			return false;
		}
		if (!opened || openedAscending != ascending) {
			position(ascending);
		}
		else if (cursor == null) {
			return false;
		}
		byte[] bytes = cursor.nextKey();
		if (bytes == null) {
			closeCursor();
			return false;
		}
		pending = bytes;
		pendingAscending = ascending;
		return true;
	}

	/**
	 * Open or reopen the kernel cursor for one direction.
	 *
	 * @param ascending true to walk up the key order, false to walk down
	 */
	private void position(boolean ascending) throws IOException {
		closeCursor();
		byte[] low = lower;
		byte lowFlags = lower == null ? NativeIndexFieldIterator.BOUND_ABSENT
				: NativeIndexFieldIterator.BOUND_INCLUSIVE;
		byte[] high = upper;
		byte highFlags = upper == null ? NativeIndexFieldIterator.BOUND_ABSENT
				: NativeIndexFieldIterator.BOUND_INCLUSIVE;
		if (lastBytes != null) {
			// Resume beside the row last handed out, not at the start of the range.
			if (ascending) {
				low = lastBytes;
				lowFlags = NativeIndexFieldIterator.BOUND_EXCLUSIVE;
			}
			else {
				high = lastBytes;
				highFlags = NativeIndexFieldIterator.BOUND_EXCLUSIVE;
			}
			NativeIndexFieldIterator.recordTurnaround();
		}
		else if (start != null) {
			// The Java before/after iterators start beside the requested exact index
			// row: a before iterator includes it walking up and excludes it walking
			// down, an after iterator does the opposite.
			if (ascending) {
				low = start;
				lowFlags = before ? NativeIndexFieldIterator.BOUND_INCLUSIVE
						: NativeIndexFieldIterator.BOUND_EXCLUSIVE;
			}
			else {
				high = start;
				highFlags = before ? NativeIndexFieldIterator.BOUND_EXCLUSIVE
						: NativeIndexFieldIterator.BOUND_INCLUSIVE;
			}
			startApplied = true;
		}
		cursor = opener.open(low, lowFlags, high, highFlags, !ascending);
		opened = true;
		openedAscending = ascending;
	}

	/**
	 * Unsigned lexicographic comparison of two index keys.
	 */
	private static int compareBytes(byte[] a, byte[] b) {
		if (b == null) {
			return 1;
		}
		for (int i = 0; i < a.length && i < b.length; i++) {
			int cmp = Byte.compareUnsigned(a[i], b[i]);
			if (cmp != 0) {
				return cmp;
			}
		}
		return Integer.compare(a.length, b.length);
	}

	/**
	 * Hand out the pending row.
	 *
	 * @return the primary key of the row
	 */
	private Field take() {
		byte[] bytes = pending;
		pending = null;
		primed = false;
		IndexField field = decode(bytes);
		lastPrimaryKey = field.getPrimaryKey();
		lastBytes = bytes;
		NativeIndexFieldIterator.recordServed();
		return lastPrimaryKey;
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

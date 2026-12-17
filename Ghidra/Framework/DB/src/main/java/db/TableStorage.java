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

import java.io.IOException;

import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * <code>TableStorage</code> is the package-private seam which lets {@link Table}
 * route a subset of its operations to a native table backend (design
 * {@code docs/programdb/design/l1-table-dbrecord-design.md} §5.1).
 * <p>
 * Only the operations a native B+ tree can replace are described here. The Java
 * primary table implementation is <b>not</b> moved behind this interface: when
 * no native backend is selected {@link Table} keeps executing its existing
 * {@link LongKeyRecordNode} code. That keeps the diff and the regression surface
 * of the Java path at zero (design §5.1, decision DA58.5).
 * <p>
 * The interface returns {@link DBRecord} rather than a byte array on purpose, so
 * {@link DBRecordCodec} stays in a single place - the native implementation.
 * The native ABI still carries record bodies as opaque bytes.
 * <p>
 * Implementations are not required to be thread safe: {@link Table} calls all
 * storage methods while holding the {@link DBHandle} lock, exactly as it does
 * for the Java node code.
 */
interface TableStorage extends AutoCloseable {

	/**
	 * Bind this storage to the master row which owns the table's key high-water
	 * mark. The Java backend keeps the no-op default.
	 * @param root master table root buffer id
	 * @param tableNum table number (master row key)
	 * @throws IOException database IO error
	 */
	default void bindMaster(int root, long tableNum) throws IOException {
		// Java backend has no kernel state to bind.
	}

	/**
	 * Allocate the next long key from the bound native kernel. This is a pure
	 * peek: the high-water mark only moves on a successful put.
	 * @return next available long key
	 * @throws IOException database IO error, including an unbound storage
	 */
	default long allocKey() throws IOException {
		throw new UnsupportedOperationException("key allocation is native-only");
	}

	/**
	 * Reset the key high-water mark to {@code Long.MIN_VALUE}, so the next
	 * allocated key is 0. Called only by {@link Table#deleteAll()} after the
	 * rows are gone: a single-row delete never lowers the mark
	 * ({@link Table#deleteRecord(long)}). The Java backend keeps the no-op
	 * default because the mark it reads lives in the master record, which
	 * {@code deleteAll} already resets; a bound native storage instead
	 * rewrites master column 7 in the kernel (LS-2 #10, design DA181).
	 * @throws IOException database IO error
	 */
	default void clearKeys() throws IOException {
		// Java backend: the master-record reset in deleteAll is the whole job.
	}

	/**
	 * Implementation identifier for tests and debug logging.
	 * @return {@code "NATIVE"} for the native backend
	 */
	String impl();

	/**
	 * Number of native calls issued through this storage so far. Zero for a
	 * storage which does not leave the JVM.
	 * @return monotonic call count
	 */
	long nativeCalls();

	/**
	 * Number of rows this backend currently holds, as its own engine reports it.
	 * <p>
	 * The master record's record-count column is only a Java mirror: a kernel
	 * write which does not pass through {@link Table} never advances it, so a
	 * native backend must be asked instead. The default reports "no opinion"
	 * ({@code -1}) and leaves {@link Table#getRecordCount()} on the master
	 * column, which keeps the Java B+ tree path byte-for-byte unchanged.
	 * @return row count, or -1 when this backend keeps no count of its own
	 */
	default int recordCount() {
		return -1;
	}

	/**
	 * True when this storage keeps its own root and page cache, so a root change
	 * written into the master record underneath a live storage makes it stale and
	 * it must be reopened. Storages that read the root from the master record on
	 * every operation report false and survive such a notification.
	 * @return true when {@link Table#tableRecordChanged()} must reset this storage
	 *         after the master record moved the root
	 */
	default boolean tracksOwnRoot() {
		return false;
	}

	/**
	 * Read a record.
	 * @param key primary key
	 * @return decoded record, or null when the key is not present
	 * @throws IOException database IO error
	 */
	DBRecord get(long key) throws IOException;

	/**
	 * Determine if a key is present.
	 * @param key primary key
	 * @return true if the record exists
	 * @throws IOException database IO error
	 */
	boolean has(long key) throws IOException;

	/**
	 * Store a record, replacing any record with the same key.
	 * @param record record to store (its schema must match this storage)
	 * @return new root buffer id and whether the key was inserted
	 * @throws IOException database IO error
	 */
	PutResult put(DBRecord record) throws IOException;

	/**
	 * Store a record while observing the replaced body.
	 * <p>
	 * The observer runs before the record is replaced or inserted, so the caller
	 * can maintain secondary indexes without paying a separate descent to fetch
	 * the old record. A {@code null} argument means the key is being inserted.
	 * The default implementation reads the old record first and then puts.
	 * @param record record to store
	 * @param observer observer of the replaced record, or null for none
	 * @return new root buffer id and whether the key was inserted
	 * @throws IOException database IO error
	 */
	default PutResult put(DBRecord record, OldRecordConsumer observer) throws IOException {
		if (observer != null) {
			observer.accept(get(record.getKey()));
		}
		return put(record);
	}

	/**
	 * Observer of the record a {@link TableStorage#put(DBRecord, OldRecordConsumer)}
	 * replaces.
	 */
	@FunctionalInterface
	interface OldRecordConsumer {
		/**
		 * Handle the replaced record.
		 * @param oldRecord replaced record, or null when the key is new
		 * @throws IOException database IO error
		 */
		void accept(DBRecord oldRecord) throws IOException;
	}

	/**
	 * Delete a record.
	 * @param key primary key
	 * @return new root buffer id and whether a record was deleted
	 * @throws IOException database IO error
	 */
	DeleteResult delete(long key) throws IOException;

	/**
	 * True when this storage can answer a boundary question with a key-only
	 * probe (task 14d-2) instead of materializing a cursor. Callers which only
	 * need "is there a record at or after / at or before this key" should ask
	 * this first; when false they keep using {@link #iterator}.
	 * @return true when {@link #firstKeyInRange}/{@link #lastKeyInRange} avoid a cursor
	 */
	default boolean supportsKeyRangeProbe() {
		return false;
	}

	/**
	 * Smallest key of the inclusive range, or null when the range is empty.
	 * The default implementation derives the answer from an iterator, which is
	 * correct but costs a cursor; a native storage overrides it with one descent.
	 * @param minKey minimum key (inclusive)
	 * @param maxKey maximum key (inclusive)
	 * @return smallest key in range, or null
	 * @throws IOException database IO error
	 */
	default Long firstKeyInRange(long minKey, long maxKey) throws IOException {
		RecordIterator iterator = iterator(minKey, maxKey, minKey, true, true);
		try {
			return iterator.hasNext() ? iterator.next().getKey() : null;
		}
		finally {
			closeIterator(iterator);
		}
	}

	/**
	 * Largest key of the inclusive range, or null when the range is empty.
	 * @param minKey minimum key (inclusive)
	 * @param maxKey maximum key (inclusive)
	 * @return largest key in range, or null
	 * @throws IOException database IO error
	 */
	default Long lastKeyInRange(long minKey, long maxKey) throws IOException {
		RecordIterator iterator = iterator(minKey, maxKey, maxKey, true, false);
		try {
			return iterator.hasPrevious() ? iterator.previous().getKey() : null;
		}
		finally {
			closeIterator(iterator);
		}
	}

	/**
	 * Read one record at a position, without creating a cursor.
	 * <p>
	 * This is the primitive behind {@link Table#getRecordBefore(long)},
	 * {@link Table#getRecordAfter(long)}, {@link Table#getRecordAtOrBefore(long)} and
	 * {@link Table#getRecordAtOrAfter(long)}: at most one record is consumed and no
	 * iterator is left behind. The default implementation uses an iterator; a
	 * native storage overrides it with one positioned descent.
	 * @param startKey initial position
	 * @param inclusive false to start strictly beyond <code>startKey</code>
	 * @param forward true for at-or-after/after, false for at-or-before/before
	 * @return the record, or null when the range is empty
	 * @throws IOException database IO error
	 */
	default DBRecord getRecordAt(long startKey, boolean inclusive, boolean forward)
			throws IOException {
		RecordIterator iterator =
			iterator(Long.MIN_VALUE, Long.MAX_VALUE, startKey, inclusive, forward);
		try {
			if (forward) {
				return iterator.hasNext() ? iterator.next() : null;
			}
			return iterator.hasPrevious() ? iterator.previous() : null;
		}
		finally {
			closeIterator(iterator);
		}
	}

	/**
	 * Create a bidirectional iterator over an inclusive key range.
	 * @param minKey minimum key (inclusive)
	 * @param maxKey maximum key (inclusive)
	 * @param startKey initial position
	 * @param startInclusive false to start strictly beyond <code>startKey</code>
	 * (the before/after cursors of {@link Table})
	 * @param forward true for a forward initial position, false for reverse
	 * @return record iterator with the same contract as the Java iterators
	 * @throws IOException database IO error
	 */
	RecordIterator iterator(long minKey, long maxKey, long startKey, boolean startInclusive,
			boolean forward) throws IOException;

	/**
	 * Discard every outstanding zero-copy record view of this storage.
	 * <p>
	 * A native storage hands out views only inside a single positioned read, and
	 * its own writes invalidate them through the native epoch. This hook covers
	 * the two cases the engine cannot see: an undo/redo which moves the tree
	 * without a write through this storage, and close. The default does nothing.
	 */
	default void invalidateViews() {
		// nothing to invalidate
	}

	/**
	 * Release an iterator returned by {@link #iterator(long, long, long, boolean, boolean)}
	 * before it has been exhausted.
	 * <p>
	 * A {@link RecordIterator} may own per-iterator native resources (a cursor slot
	 * and one cache page of decoded bodies). The normal single-record patterns of
	 * {@link Table} - {@code getRecordBefore/After/AtOrBefore/AtOrAfter} and the
	 * range helper of a delete - create an iterator, consume at most one record and
	 * drop it, so the creating code must call this method to avoid pinning those
	 * resources for the life of the storage. An iterator which is fully consumed in
	 * one direction releases itself and needs no call.
	 * <p>
	 * The iterator is unusable afterwards; a released iterator reports
	 * {@link ghidra.util.exception.ClosedException} from its methods. Calling this
	 * more than once, with null, or for an iterator which was already exhausted or
	 * belongs to another storage, is harmless. The default does nothing, for
	 * storages which hold nothing per iterator.
	 * @param iterator iterator to release, may be null
	 */
	default void closeIterator(RecordIterator iterator) {
		// nothing to release
	}

	/**
	 * Table node statistics. The returned object deliberately leaves
	 * {@link TableStatistics#name} and {@link TableStatistics#indexColumn}
	 * untouched: those are Java metadata which the caller fills in.
	 * @return statistics of the primary table
	 * @throws IOException database IO error
	 */
	TableStatistics getStatistics() throws IOException;

	/**
	 * Structural self check of the primary table.
	 * @param monitor task monitor (may be null or {@link TaskMonitor#DUMMY})
	 * @return true if the structure is consistent
	 * @throws IOException database IO error
	 * @throws CancelledException if the monitor cancelled the check
	 */
	boolean isConsistent(TaskMonitor monitor) throws IOException, CancelledException;

	/**
	 * Release every native resource of this storage, including all iterators
	 * created by it. Idempotent; later operations report a closed storage.
	 */
	@Override
	void close();

	/**
	 * Result of a {@link TableStorage#put(DBRecord)}: the (possibly new) root
	 * buffer id of the primary tree plus the insert flag used to maintain the
	 * record count.
	 */
	final class PutResult {

		/** Root buffer id after the write; -1 for an empty tree. */
		public final int rootBufferId;

		/** True when no record with this key existed before the write. */
		public final boolean inserted;

		PutResult(int rootBufferId, boolean inserted) {
			this.rootBufferId = rootBufferId;
			this.inserted = inserted;
		}
	}

	/**
	 * Result of a {@link TableStorage#delete(long)}: the (possibly new) root
	 * buffer id of the primary tree plus the delete flag.
	 */
	final class DeleteResult {

		/** Root buffer id after the delete; -1 for an empty tree. */
		public final int rootBufferId;

		/** True when a record with this key was removed. */
		public final boolean deleted;

		DeleteResult(int rootBufferId, boolean deleted) {
			this.rootBufferId = rootBufferId;
			this.deleted = deleted;
		}
	}
}

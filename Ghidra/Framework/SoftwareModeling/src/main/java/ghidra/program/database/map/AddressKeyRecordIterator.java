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
package ghidra.program.database.map;

import java.io.IOException;
import java.util.Iterator;
import java.util.List;

import db.*;
import ghidra.program.model.address.*;

/**
 * Returns a RecordIterator over records that are address keyed.  Various constructors allow
 * the iterator to be restricted to an address range or address set and optionally to be
 * positioned at some starting address.
 */
public class AddressKeyRecordIterator implements RecordIterator {

	private Table table;

	private List<KeyRange> keyRangeList;
	private RecordIterator it;
	private int keyRangeIndex = -1;

	/** True when the table answers boundary questions without a cursor (task 14d-2). */
	private final boolean probe;

	/** Set when the constructor deferred the native open to the first query. */
	private boolean pending;
	private long pendingMin;
	private long pendingMax;
	private long pendingAnchor;
	/** Pending positioning: 0 none, 1 previous(), 2 next() after opening. */
	private int pendingOp;

	/** Marker for an unopened pending range. */
	private static final int OP_NONE = 0;
	private static final int OP_PREVIOUS = 1;
	private static final int OP_NEXT = 2;

	/**
	 * Finds the last record strictly before the given address in address order without
	 * opening an iterator. The lookup walks the same standard key ranges as this iterator,
	 * so records in earlier address spaces keep the original ordering.
	 * @param table table to search
	 * @param addrMap address map
	 * @param address position to search before (exclusive)
	 * @return last record before address or null
	 * @throws IOException if a database I/O error occurs
	 */
	public static DBRecord getRecordBefore(Table table, AddressMap addrMap, Address address)
			throws IOException {
		List<KeyRange> keyRanges = addrMap.getKeyRanges(null, false, false);
		int index = addrMap.findKeyRange(keyRanges, address);
		if (index >= 0) {
			KeyRange keyRange = keyRanges.get(index);
			long key = addrMap.getKey(address, false);
			if (key != AddressMap.INVALID_ADDRESS_KEY) {
				DBRecord record = table.getRecordBefore(key);
				if (record != null && record.getKey() >= keyRange.minKey) {
					return record;
				}
			}
			index--;
		}
		else {
			index = -index - 2;
		}
		for (; index >= 0; index--) {
			KeyRange keyRange = keyRanges.get(index);
			DBRecord record = table.getRecordAtOrBefore(keyRange.maxKey);
			if (record != null && record.getKey() >= keyRange.minKey) {
				return record;
			}
		}
		return null;
	}

	/**
	 * Finds the first record strictly after the given address in address order without
	 * opening an iterator. The lookup walks the same standard key ranges as this iterator,
	 * so records in later address spaces keep the original ordering.
	 * @param table table to search
	 * @param addrMap address map
	 * @param address position to search after (exclusive)
	 * @return first record after address or null
	 * @throws IOException if a database I/O error occurs
	 */
	public static DBRecord getRecordAfter(Table table, AddressMap addrMap, Address address)
			throws IOException {
		List<KeyRange> keyRanges = addrMap.getKeyRanges(null, false, false);
		int index = addrMap.findKeyRange(keyRanges, address);
		if (index >= 0) {
			KeyRange keyRange = keyRanges.get(index);
			long key = addrMap.getKey(address, false);
			if (key != AddressMap.INVALID_ADDRESS_KEY) {
				DBRecord record = table.getRecordAfter(key);
				if (record != null && record.getKey() <= keyRange.maxKey) {
					return record;
				}
			}
			index++;
		}
		else {
			index = -index - 1;
		}
		for (; index < keyRanges.size(); index++) {
			KeyRange keyRange = keyRanges.get(index);
			DBRecord record = table.getRecordAtOrAfter(keyRange.minKey);
			if (record != null && record.getKey() <= keyRange.maxKey) {
				return record;
			}
		}
		return null;
	}

	/**
	 * Construcs a new AddressKeyRecordIterator that iterates over all records in ascending order.
	 * Memory addresses encoded as Absolute are not included.
	 * @param table the table to iterate.
	 * @param addrMap the address map
	 * @throws IOException if a database io error occurs.
	 */
	public AddressKeyRecordIterator(Table table, AddressMap addrMap) throws IOException {
		this(table, addrMap, false, null, null, true);
	}

	/**
	 * Construcs a new AddressKeyRecordIterator that iterates over records starting at given 
	 * start address.  Memory addresses encoded as Absolute are not included.
	 * @param table the table to iterate.
	 * @param addrMap the address map
	 * @param startAddr the address at which to position the iterator.  The iterator will be positioned 
	 * either before or after the start address depending on the before parameter.
	 * @param before if true, the iterator will be positioned before the start address, otherwise
	 * it will be positioned after the start address.
	 * @throws IOException if a database io error occurs.
	 */
	public AddressKeyRecordIterator(Table table, AddressMap addrMap, Address startAddr,
			boolean before) throws IOException {
		this(table, addrMap, false, null, startAddr, before);
	}

	/**
	 * Constructs a new AddressKeyRecordIterator that iterates over records that are within an
	 * address range with an optional start address within that range.  
	 * Memory addresses encoded as Absolute are not included.
	 * @param table the table to iterate.
	 * @param addrMap the address map
	 * @param minAddr the minimum address in the range.
	 * @param maxAddr tha maximum address in the range.
	 * @param startAddr the address at which to position the iterator.  The iterator will be positioned 
	 * either before or after the start address depending on the before parameter. If this parameter
	 * is null, then the iterator will start either before the min address or after the max address 
	 * depending on the before parameter.
	 * @param before if true, the iterator will be positioned before the start address, otherwise
	 * it will be positioned after the start address. If the start address is null, then if the before
	 * parameter is true, the iterator is positioned before the min. Otherwise the iterator is 
	 * positioned after the max address.
	 * @throws IOException if a database io error occurs.
	 */
	public AddressKeyRecordIterator(Table table, AddressMap addrMap, Address minAddr,
			Address maxAddr, Address startAddr, boolean before) throws IOException {
		this(table, addrMap, false, addrMap.getAddressFactory().getAddressSet(minAddr, maxAddr),
			startAddr, before);
	}

	/**
	 * Construcs a new AddressKeyRecordIterator that iterates over records that are contained in
	 * an address set with an optional start address within that set.  
	 * Memory addresses encoded as Absolute are not included.
	 * @param table the table to iterate.
	 * @param addrMap the address map
	 * @param set the address set to iterate over.
	 * @param startAddr the address at which to position the iterator.  The iterator will be positioned 
	 * either before or after the start address depending on the before parameter. If this parameter
	 * is null, then the iterator will start either before the min address or after the max address 
	 * depending on the before parameter.
	 * @param before if true, the iterator will be positioned before the start address, otherwise
	 * it will be positioned after the start address. If the start address is null, then if the before
	 * parameter is true, the iterator is positioned before the min. Otherwise the iterator is 
	 * postioned after the max address.
	 * @throws IOException if a database io error occurs.
	 */
	public AddressKeyRecordIterator(Table table, AddressMap addrMap, AddressSetView set,
			Address startAddr, boolean before) throws IOException {
		this(table, addrMap, false, set, startAddr, before);
	}

	/**
	 * Construcs a new AddressKeyRecordIterator that iterates over records that are contained in
	 * an address set with an optional start address within that set.  
	 * @param table the table to iterate.
	 * @param addrMap the address map
	 * @param absolute if true, only absolute memory address encodings are considered, otherwise 
	 * only standard/relocatable address encodings are considered.
	 * @param set the address set to iterate over or null for all addresses
	 * @param startAddr the address at which to position the iterator.  The iterator will be positioned 
	 * either before or after the start address depending on the before parameter. If this parameter
	 * is null, then the iterator will start either before the min address or after the max address 
	 * depending on the before parameter.
	 * @param before if true, the iterator will be positioned before the start address, otherwise
	 * it will be positioned after the start address. If the start address is null, then if the before
	 * parameter is true, the iterator is positioned before the min. Otherwise the iterator is 
	 * postioned after the max address.
	 * @throws IOException if a database io error occurs.
	 */
	AddressKeyRecordIterator(Table table, AddressMap addrMap, boolean absolute, AddressSetView set,
			Address startAddr, boolean before) throws IOException {

		this.table = table;
		this.probe = table.supportsKeyRangeProbe();

		keyRangeList = addrMap.getKeyRanges(set, absolute, false);
		keyRangeIndex = addrMap.findKeyRange(keyRangeList, startAddr);
		if (keyRangeList.size() == 0) {
			return;
		}

		if (keyRangeIndex >= 0) {
			// start address is contained within keyRangeList
			KeyRange keyRange = keyRangeList.get(keyRangeIndex);
			long key =
				absolute ? addrMap.getAbsoluteEncoding(startAddr, false) : addrMap.getKey(
					startAddr, false);
			if (table.hasRecord(key)) {
				it = table.iterator(keyRange.minKey, keyRange.maxKey, key);
				if (before) {
					it.previous();
				}
				else {
					it.next();
				}
			}
			else if (probe) {
				// The record at the anchor is absent, so an empty answer needs no
				// cursor. Defer the open until a direction actually has an entry.
				defer(keyRange, key, OP_NONE);
			}
			else {
				it = table.iterator(keyRange.minKey, keyRange.maxKey, key);
			}
		}
		else {
			// start address NOT contained within keyRangeList
			keyRangeIndex = -keyRangeIndex - 1;	//keyRange index is the index of the range the startAddr is BEFORE.
			if (keyRangeIndex < keyRangeList.size()) {
				KeyRange keyRange = keyRangeList.get(keyRangeIndex);
				if (probe) {
					defer(keyRange, keyRange.minKey, OP_PREVIOUS);
				}
				else {
					it = table.iterator(keyRange.minKey, keyRange.maxKey, keyRange.minKey);
					it.previous();
				}
			}
			else {
				--keyRangeIndex;
				KeyRange keyRange = keyRangeList.get(keyRangeIndex);
				if (probe) {
					defer(keyRange, keyRange.maxKey, OP_NEXT);
				}
				else {
					it = table.iterator(keyRange.minKey, keyRange.maxKey, keyRange.maxKey);
					it.next();
				}
			}
		}
	}

	/** Record a deferred open: the range, its anchor and the HEAD positioning. */
	private void defer(KeyRange keyRange, long anchor, int op) {
		pending = true;
		pendingMin = keyRange.minKey;
		pendingMax = keyRange.maxKey;
		pendingAnchor = anchor;
		pendingOp = op;
	}

	/** Materialize the deferred iterator exactly as the eager constructor did. */
	private void resolvePending() throws IOException {
		pending = false;
		it = table.iterator(pendingMin, pendingMax, pendingAnchor);
		if (pendingOp == OP_PREVIOUS) {
			it.previous();
		}
		else if (pendingOp == OP_NEXT) {
			it.next();
		}
	}

	/** True when a record exists in the pending iterator's forward direction. */
	private Long forwardCandidate() throws IOException {
		if (pendingOp == OP_NEXT) {
			return null;	// positioned after the range: nothing follows
		}
		long from = pendingOp == OP_PREVIOUS ? pendingMin : pendingAnchor;
		return table.firstKeyInRange(from, pendingMax);
	}

	/** True when a record exists in the pending iterator's reverse direction. */
	private Long reverseCandidate() throws IOException {
		if (pendingOp == OP_PREVIOUS) {
			return null;	// positioned before the range: nothing precedes
		}
		if (pendingOp == OP_NEXT) {
			return table.lastKeyInRange(pendingMin, pendingMax);
		}
		if (pendingAnchor == Long.MIN_VALUE) {
			return null;
		}
		long to = pendingAnchor - 1;	// the anchor itself is absent
		return to < pendingMin ? null : table.lastKeyInRange(pendingMin, to);
	}

	/**
	 * @see db.RecordIterator#hasNext()
	 */
	@Override
	public boolean hasNext() throws IOException {
		if (it == null) {
			if (!pending || forwardCandidate() == null) {
				return false;
			}
			resolvePending();
		}
		if (it.hasNext()) {
			return true;
		}
		while (keyRangeIndex < (keyRangeList.size() - 1)) {
			KeyRange keyRange = keyRangeList.get(++keyRangeIndex);
			if (probe && table.firstKeyInRange(keyRange.minKey, keyRange.maxKey) == null) {
				continue;
			}
			it = table.iterator(keyRange.minKey, keyRange.maxKey, keyRange.minKey);
			if (it.hasPrevious()) {
				it.previous();
			}
			if (it.hasNext()) {
				return true;
			}
		}
		return false;
	}

	/**
	 * True when the key range holds no record. Answered by one positioned read at
	 * the range end (or a key-only probe when the table supports it), so an empty
	 * range costs no cursor (route B, station 1).
	 * @param keyRange inclusive key range
	 * @return true when no record key lies within the range
	 * @throws IOException database IO error
	 */
	private boolean isEmptyKeyRange(KeyRange keyRange) throws IOException {
		if (probe) {
			return table.lastKeyInRange(keyRange.minKey, keyRange.maxKey) == null;
		}
		DBRecord last = table.getRecordAtOrBefore(keyRange.maxKey);
		return last == null || last.getKey() < keyRange.minKey;
	}

	/**
	 * @see db.RecordIterator#hasPrevious()
	 */
	@Override
	public boolean hasPrevious() throws IOException {
		if (it == null) {
			if (!pending || reverseCandidate() == null) {
				return false;
			}
			resolvePending();
		}
		if (it.hasPrevious()) {
			return true;
		}
		while (keyRangeIndex > 0) {
			KeyRange keyRange = keyRangeList.get(--keyRangeIndex);
			if (isEmptyKeyRange(keyRange)) {
				continue;
			}
			it = table.iterator(keyRange.minKey, keyRange.maxKey, keyRange.maxKey);
			if (it.hasNext()) {
				it.next();
			}
			if (it.hasPrevious()) {
				return true;
			}
		}
		return false;
	}

	/**
	 * @see db.RecordIterator#next()
	 */
	@Override
	public DBRecord next() throws IOException {
		if (hasNext()) {
			return it.next();
		}
		return null;
	}

	/**
	 * @see db.RecordIterator#previous()
	 */
	@Override
	public DBRecord previous() throws IOException {
		if (hasPrevious()) {
			return it.previous();
		}
		return null;
	}

	/**
	 * @see db.RecordIterator#delete()
	 */
	@Override
	public boolean delete() throws IOException {
		if (it != null) {
			return it.delete();
		}
		return false;
	}

	public Iterator<DBRecord> iterator() {
		// TODO Auto-generated method stub
		return null;
	}

}

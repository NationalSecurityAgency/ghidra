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
package ghidra.pcode.emu;

import java.util.*;
import java.util.Map.Entry;
import java.util.function.Predicate;

import ghidra.program.model.address.*;

public class SparseAddressRangeMap<V> {
	public static final long PAGE_BITS = 12;
	public static final long PAGE_MASK = -1L << PAGE_BITS;
	public static final long OFF_MASK = ~PAGE_MASK;
	public static final long PAGE_SIZE = 1L << PAGE_BITS;

	private static class Space<V> {
		private final Map<Long, Page<V>> pages = new HashMap<>();

		private static long getPageIndex(Address addr) {
			return addr.getOffset() >> PAGE_BITS;
		}

		Entry<AddressRange, V> put(Entry<AddressRange, V> entry) {
			AddressRange range = entry.getKey();
			long indexMin = getPageIndex(range.getMinAddress());
			Page<V> pageMin = pages.computeIfAbsent(indexMin, _ -> new Page<>());
			pageMin.put(entry);
			long indexMax = getPageIndex(range.getMaxAddress());
			if (indexMax == indexMin) {
				return entry;
			}
			Page<V> pageMax = pages.computeIfAbsent(indexMax, _ -> new Page<>());
			return pageMax.put(entry);
		}

		boolean hasEntry(Address start, Address end, Predicate<V> predicate) {
			long last = end.getOffset() & PAGE_MASK;
			for (long base = start.getOffset() & PAGE_MASK;; base += PAGE_SIZE) {
				Page<V> page = pages.get(base >> PAGE_BITS);
				if (page != null && page.hasEntry(start, end, predicate)) {
					return true;
				}
				if (base == last) {
					return false;
				}
			}
		}
	}

	private static class Page<V> {
		static final Comparator<Entry<AddressRange, ?>> ENTRY_COMPARATOR = Page::compareEntries;
		private final List<Entry<AddressRange, V>> entries = new ArrayList<>();

		private static int compareEntries(Entry<AddressRange, ?> e1, Entry<AddressRange, ?> e2) {
			return e1.getKey().getMinAddress().compareTo(e2.getKey().getMinAddress());
		}

		Entry<AddressRange, V> put(Entry<AddressRange, V> entry) {
			int index = Collections.binarySearch(entries, entry, ENTRY_COMPARATOR);
			if (index < 0) {
				index = -index - 1;
			}
			entries.add(index, entry);
			return entry;
		}

		boolean hasEntry(Address start, Address end, Predicate<V> predicate) {
			/*
			 * Entries are sorted by min address, so only those before the insertion point of end
			 * can intersect [start, end]. Ranges may overlap and vary in length, so a nearer entry
			 * that misses does not rule out a farther one. Scan back from the insertion point.
			 */
			for (int i = upperBound(end) - 1; i >= 0; i--) {
				Entry<AddressRange, V> ent = entries.get(i);
				if (ent.getKey().getMaxAddress().compareTo(start) >= 0 &&
					predicate.test(ent.getValue())) {
					return true;
				}
			}
			return false;
		}

		/**
		 * Find the index of the first entry whose min address is greater than the given address
		 */
		private int upperBound(Address address) {
			Entry<AddressRange, V> key =
				new AbstractMap.SimpleImmutableEntry<>(new AddressRangeImpl(address, address),
					null);
			int index = Collections.binarySearch(entries, key, ENTRY_COMPARATOR);
			if (index < 0) {
				return -index - 1;
			}
			// binarySearch may land on any of several entries with the same min address
			while (index < entries.size() &&
				entries.get(index).getKey().getMinAddress().equals(address)) {
				index++;
			}
			return index;
		}
	}

	private final Map<AddressSpace, Space<V>> spaces = new HashMap<>();
	private boolean isEmpty = true;

	public Entry<AddressRange, V> put(AddressRange range, V value) {
		Space<V> space = spaces.computeIfAbsent(range.getAddressSpace(), _ -> new Space<>());
		Entry<AddressRange, V> entry = space.put(Map.entry(range, value));
		isEmpty = false;
		return entry;
	}

	public boolean hasEntry(Address address, Predicate<V> predicate) {
		return hasEntry(address, 1, predicate);
	}

	public boolean hasEntry(Address address, int size, Predicate<V> predicate) {
		Space<V> space = spaces.get(address.getAddressSpace());
		if (space == null || size <= 0) {
			return false;
		}
		Address end;
		try {
			end = address.addNoWrap(size - 1);
		}
		catch (AddressOverflowException e) {
			// Do not report a hit at the beginning of the space for an overflowing access.
			end = address.getAddressSpace().getMaxAddress();
		}
		return space.hasEntry(address, end, predicate);
	}

	public void clear() {
		spaces.clear();
		isEmpty = true;
	}

	public boolean isEmpty() {
		return isEmpty;
	}
}

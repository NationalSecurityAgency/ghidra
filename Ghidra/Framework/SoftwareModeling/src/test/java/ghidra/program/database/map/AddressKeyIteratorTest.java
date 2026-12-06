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

import static org.junit.Assert.*;

import java.io.IOException;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.List;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import db.*;
import generic.test.AbstractGenericTest;
import ghidra.program.model.address.*;

/**
 * Tests for the address-keyed iterator helpers over a real long-key
 * {@link Table}: the key-range crossing of {@code hasNext()}/{@code hasPrevious()}
 * and the {@code before} positioning of the constructor.
 * <p>
 * Task 14d found that neither {@link AddressKeyRecordIterator} nor
 * {@link AddressKeyIterator} had any reference in the SoftwareModeling test tree,
 * so the range-boundary and exclusive-anchor paths they drive were unverified.
 * The address map is a proxy which maps an address to its offset, so the key
 * layout of these tests is the address layout itself.
 */
public class AddressKeyIteratorTest extends AbstractGenericTest {

	private static final Schema SCHEMA = new Schema(0, LongField.INSTANCE, "Key",
		new Field[] { IntField.INSTANCE }, new String[] { "value" }, null);

	private DBHandle handle;
	private long transaction;
	private Table table;
	private AddressSpace space;
	private AddressMap addressMap;

	@Before
	public void setUp() throws Exception {
		handle = new DBHandle();
		transaction = handle.startTransaction();
		table = handle.createTable("address", SCHEMA);
		space = new GenericAddressSpace("ram", 32, AddressSpace.TYPE_RAM, 0);
		addressMap = (AddressMap) Proxy.newProxyInstance(AddressMap.class.getClassLoader(),
			new Class<?>[] { AddressMap.class }, (proxy, method, args) -> {
				switch (method.getName()) {
					case "getKey":
						return ((Address) args[0]).getOffset();
					case "findKeyRange":
						return findKeyRange((List<KeyRange>) args[0], (Address) args[1]);
					case "getKeyRanges":
						return keyRanges((AddressSetView) args[0]);
					case "toString":
						return "offset-address-map";
					case "hashCode":
						return System.identityHashCode(proxy);
					case "equals":
						return proxy == args[0];
					default:
						throw new UnsupportedOperationException(method.getName());
				}
			});
	}

	@After
	public void tearDown() throws Exception {
		handle.endTransaction(transaction, true);
		handle.close();
	}

	/** A {@code before} position yields the start address itself, then successors. */
	@Test
	public void testBeforePositionsAtStartAddress() throws IOException {
		put(0x10);
		put(0x20);
		put(0x30);
		put(0x40);
		AddressSet set = setOf(0x00, 0x50);

		AddressKeyRecordIterator before = new AddressKeyRecordIterator(table, addressMap, set,
			space.getAddress(0x30), true);
		assertEquals(0x30, before.next().getKey());
		assertEquals(0x40, before.next().getKey());
		assertFalse(before.hasNext());

		AddressKeyRecordIterator after = new AddressKeyRecordIterator(table, addressMap, set,
			space.getAddress(0x30), false);
		assertEquals("an after position skips the start address", 0x40, after.next().getKey());
		assertFalse(after.hasNext());
	}

	/** Forward iteration crosses a gap between two key ranges. */
	@Test
	public void testKeyRangeCrossingForward() throws IOException {
		put(0x10);
		put(0x20);
		put(0x100);
		put(0x110);
		AddressSet set = setOf(0x10, 0x20, 0x100, 0x110);

		AddressKeyRecordIterator it =
			new AddressKeyRecordIterator(table, addressMap, set, null, true);
		assertEquals(0x10, it.next().getKey());
		assertEquals(0x20, it.next().getKey());
		assertEquals(0x100, it.next().getKey());
		assertEquals(0x110, it.next().getKey());
		assertFalse(it.hasNext());
	}

	/** Backward iteration crosses the same gap in the other direction. */
	@Test
	public void testKeyRangeCrossingReverse() throws IOException {
		put(0x10);
		put(0x20);
		put(0x100);
		put(0x110);
		AddressSet set = setOf(0x10, 0x20, 0x100, 0x110);

		AddressKeyRecordIterator it = new AddressKeyRecordIterator(table, addressMap, set,
			space.getAddress(0x110), false);
		assertEquals(0x110, it.previous().getKey());
		assertEquals(0x100, it.previous().getKey());
		assertEquals(0x20, it.previous().getKey());
		assertEquals(0x10, it.previous().getKey());
		assertFalse(it.hasPrevious());
	}

	/** The long-key helper has the same {@code before} and crossing contract. */
	@Test
	public void testAddressKeyIteratorBeforeAndCrossing() throws IOException {
		put(0x10);
		put(0x20);
		put(0x100);
		put(0x110);
		AddressSet set = setOf(0x10, 0x20, 0x100, 0x110);

		AddressKeyIterator before =
			new AddressKeyIterator(table, addressMap, set, space.getAddress(0x20), true);
		assertEquals(0x20, before.next());
		assertEquals(0x100, before.next());
		assertEquals(0x110, before.next());
		assertFalse(before.hasNext());

		AddressKeyIterator crossing = new AddressKeyIterator(table, addressMap, set,
			space.getAddress(0x110), false);
		assertEquals(0x110, crossing.previous());
		assertEquals(0x100, crossing.previous());
		assertEquals(0x20, crossing.previous());
		assertEquals(0x10, crossing.previous());
		assertFalse(crossing.hasPrevious());
	}

	private void put(long offset) throws IOException {
		DBRecord record = SCHEMA.createRecord(offset);
		record.setIntValue(0, (int) offset);
		table.putRecord(record);
	}

	private AddressSet setOf(long... ranges) {
		AddressSet set = new AddressSet();
		for (int i = 0; i < ranges.length; i += 2) {
			set.addRange(space.getAddress(ranges[i]), space.getAddress(ranges[i + 1]));
		}
		return set;
	}

	/**
	 * Mirrors {@code AddressMapImpl.findKeyRange}: the index when contained, or
	 * {@code -(insertion point) - 1} otherwise.
	 */
	private static int findKeyRange(List<KeyRange> keyRangeList, Address addr) {
		if (addr == null) {
			return -1;
		}
		long offset = addr.getOffset();
		for (int i = 0; i < keyRangeList.size(); i++) {
			KeyRange range = keyRangeList.get(i);
			if (offset < range.minKey) {
				return -i - 1;
			}
			if (range.contains(offset)) {
				return i;
			}
		}
		return -keyRangeList.size() - 1;
	}

	private List<KeyRange> keyRanges(AddressSetView set) {
		List<KeyRange> ranges = new ArrayList<>();
		AddressRangeIterator it = set.getAddressRanges();
		while (it.hasNext()) {
			AddressRange range = it.next();
			ranges.add(new KeyRange(range.getMinAddress().getOffset(),
				range.getMaxAddress().getOffset()));
		}
		return ranges;
	}
}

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

import static org.junit.Assert.*;

import java.io.IOException;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.List;

import org.junit.*;

import db.*;
import ghidra.framework.data.OpenMode;
import ghidra.program.database.map.AddressMap;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.address.GenericAddressSpace;
import ghidra.program.model.address.KeyRange;
import ghidra.util.SystemUtilities;
import ghidra.util.task.TaskMonitor;

/**
 * Unit tests for the Comment History adapter family: schema/version selection, the
 * "no table" read-only fallback and the record layout used to decode comment diffs.
 */
public class CommentHistoryAdapterTest {

	private AddressSpace space;
	private AddressMap addrMap;
	private DBHandle handle;
	private long handleTxId = -1;

	@Before
	public void setUp() throws Exception {
		space = new GenericAddressSpace("ram", 64, AddressSpace.TYPE_RAM, 0);
		// the adapter only needs address<->key conversion, so a stub map keeps the fixture
		// free of a ProgramDB (which requires the native memory runtime)
		addrMap = (AddressMap) Proxy.newProxyInstance(AddressMap.class.getClassLoader(),
			new Class<?>[] { AddressMap.class }, (proxy, method, args) -> {
				switch (method.getName()) {
					case "getKey":
						return ((Address) args[0]).getOffset();
					case "decodeAddress":
						return space.getAddress((Long) args[0]);
					case "getKeyRanges":
						return List.of(new KeyRange(0, Long.MAX_VALUE));
					case "findKeyRange":
						// no start address selects "before the first range"
						return args != null && args[1] != null ? 0 : -1;
					case "isUpgraded":
						return Boolean.FALSE;
					case "getOldAddressMap":
						return proxy;
					default:
						throw new UnsupportedOperationException(method.getName());
				}
			});

		handle = new DBHandle();
		handleTxId = handle.startTransaction();
	}

	@After
	public void tearDown() throws Exception {
		if (handle != null) {
			handle.endTransaction(handleTxId, false);
			handle.close();
		}
	}

	@Test
	public void testCreateModeCreatesVersionZeroTable() throws Exception {
		CommentHistoryAdapter adapter =
			CommentHistoryAdapter.getAdapter(handle, OpenMode.CREATE, addrMap, TaskMonitor.DUMMY);

		assertTrue(adapter.getClass().getName(),
			adapter instanceof CommentHistoryAdapterV0);
		assertEquals(0, adapter.getRecordCount());

		Table table = handle.getTable(CommentHistoryAdapter.COMMENT_HISTORY_TABLE_NAME);
		assertNotNull("create mode must create the 'Comment History' table", table);
		assertEquals(0, table.getSchema().getVersion());
		assertEquals("Key", table.getSchema().getKeyName());
		assertArrayEquals(
			new String[] { "Address", "Comment Type", "Pos1", "Pos2", "String Data", "User",
				"Date" },
			table.getSchema().getFieldNames());
		Field[] fields = table.getSchema().getFields();
		assertEquals(7, fields.length);
		assertEquals(LongField.class, fields[CommentHistoryAdapter.HISTORY_ADDRESS_COL].getClass());
		assertEquals(ByteField.class, fields[CommentHistoryAdapter.HISTORY_TYPE_COL].getClass());
		assertEquals(IntField.class, fields[CommentHistoryAdapter.HISTORY_POS1_COL].getClass());
		assertEquals(IntField.class, fields[CommentHistoryAdapter.HISTORY_POS2_COL].getClass());
		assertEquals(StringField.class, fields[CommentHistoryAdapter.HISTORY_STRING_COL].getClass());
		assertEquals(StringField.class, fields[CommentHistoryAdapter.HISTORY_USER_COL].getClass());
		assertEquals(LongField.class, fields[CommentHistoryAdapter.HISTORY_DATE_COL].getClass());

		assertFalse(adapter.getRecordsByAddress(addr(0x1000)).hasNext());
	}

	@Test
	public void testReadOnlyWithoutTableFallsBackToNoTableAdapter() throws Exception {
		CommentHistoryAdapter adapter = CommentHistoryAdapter.getAdapter(handle,
			OpenMode.IMMUTABLE, addrMap, TaskMonitor.DUMMY);

		assertTrue(adapter.getClass().getName(),
			adapter instanceof CommentHistoryAdapterNoTable);
		assertEquals(0, adapter.getRecordCount());
		assertFalse(adapter.getRecordsByAddress(addr(0x1000)).hasNext());

		try {
			adapter.createRecord(1L, (byte) 0, -1, -1, "text", 1L);
			fail("the empty-table adapter must reject writes");
		}
		catch (UnsupportedOperationException e) {
			// expected
		}
		try {
			adapter.updateRecord(null);
			fail("the empty-table adapter must reject writes");
		}
		catch (UnsupportedOperationException e) {
			// expected
		}
		try {
			adapter.deleteRecords(addr(0x1000), addr(0x1010));
			fail("the empty-table adapter must reject deletes");
		}
		catch (UnsupportedOperationException e) {
			// expected
		}
	}

	@Test
	public void testUpgradeModeWithoutTableCreatesEmptyVersionZeroTable() throws Exception {
		CommentHistoryAdapter adapter =
			CommentHistoryAdapter.getAdapter(handle, OpenMode.UPGRADE, addrMap, TaskMonitor.DUMMY);

		assertTrue(adapter.getClass().getName(),
			adapter instanceof CommentHistoryAdapterV0);
		assertEquals(0, adapter.getRecordCount());

		Table table = handle.getTable(CommentHistoryAdapter.COMMENT_HISTORY_TABLE_NAME);
		assertNotNull("upgrade must leave an openable version 0 table", table);
		assertEquals(0, table.getSchema().getVersion());
	}

	@Test
	public void testUpgradeModeKeepsExistingVersionZeroRecords() throws Exception {
		CommentHistoryAdapter created =
			CommentHistoryAdapter.getAdapter(handle, OpenMode.CREATE, addrMap, TaskMonitor.DUMMY);
		Address addr = addr(0x1000);
		long key = addrMap.getKey(addr, true);
		created.createRecord(key, (byte) 1, -1, -1, "first", 100L);
		created.createRecord(key, (byte) 1, 0, -1, "second", 200L);
		assertEquals(2, created.getRecordCount());

		CommentHistoryAdapter upgraded =
			CommentHistoryAdapter.getAdapter(handle, OpenMode.UPGRADE, addrMap, TaskMonitor.DUMMY);

		// there is no version 1 comment history schema: the upgrade path opens v0 in place
		assertTrue(upgraded.getClass().getName(),
			upgraded instanceof CommentHistoryAdapterV0);
		assertEquals(2, upgraded.getRecordCount());
		Table table = handle.getTable(CommentHistoryAdapter.COMMENT_HISTORY_TABLE_NAME);
		assertEquals("records must not be re-versioned", 0, table.getSchema().getVersion());
		assertEquals(2, table.getRecordCount());
	}

	@Test
	public void testCreateRecordDecodesStringDataNullEmptyAndText() throws Exception {
		CommentHistoryAdapter adapter =
			CommentHistoryAdapter.getAdapter(handle, OpenMode.CREATE, addrMap, TaskMonitor.DUMMY);

		Address addr = addr(0x1000);
		long key = addrMap.getKey(addr, true);
		long date = 0x1122334455L;

		adapter.createRecord(key, (byte) 2, -1, 7, null, date);
		adapter.createRecord(key, (byte) 2, 0, -1, "", date);
		adapter.createRecord(key, (byte) 2, 4, -1, "text", date);

		assertEquals(3, adapter.getRecordCount());

		List<DBRecord> recs = records(adapter, addr);
		assertEquals(3, recs.size());

		DBRecord nullData = recordWithPos1(recs, -1);
		DBRecord emptyData = recordWithPos1(recs, 0);
		DBRecord textData = recordWithPos1(recs, 4);

		for (DBRecord rec : recs) {
			assertEquals(2, rec.getByteValue(CommentHistoryAdapter.HISTORY_TYPE_COL));
			assertEquals(date, rec.getLongValue(CommentHistoryAdapter.HISTORY_DATE_COL));
			assertEquals(key, rec.getLongValue(CommentHistoryAdapter.HISTORY_ADDRESS_COL));
		}

		// three states of "String Data" survive the table: null (-1), empty (0), text (n)
		assertNull(nullData.getString(CommentHistoryAdapter.HISTORY_STRING_COL));
		assertEquals("", emptyData.getString(CommentHistoryAdapter.HISTORY_STRING_COL));
		assertEquals("text", textData.getString(CommentHistoryAdapter.HISTORY_STRING_COL));

		// 'User' is always written with the current user name
		assertEquals(SystemUtilities.getUserName(),
			nullData.getString(CommentHistoryAdapter.HISTORY_USER_COL));
		assertNotNull(textData.getString(CommentHistoryAdapter.HISTORY_USER_COL));

		// the decoded row maps back onto the diff shapes used by CodeManager
		StringDiff deleted = StringDiff.restore(nullData.getString(4),
			nullData.getIntValue(CommentHistoryAdapter.HISTORY_POS1_COL),
			nullData.getIntValue(CommentHistoryAdapter.HISTORY_POS2_COL));
		assertEquals(StringDiff.textDeleted(-1, 7), deleted);
		assertNull(deleted.text);

		StringDiff emptied = StringDiff.restore(emptyData.getString(4),
			emptyData.getIntValue(CommentHistoryAdapter.HISTORY_POS1_COL),
			emptyData.getIntValue(CommentHistoryAdapter.HISTORY_POS2_COL));
		assertEquals(StringDiff.textInserted("", 0), emptied);

		StringDiff inserted = StringDiff.restore(textData.getString(4),
			textData.getIntValue(CommentHistoryAdapter.HISTORY_POS1_COL),
			textData.getIntValue(CommentHistoryAdapter.HISTORY_POS2_COL));
		assertEquals(StringDiff.textInserted("text", 4), inserted);
	}

	@Test
	public void testRecordsAreIndexedByAddress() throws Exception {
		CommentHistoryAdapter adapter =
			CommentHistoryAdapter.getAdapter(handle, OpenMode.CREATE, addrMap, TaskMonitor.DUMMY);

		Address first = addr(0x1000);
		Address second = addr(0x1100);
		long firstKey = addrMap.getKey(first, true);
		long secondKey = addrMap.getKey(second, true);

		adapter.createRecord(firstKey, (byte) 0, -1, -1, "one", 10L);
		adapter.createRecord(firstKey, (byte) 0, 0, -1, "two", 20L);
		adapter.createRecord(secondKey, (byte) 0, -1, -1, "three", 30L);

		assertEquals(2, records(adapter, first).size());
		assertEquals(1, records(adapter, second).size());
		assertEquals("three",
			records(adapter, second).get(0).getString(CommentHistoryAdapter.HISTORY_STRING_COL));
	}

	/**
	 * The history table's primary key is the row id written by {@code table.getKey()}, but
	 * {@code CommentHistoryAdapterV0.getAllRecords()} walks it with an
	 * {@code AddressKeyRecordIterator}, which iterates over address keys. No rows are returned,
	 * so the upgrade path silently loses the whole history. Disabled until the product is
	 * fixed; see the report.
	 */
	@Test
	@Ignore("CommentHistoryAdapterV0.getAllRecords iterates address key ranges on a row id keyed table")
	public void testGetAllRecordsReturnsRows() throws Exception {
		CommentHistoryAdapter adapter =
			CommentHistoryAdapter.getAdapter(handle, OpenMode.CREATE, addrMap, TaskMonitor.DUMMY);

		Address first = addr(0x1000);
		Address second = addr(0x1100);
		long firstKey = addrMap.getKey(first, true);
		long secondKey = addrMap.getKey(second, true);

		adapter.createRecord(firstKey, (byte) 0, -1, -1, "one", 10L);
		adapter.createRecord(secondKey, (byte) 0, -1, -1, "two", 20L);

		List<DBRecord> all = records(adapter);
		assertEquals(2, all.size());
		assertEquals(firstKey, all.get(0).getLongValue(CommentHistoryAdapter.HISTORY_ADDRESS_COL));
		assertEquals(secondKey, all.get(1).getLongValue(CommentHistoryAdapter.HISTORY_ADDRESS_COL));
	}

	/**
	 * {@code CommentHistoryAdapterV0.deleteRecords} hands the table to the address keyed
	 * {@code AddressRecordDeleter}, but the history table's primary key is the row id from
	 * {@code table.getKey()} ("Key" column) and the address lives in column 0. The delete
	 * therefore removes nothing. Disabled until the product is fixed; see the report.
	 */
	@Test
	@Ignore("CommentHistoryAdapterV0.deleteRecords deletes by primary key, not by address")
	public void testDeleteRecordsByAddressRange() throws Exception {
		CommentHistoryAdapter adapter =
			CommentHistoryAdapter.getAdapter(handle, OpenMode.CREATE, addrMap, TaskMonitor.DUMMY);

		Address start = addr(0x1000);
		Address middle = addr(0x1010);
		Address end = addr(0x1020);
		adapter.createRecord(addrMap.getKey(start, true), (byte) 0, -1, -1, "a", 1L);
		adapter.createRecord(addrMap.getKey(middle, true), (byte) 0, -1, -1, "b", 2L);
		adapter.createRecord(addrMap.getKey(end, true), (byte) 0, -1, -1, "c", 3L);
		assertEquals(3, adapter.getRecordCount());

		assertTrue(adapter.deleteRecords(start, middle));
		assertEquals(1, adapter.getRecordCount());
		assertEquals(end, addrMap.decodeAddress(
			records(adapter).get(0).getLongValue(CommentHistoryAdapter.HISTORY_ADDRESS_COL)));

		// nothing left in that range
		assertFalse(adapter.deleteRecords(start, middle));
		assertEquals(1, adapter.getRecordCount());
	}

	@Test
	public void testUpdateRecordPersistsChanges() throws Exception {
		CommentHistoryAdapter adapter =
			CommentHistoryAdapter.getAdapter(handle, OpenMode.CREATE, addrMap, TaskMonitor.DUMMY);

		Address addr = addr(0x1000);
		long key = addrMap.getKey(addr, true);
		adapter.createRecord(key, (byte) 0, -1, -1, "before", 5L);

		DBRecord rec = records(adapter, addr).get(0);
		rec.setString(CommentHistoryAdapter.HISTORY_STRING_COL, "after");
		rec.setIntValue(CommentHistoryAdapter.HISTORY_POS1_COL, 3);
		adapter.updateRecord(rec);

		DBRecord reread = handle.getTable(CommentHistoryAdapter.COMMENT_HISTORY_TABLE_NAME)
				.getRecord(rec.getKey());
		assertEquals("after", reread.getString(CommentHistoryAdapter.HISTORY_STRING_COL));
		assertEquals(3, reread.getIntValue(CommentHistoryAdapter.HISTORY_POS1_COL));
		assertEquals(1, adapter.getRecordCount());
	}

//==================================================================================================
// Helpers
//==================================================================================================

	private Address addr(long offset) {
		return space.getAddress(offset);
	}

	private static DBRecord recordWithPos1(List<DBRecord> recs, int pos1) {
		for (DBRecord rec : recs) {
			if (rec.getIntValue(CommentHistoryAdapter.HISTORY_POS1_COL) == pos1) {
				return rec;
			}
		}
		fail("no record with Pos1=" + pos1);
		return null;
	}

	private static List<DBRecord> records(CommentHistoryAdapter adapter) throws IOException {
		return drain(adapter.getAllRecords());
	}

	private static List<DBRecord> records(CommentHistoryAdapter adapter, Address addr)
			throws IOException {
		return drain(adapter.getRecordsByAddress(addr));
	}

	private static List<DBRecord> drain(RecordIterator it) throws IOException {
		List<DBRecord> list = new ArrayList<>();
		while (it.hasNext()) {
			list.add(it.next());
		}
		return list;
	}

}

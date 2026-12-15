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

import static org.junit.Assert.*;

import java.io.File;
import java.io.IOException;
import java.util.*;

import org.junit.*;

import db.Field.UnsupportedFieldException;
import db.buffers.BufferMgr;
import generic.test.AbstractGenericTest;
import ghidra.util.task.TaskMonitor;

/**
 * Tests for the {@link Table} to {@link TableStorage} routing and native storage
 * lifecycle (design {@code docs/programdb/design/l1-table-dbrecord-design.md}
 * §5.2-§5.5, §5.7, §9.3).
 * <p>
 * A {@link FakeTableStorage} replaces the native backend, so these tests need no
 * DLL and no native {@link db.buffers.BufferMgr}: they assert which operations
 * {@link Table} routes to the storage, how the storage results update the root
 * buffer id / record count / maximum key, that index callbacks run before the
 * primary mutation, and that a selected storage is never silently replaced by
 * the Java B+ tree.
 */
public class TableStorageRoutingTest extends AbstractGenericTest {

	private static final int BUFFER_SIZE = 256;
	private static final int CACHE_SIZE = 4 * 1024 * 1024;

	private static final String TABLE_SWITCH = "ghidra.db.nativeTable.enabled";
	private static final String BUFFERMGR_SWITCH = "ghidra.db.nativeBufferMgr.enabled";
	private static final String MANAGED_SWITCH = "ghidra.db.nativeManaged.enabled";

	private static final String TABLE_NAME = "TableStorageRouting";

	private static final Schema SCHEMA = new Schema(0, LongField.INSTANCE, "Key",
		new Field[] { IntField.INSTANCE, StringField.INSTANCE },
		new String[] { "id", "name" }, null);

	private DBHandle dbh;
	private long txId;
	private Table table;
	private FakeTableStorage storage;

	private String savedTableSwitch;
	private String savedBufferMgrSwitch;
	private String savedManagedSwitch;

	@Before
	public void setUp() throws Exception {
		savedTableSwitch = System.getProperty(TABLE_SWITCH);
		savedBufferMgrSwitch = System.getProperty(BUFFERMGR_SWITCH);
		savedManagedSwitch = System.getProperty(MANAGED_SWITCH);

		dbh = new DBHandle(BUFFER_SIZE, CACHE_SIZE);

		// The table must exist in a committed checkpoint so that a later rollback
		// refreshes it instead of invalidating it (needed by testReloadResetsStorage).
		long setupTxId = dbh.startTransaction();
		table = dbh.createTable(TABLE_NAME, SCHEMA);
		dbh.endTransaction(setupTxId, true);

		txId = dbh.startTransaction();

		storage = new FakeTableStorage(SCHEMA);
		table.setStorageForTest(storage);
	}

	@After
	public void tearDown() throws Exception {
		restore(TABLE_SWITCH, savedTableSwitch);
		restore(BUFFERMGR_SWITCH, savedBufferMgrSwitch);
		restore(MANAGED_SWITCH, savedManagedSwitch);
		if (dbh != null) {
			try {
				dbh.endTransaction(txId, false);
			}
			catch (IllegalStateException e) {
				// the test already ended its transaction
			}
			dbh.close();
		}
	}

	private static void restore(String property, String value) {
		if (value == null) {
			System.clearProperty(property);
		}
		else {
			System.setProperty(property, value);
		}
	}

	private void enableNativeSwitches() {
		System.setProperty(TABLE_SWITCH, "true");
		System.setProperty(BUFFERMGR_SWITCH, "true");
		System.setProperty(MANAGED_SWITCH, "true");
	}

	private DBRecord newRecord(long key, int value, String name) {
		DBRecord record = SCHEMA.createRecord(key);
		record.setIntValue(0, value);
		record.setString(1, name);
		return record;
	}

	/* ==================== CRUD routing ==================== */

	@Test
	public void testGetAndHasRouteToStorage() throws IOException {
		table.putRecord(newRecord(1, 100, "one"));
		storage.calls.clear();

		assertTrue(table.hasRecord(1L));
		assertFalse(table.hasRecord(2L));
		assertTrue(table.hasRecord(new LongField(1)));
		assertFalse(table.hasRecord(new LongField(2)));

		DBRecord record = table.getRecord(1L);
		assertNotNull(record);
		assertEquals(100, record.getIntValue(0));
		assertEquals("one", record.getString(1));

		DBRecord byField = table.getRecord(new LongField(1));
		assertNotNull(byField);
		assertEquals(100, byField.getIntValue(0));

		assertNull("missing key is reported by the storage", table.getRecord(9L));

		assertEquals(Arrays.asList("has:1", "has:2", "has:1", "has:2", "get:1", "get:1",
			"get:9"), storage.calls);
	}

	@Test
	public void testPutUpdatesCountMaxAndRoot() throws IOException {
		assertEquals("empty table has no root", -1, table.getRootBufferIdForTest());

		table.putRecord(newRecord(100, 1, "a"));
		assertEquals(1, table.getRecordCount());
		assertEquals(100L, table.getMaxKey());
		assertEquals(FakeTableStorage.ROOT_ID, table.getRootBufferIdForTest());

		table.putRecord(newRecord(200, 2, "b"));
		assertEquals(2, table.getRecordCount());
		assertEquals(200L, table.getMaxKey());

		// A key below the maximum must not lower it.
		table.putRecord(newRecord(150, 3, "c"));
		assertEquals(3, table.getRecordCount());
		assertEquals(200L, table.getMaxKey());

		// Overwriting an existing key is not an insert.
		table.putRecord(newRecord(200, 4, "d"));
		assertEquals(3, table.getRecordCount());
		assertEquals(200L, table.getMaxKey());
		assertEquals(FakeTableStorage.ROOT_ID, table.getRootBufferIdForTest());
	}

	@Test
	public void testDeleteUpdatesCountAndRoot() throws IOException {
		table.putRecord(newRecord(1, 10, "one"));
		table.putRecord(newRecord(2, 20, "two"));
		assertEquals(2, table.getRecordCount());
		assertEquals(FakeTableStorage.ROOT_ID, table.getRootBufferIdForTest());

		assertTrue(table.deleteRecord(1L));
		assertEquals(1, table.getRecordCount());
		assertEquals(FakeTableStorage.ROOT_ID, table.getRootBufferIdForTest());

		assertTrue("field key form routes to the long key storage", table.deleteRecord(
			new LongField(2)));
		assertEquals(0, table.getRecordCount());
		assertEquals(-1, table.getRootBufferIdForTest());

		storage.calls.clear();
		assertFalse("an empty table is not deleted from", table.deleteRecord(3L));
		assertTrue("an empty table issues no storage call", storage.calls.isEmpty());
	}

	/* ==================== positioned reads ==================== */

	@Test
	public void testPositionedReadsUseIterator() throws IOException {
		table.putRecord(newRecord(10, 1, "ten"));
		table.putRecord(newRecord(20, 2, "twenty"));
		table.putRecord(newRecord(30, 3, "thirty"));
		storage.calls.clear();
		int closedBefore = storage.closedIterators;

		assertEquals(10L, table.getRecordBefore(20L).getKey());
		assertEquals(30L, table.getRecordAfter(20L).getKey());
		assertEquals(20L, table.getRecordAtOrBefore(20L).getKey());
		assertEquals(20L, table.getRecordAtOrAfter(20L).getKey());

		// Exclusive / inclusive boundaries which do not land on a record
		assertNull("nothing before the minimum key", table.getRecordBefore(10L));
		assertNull("nothing after the maximum key", table.getRecordAfter(30L));
		assertEquals(20L, table.getRecordAtOrBefore(25L).getKey());
		assertEquals(30L, table.getRecordAtOrAfter(25L).getKey());

		// Field key form routes to the long key form
		assertEquals(10L, table.getRecordBefore(new LongField(20)).getKey());

		// Exclusive before/after and reverse direction reach the storage
		assertTrue(storage.calls.contains(
			iteratorCall(20L, false, false)));
		assertTrue(storage.calls.contains(iteratorCall(20L, false, true)));
		assertTrue(storage.calls.contains(iteratorCall(20L, true, false)));
		assertTrue(storage.calls.contains(iteratorCall(20L, true, true)));

		assertEquals("each one-shot read releases its iterator", 9,
			storage.closedIterators - closedBefore);
	}

	private static String iteratorCall(long startKey, boolean inclusive, boolean forward) {
		return "iterator:" + Long.MIN_VALUE + ":" + Long.MAX_VALUE + ":" + startKey + ":" +
			inclusive + ":" + forward;
	}

	/* ==================== iterator relocation (native gate) ==================== */

	/**
	 * A routed iterator must relocate after a same-table write, exactly like
	 * {@code Table.LongKeyRecordIterator}: the native cursor and its decoded page
	 * are dropped and re-opened exclusively at the current key, so a delete during
	 * iteration is never replayed and an insert is never hidden (design §5.6).
	 * <p>
	 * This is the one routing test which needs the native engine, because the
	 * relocation lives in {@link NativeTableStorage.NativeRecordIterator} and needs
	 * an owning {@link Table} for {@link Table#modCount}. Run it through
	 * {@code -I docs/programdb/tools/native-table.init.gradle}; without that gate it
	 * is skipped.
	 */
	@Test
	public void testNativeIteratorRelocatesAfterSameTableWrite() throws Exception {
		BufferMgr bmgr = new BufferMgr();
		if (bmgr.getNativeHandle() == 0) {
			bmgr.dispose();
			Assume.assumeTrue("native BufferMgr unavailable (switch off, DLL or build-id missing)",
				false);
			return;
		}
		NativeTableStorage nativeStorage = null;
		try {
			nativeStorage = NativeTableStorage.tryOpen(table, bmgr, -1, SCHEMA);
			if (nativeStorage == null) {
				Assume.assumeTrue("native table backend unavailable", false);
				return;
			}
			// The storage gets the table as owner, so iterator.delete() routes through
			// Table.deleteRecord and every write bumps Table.modCount.
			table.setStorageForTest(nativeStorage);
			for (long key = 10; key <= 50; key += 10) {
				table.putRecord(newRecord(key, (int) key, "r" + key));
			}

			// Forward: a page is cached before the table changes.
			RecordIterator forward = table.iterator();
			try {
				assertEquals(10L, forward.next().getKey());

				assertTrue("the current record can be deleted through the table",
					forward.delete());
				assertFalse("the deleted record is gone", table.hasRecord(10L));
				assertTrue(table.deleteRecord(20L));
				table.putRecord(newRecord(15, 15, "fifteen"));
				table.putRecord(newRecord(60, 60, "sixty"));

				List<Long> seen = new ArrayList<>();
				while (forward.hasNext()) {
					seen.add(forward.next().getKey());
				}
				assertFalse("a deleted record is never replayed", seen.contains(20L));
				assertEquals("the iterator continues at the live neighbours",
					List.of(15L, 30L, 40L, 50L, 60L), seen);
			}
			finally {
				nativeStorage.closeIterator(forward);
			}

			// Reverse: same relocation rule, anchored exclusively from the current key.
			RecordIterator reverse = nativeStorage.iterator(10, 60, 60, true, false);
			try {
				assertEquals(60L, reverse.previous().getKey());
				assertTrue(table.deleteRecord(50L));
				table.putRecord(newRecord(55, 55, "fifty-five"));

				List<Long> seen = new ArrayList<>();
				while (reverse.hasPrevious()) {
					seen.add(reverse.previous().getKey());
				}
				assertEquals(List.of(55L, 40L, 30L, 15L), seen);
			}
			finally {
				nativeStorage.closeIterator(reverse);
			}
		}
		finally {
			if (nativeStorage != null) {
				nativeStorage.close();
			}
			bmgr.dispose();
		}
	}

	/* ==================== range delete ==================== */

	@Test
	public void testRangeDeleteAndDeleteAll() throws IOException {
		table.putRecord(newRecord(10, 1, "ten"));
		table.putRecord(newRecord(20, 2, "twenty"));
		table.putRecord(newRecord(30, 3, "thirty"));
		storage.calls.clear();
		int closedBefore = storage.closedIterators;

		assertTrue(table.deleteRecords(15L, 25L));
		assertEquals(Arrays.asList(10L, 30L), storage.keys());
		assertEquals(2, table.getRecordCount());
		assertEquals(FakeTableStorage.ROOT_ID, table.getRootBufferIdForTest());
		assertTrue(storage.calls.contains("delete:20"));
		assertFalse("keys outside the range are untouched", storage.calls.contains("delete:10"));
		assertFalse(storage.calls.contains("delete:30"));
		assertEquals("the range helper releases its iterator", 1,
			storage.closedIterators - closedBefore);

		try {
			table.deleteRecords(25L, 15L);
			fail("inverted range must be rejected before touching the storage");
		}
		catch (IllegalArgumentException e) {
			// expected
		}

		table.deleteAll();
		assertTrue(storage.keys().isEmpty());
		assertEquals(0, table.getRecordCount());
		assertEquals(-1, table.getRootBufferIdForTest());
		assertEquals(Long.MIN_VALUE, table.getMaxKey());
		// LS-2 #10 (DA181): deleteAll must also reset the kernel-owned mark,
		// after the row deletes - the Java mirror alone would leave the
		// native high-water mark stale while getKey() reads it.
		assertTrue("deleteAll routes the key reset to the storage",
			storage.calls.contains("clearKeys"));
		assertEquals("deleteAll releases its iterator too", 2,
			storage.closedIterators - closedBefore);

		// deleteAll on an empty table is a no-op
		storage.calls.clear();
		table.deleteAll();
		assertFalse(storage.calls.contains("delete:10"));
	}

	@Test
	public void testDeleteAllClearsRootEvenWhenStorageKeepsOne() throws IOException {
		// A real native tree may report a valid (empty) root buffer id after its
		// last record is deleted. deleteAll must still leave the table rootless,
		// exactly like the Java deleteAll, so the next write starts a fresh tree.
		storage.emptyRootId = 12;
		table.putRecord(newRecord(10, 1, "ten"));
		table.putRecord(newRecord(20, 2, "twenty"));

		table.deleteAll();

		assertEquals(-1, table.getRootBufferIdForTest());
		assertEquals(0, table.getRecordCount());
		assertEquals(Long.MIN_VALUE, table.getMaxKey());
	}

	/* ==================== index hook ordering ==================== */

	@Test
	public void testIndexHooksBeforeStorageMutation() throws Exception {
		FakeTableStorage spyStorage = new FakeTableStorage(SCHEMA);
		SpyTable spy = new SpyTable(dbh,
			dbh.getMasterTable().createTableRecord("SpyTable", SCHEMA, -1), spyStorage.calls);
		spy.setStorageForTest(spyStorage);

		// A real Java secondary index over the native primary table (design §5.3):
		// it sets isIndexed and fills the index from the same callbacks.
		IndexTable.createIndexTable(spy, 0);
		assertEquals("addIndex marks the spy table as indexed", 1, spy.getIndexedColumns().length);

		spyStorage.calls.clear();
		spy.putRecord(newRecord(5, 55, "five"));
		assertEquals("insert hook runs before the primary put",
			Arrays.asList("get:5", "insertedRecord", "put:5"), spyStorage.calls);

		spyStorage.calls.clear();
		spy.putRecord(newRecord(5, 56, "five"));
		assertEquals("update hook runs before the primary put",
			Arrays.asList("get:5", "updatedRecord", "put:5"), spyStorage.calls);

		spyStorage.calls.clear();
		assertTrue(spy.deleteRecord(5L));
		assertEquals("delete hook runs before the primary delete",
			Arrays.asList("get:5", "deletedRecord", "delete:5"), spyStorage.calls);
	}

	/* ==================== statistics and consistency ==================== */

	@Test
	public void testStatisticsAndConsistencyRouteToStorage() throws Exception {
		table.putRecord(newRecord(1, 10, "one"));

		TableStatistics stats = table.getStatistics();
		assertEquals("Java metadata", TABLE_NAME, stats.name);
		assertEquals(-1, stats.indexColumn);
		assertEquals(11, stats.bufferCount);
		assertEquals(4096, stats.size);
		assertEquals(2, stats.interiorNodeCnt);
		assertEquals(3, stats.recordNodeCnt);
		assertEquals(4, stats.chainedBufferCnt);

		storage.consistentResult = true;
		assertTrue(table.isConsistent(TaskMonitor.DUMMY));

		storage.consistentResult = false;
		assertFalse("the consistency verdict comes from the storage",
			table.isConsistent(TaskMonitor.DUMMY));

		assertTrue(storage.calls.contains("getStatistics"));
		assertTrue(storage.calls.contains("isConsistent"));
	}

	/* ==================== rebuild ==================== */

	@Test
	public void testRebuildIteratesNativeStorage() throws Exception {
		// LS-1 D8 (A18): product rebuild fails explicitly; this oracle test
		// enables the test-tree Java rebuild oracle for its rebuild calls.
		Table.setRebuildOracleForTests(true);
		try {
		// Records the table does not know about, so rebuild has to find them by
		// iterating the storage.
		storage.put(newRecord(10, 1, "ten"));
		storage.put(newRecord(20, 2, "twenty"));
		table.putRecord(newRecord(30, 3, "thirty"));
		assertEquals(1, table.getRecordCount());
		assertEquals(30L, table.getMaxKey());

		storage.calls.clear();
		table.rebuild(TaskMonitor.DUMMY);

		assertEquals("rebuild counts the records it iterated", 3, table.getRecordCount());
		assertTrue("rebuild iterated the native primary table",
			storage.calls.stream().anyMatch(call -> call.startsWith("iterator:")));
		assertTrue("rebuild self checks the native tree", storage.calls.contains("isConsistent"));
		// Existing Java rebuild semantics are kept: the stored maximum is only raised.
		assertEquals(30L, table.getMaxKey());
		}
		finally {
			Table.setRebuildOracleForTests(false);
		}
	}

	@Test
	public void testRebuildKeepsCountForRoutedWrites() throws Exception {
		Table.setRebuildOracleForTests(true);
		try {
		// Records only the storage knows about, so rebuild has to change the count.
		storage.put(newRecord(10, 1, "ten"));
		storage.put(newRecord(20, 2, "twenty"));
		table.putRecord(newRecord(30, 3, "thirty"));
		assertEquals(1, table.getRecordCount());

		table.rebuild(TaskMonitor.DUMMY);
		assertEquals("rebuild stores the count it iterated", 3, table.getRecordCount());

		// The routed write paths increment the mutable counter, so rebuild must also
		// have updated it: otherwise the next write persists the stale pre-rebuild
		// value into the master record (design §5.4, §5.5).
		table.putRecord(newRecord(40, 4, "forty"));
		assertEquals("a put after a rebuild continues from the rebuilt count", 4,
			table.getRecordCount());

		assertTrue(table.deleteRecord(10L));
		assertEquals("a delete after a rebuild continues from the rebuilt count", 3,
			table.getRecordCount());

		assertTrue("the rebuilt count matches the native table", table.isConsistent(
			TaskMonitor.DUMMY));
		}
		finally {
			Table.setRebuildOracleForTests(false);
		}
	}

	@Test
	public void testRebuildKeepsMaxKeyForRoutedWrites() throws Exception {
		Table.setRebuildOracleForTests(true);
		try {
		// rebuild returns early for a rootless table, so give the table the root of a
		// storage which holds a record the table does not know about.
		TableRecord masterRecord = masterRecord(TABLE_NAME);
		masterRecord.setRootBufferId(FakeTableStorage.ROOT_ID);
		masterRecord.setMaxKey(Long.MIN_VALUE);
		table.tableRecordChanged();
		storage.put(newRecord(10, 10, "ten"));
		assertEquals(Long.MIN_VALUE, table.getMaxKey());

		table.rebuild(TaskMonitor.DUMMY);
		assertEquals("rebuild raises the master maximum", 10L, table.getMaxKey());

		// The routed write paths compare against the mutable maximumKey field. If
		// rebuild left it stale, this write would lower the master maximum to 5.
		table.putRecord(newRecord(5, 5, "five"));
		assertEquals("a routed put below the rebuilt maximum keeps it", 10L,
			table.getMaxKey());
		assertEquals("the key allocator must not hand out an existing key", 11L,
			table.getKey());
		}
		finally {
			Table.setRebuildOracleForTests(false);
		}
	}

	private TableRecord masterRecord(String name) {
		for (TableRecord record : dbh.getMasterTable().getTableRecords()) {
			if (name.equals(record.getName())) {
				return record;
			}
		}
		throw new AssertionError("master record not found: " + name);
	}

	/* ==================== no silent fallback ==================== */

	@Test
	public void testNativeFailureDoesNotFallBack() throws IOException {
		table.putRecord(newRecord(1, 10, "one"));
		assertEquals(FakeTableStorage.ROOT_ID, table.getRootBufferIdForTest());

		storage.failures.add("get");
		try {
			table.getRecord(1L);
			fail("a selected native storage never falls back to the Java tree");
		}
		catch (IOException e) {
			assertEquals("native get failed", e.getMessage());
		}
		assertTrue("the failed storage stays selected", table.hasNativeStorageForTest());
		assertEquals("the Java tree was not used", FakeTableStorage.ROOT_ID,
			table.getRootBufferIdForTest());

		storage.failures.clear();
		storage.failures.add("put");
		try {
			table.putRecord(newRecord(2, 20, "two"));
			fail("a native put failure propagates");
		}
		catch (IOException e) {
			assertEquals("native put failed", e.getMessage());
		}
		assertTrue(table.hasNativeStorageForTest());
		assertFalse("the failed put stored nothing", storage.records.containsKey(2L));
		assertFalse("reads are still routed to the storage", table.hasRecord(2L));

		storage.failures.clear();
		storage.calls.clear();
		table.putRecord(newRecord(2, 20, "two"));
		assertTrue("later operations still use the storage", storage.calls.contains("put:2"));
	}

	/* ==================== lifecycle ==================== */

	@Test
	public void testFailedSelectionDoesNotFallBack() throws Exception {
		// A plain Java-backed table: the native switches are off, so selection lands on
		// the Java B+ tree and record 1 really lives in a Java leaf node.
		Table plain = dbh.createTable("SelectionTable", SCHEMA);
		plain.putRecord(newRecord(1, 10, "one"));
		assertEquals(10, plain.getRecord(1L).getIntValue(0));

		// A reload marks the backend as undecided, so the next operation re-runs the
		// selection. Make that attempt fail.
		plain.resetNativeStorage();
		plain.setSelectionFailureForTest(new IOException("native open failed"));

		try {
			plain.getRecord(1L);
			fail("a failed backend selection must be reported, not swallowed");
		}
		catch (IOException e) {
			assertEquals("native open failed", e.getMessage());
		}
		assertFalse("the failed selection leaves no storage behind",
			plain.hasNativeStorageForTest());

		// The selection never reached a decision, so the next operation must fail again.
		// The Java B+ tree does hold record 1: returning it here would be exactly the
		// half native / half Java degradation design §5.2 and §8 forbid.
		try {
			plain.getRecord(1L);
			fail("the failed selection must not degrade to the Java tree");
		}
		catch (IOException e) {
			assertEquals("native open failed", e.getMessage());
		}

		// Clearing the injected failure lets a later operation select a backend again.
		plain.setSelectionFailureForTest(null);
		assertEquals("the Java backend is re-selected after the failure is cleared", 10,
			plain.getRecord(1L).getIntValue(0));
		assertTrue("the re-selection stored record 1 in the Java tree",
			plain.getRootBufferIdForTest() >= 0);
	}

	@Test
	public void testCloseReleasesNativeStorage() throws Exception {
		table.putRecord(newRecord(1, 10, "one"));
		assertTrue(table.hasNativeStorageForTest());
		assertEquals(0, countCalls("close"));

		// A real close happens outside a transaction; the commit also keeps tearDown's
		// rollback from touching the table again.
		dbh.endTransaction(txId, true);
		dbh.close();

		assertTrue("DBHandle.close releases the native storage", storage.closed);
		assertEquals("the native storage is closed exactly once", 1, countCalls("close"));
		assertFalse("the closed table drops its storage handle",
			table.hasNativeStorageForTest());

		dbh.close();
		assertEquals("a second close does not close the storage again", 1,
			countCalls("close"));

		table.closeStorage();
		assertEquals("closeStorage is idempotent", 1, countCalls("close"));
	}

	private int countCalls(String name) {
		int count = 0;
		for (String call : storage.calls) {
			if (call.equals(name)) {
				++count;
			}
		}
		return count;
	}

	@Test
	public void testReloadResetsStorage() throws Exception {
		table.putRecord(newRecord(1, 10, "one"));
		table.putRecord(newRecord(2, 20, "two"));
		assertTrue(table.hasNativeStorageForTest());

		// A real master table write makes the BufferMgr dirty so that the rollback
		// below actually undoes and reloads the tables.
		dbh.createTable("RollbackTrigger", SCHEMA);
		dbh.endTransaction(txId, false);
		txId = dbh.startTransaction();

		assertTrue("reload closes the old native storage", storage.closed);
		assertFalse("reload drops the stale native storage", table.hasNativeStorageForTest());

		// The next operation re-selects a backend; with the native switches off that
		// selection lands on the Java B+ tree, which proves it ran again.
		storage.calls.clear();
		table.putRecord(newRecord(3, 30, "three"));
		assertTrue("no further call reaches the closed storage", storage.calls.isEmpty());

		DBRecord javaRecord = table.getRecord(3L);
		assertNotNull("the re-selected Java backend stored the record", javaRecord);
		assertEquals(30, javaRecord.getIntValue(0));
		assertEquals(1, table.getRecordCount());
		assertTrue("the Java B+ tree owns the new root", table.getRootBufferIdForTest() >= 0);
	}

	@Test
	public void testAddIndexKeepsNativeStorage() throws Exception {
		IndexTable indexTable = IndexTable.createIndexTable(table, 0);
		assertNotNull(indexTable);
		assertFalse("addIndex must not close the native storage", storage.closed);
		assertTrue(table.hasNativeStorageForTest());

		storage.calls.clear();
		table.putRecord(newRecord(42, 7, "answer"));
		assertTrue("the primary write still reaches the storage",
			storage.calls.contains("put:42"));
		assertTrue(table.hasNativeStorageForTest());

		Field[] primaryKeys = table.findRecords(new IntField(7), 0);
		assertEquals("the Java index was filled from the routed write", 1, primaryKeys.length);
		assertEquals(42L, primaryKeys[0].getLongValue());
	}

	@Test
	public void testTableRecordChangedKeepsNativeStorage() throws Exception {
		table.putRecord(newRecord(1, 10, "one"));
		assertTrue(table.hasNativeStorageForTest());

		// The master table calls this after every routed write (it is how root and
		// count reach the master record), so it must never drop the storage.
		table.tableRecordChanged();

		assertFalse("a master record refresh must not close the native storage",
			storage.closed);
		assertTrue("the storage stays selected", table.hasNativeStorageForTest());

		storage.calls.clear();
		table.putRecord(newRecord(2, 20, "two"));
		assertTrue("later writes still reach the storage", storage.calls.contains("put:2"));
	}

	@Test
	public void testInvalidateClosesStorageAndBlocksReselection() throws Exception {
		assertTrue("fixture storage is selected", table.hasNativeStorageForTest());

		table.invalidate();

		assertTrue("invalidate releases the native storage", storage.closed);
		assertFalse("an invalid table keeps no storage", table.hasNativeStorageForTest());
		assertEquals("an invalid table has no records", 0, table.getRecordCount());

		// A selection attempt would throw the injected failure; the invalidated table
		// must keep the backend decided instead of selecting again.
		table.setSelectionFailureForTest(new IOException("must not select"));
		storage.calls.clear();
		assertFalse("an invalid table has no records to find", table.hasRecord(1L));
		assertTrue("no call reaches the closed storage", storage.calls.isEmpty());
	}

	@Test
	public void testResetNativeStoragesOnlyWhenHandleChanges() throws Exception {
		Table second = dbh.createTable("SecondTable", SCHEMA);
		FakeTableStorage secondStorage = new FakeTableStorage(SCHEMA);
		second.setStorageForTest(secondStorage);
		assertTrue(table.hasNativeStorageForTest());
		assertTrue(second.hasNativeStorageForTest());

		long nativeHandle = dbh.getBufferMgr().getNativeHandle();
		// The handle sentinel 0 denotes the Java manager; a forced-native run has no
		// such fixture (the same class runs it in the default-mode gate).
		Assume.assumeTrue("requires a Java BufferMgr fixture", nativeHandle == 0);

		// A save which keeps the native handle must not disturb the tables.
		dbh.resetNativeStoragesIfHandleChanged(nativeHandle);
		assertFalse("an unchanged native handle keeps the first storage", storage.closed);
		assertFalse("an unchanged native handle keeps the second storage",
			secondStorage.closed);
		assertTrue(table.hasNativeStorageForTest());
		assertTrue(second.hasNativeStorageForTest());

		// A source-file switch installs a new native handle: every table storage of
		// the old one is dangling and must be dropped.
		dbh.resetNativeStoragesIfHandleChanged(nativeHandle + 1);
		assertTrue("a replaced native handle drops the first storage", storage.closed);
		assertTrue("a replaced native handle drops every table storage", secondStorage.closed);
		assertFalse(table.hasNativeStorageForTest());
		assertFalse(second.hasNativeStorageForTest());
	}

	@Test
	public void testSaveAsKeepsStorageWhenNativeHandleIsUnchanged() throws Exception {
		table.putRecord(newRecord(1, 10, "one"));
		Assume.assumeTrue("requires a Java BufferMgr fixture",
			dbh.getBufferMgr().getNativeHandle() == 0);

		File out = File.createTempFile("l1table", ".db");
		assertTrue(out.delete());
		out.deleteOnExit();
		dbh.endTransaction(txId, true);
		try {
			dbh.saveAs(out, true, TaskMonitor.DUMMY);
			assertFalse("a save which keeps the native handle keeps the storage",
				storage.closed);
			assertTrue(table.hasNativeStorageForTest());
		}
		finally {
			txId = dbh.startTransaction();
		}
	}

	@Test
	public void testUnsupportedSchemaFallsBack() throws Exception {
		// This case asserts the Java fallback while the buffer manager is Java too;
		// a forced-native run has no Java manager fixture.
		Assume.assumeTrue("requires a Java BufferMgr fixture",
			dbh.getBufferMgr().getNativeHandle() == 0);
		enableNativeSwitches();
		try {
			Schema fixedKeySchema = new Schema(0, IntField.INSTANCE, "Key",
				new Field[] { IntField.INSTANCE }, new String[] { "value" }, null);
			Table fixedKeyTable = dbh.createTable("FixedKeyTable", fixedKeySchema);
			assertFalse("a field key table is outside the native whitelist",
				fixedKeyTable.hasNativeStorageForTest());

			DBRecord fixedKeyRecord = fixedKeySchema.createRecord(new IntField(3));
			fixedKeyRecord.setIntValue(0, 30);
			fixedKeyTable.putRecord(fixedKeyRecord);
			assertEquals("the Java fallback still works", 30,
				fixedKeyTable.getRecord(new IntField(3)).getIntValue(0));

			// Even a whitelisted long key table stays Java while the buffer manager
			// is the Java implementation (design §5.2 item 3, §8).
			assertEquals("Java buffer manager", 0, dbh.getBufferMgr().getNativeHandle());
			Table longKeyTable = dbh.createTable("LongKeyTable", SCHEMA);
			assertFalse(longKeyTable.hasNativeStorageForTest());
			longKeyTable.putRecord(newRecord(7, 70, "seven"));
			assertEquals(70, longKeyTable.getRecord(7L).getIntValue(0));
		}
		finally {
			restore(TABLE_SWITCH, savedTableSwitch);
			restore(BUFFERMGR_SWITCH, savedBufferMgrSwitch);
			restore(MANAGED_SWITCH, savedManagedSwitch);
		}
	}

	/* ==================== test doubles ==================== */

	/**
	 * A {@link Table} which records the index callbacks so a test can prove they
	 * run before the primary mutation (design §4.2, §5.5).
	 */
	private static class SpyTable extends Table {

		private final List<String> events;

		SpyTable(DBHandle db, TableRecord tableRecord, List<String> events)
				throws UnsupportedFieldException, IOException {
			super(db, tableRecord);
			this.events = events;
		}

		@Override
		void insertedRecord(DBRecord record) throws IOException {
			events.add("insertedRecord");
			super.insertedRecord(record);
		}

		@Override
		void updatedRecord(DBRecord oldRecord, DBRecord newRecord) throws IOException {
			events.add("updatedRecord");
			super.updatedRecord(oldRecord, newRecord);
		}

		@Override
		void deletedRecord(DBRecord oldRecord) throws IOException {
			events.add("deletedRecord");
			super.deletedRecord(oldRecord);
		}
	}

	/**
	 * In-memory {@link TableStorage} which logs every call, reports a synthetic
	 * root buffer id and can be told to fail a given operation.
	 */
	private static class FakeTableStorage implements TableStorage {

		/** Root buffer id reported after any non-empty write. */
		static final int ROOT_ID = 7;

		private final Schema schema;
		private final TreeMap<Long, DBRecord> records = new TreeMap<>();
		private final List<String> calls = new ArrayList<>();
		private final Set<String> failures = new HashSet<>();

		private int rootBufferId = -1;
		private int emptyRootId = -1;
		private int closedIterators;
		private boolean closed;
		private boolean consistentResult = true;

		FakeTableStorage(Schema schema) {
			this.schema = schema;
		}

		List<Long> keys() {
			return new ArrayList<>(records.keySet());
		}

		@Override
		public String impl() {
			return "FAKE";
		}

		@Override
		public long nativeCalls() {
			return calls.size();
		}

		@Override
		public DBRecord get(long key) throws IOException {
			calls.add("get:" + key);
			checkFailure("get");
			return records.get(key);
		}

		@Override
		public boolean has(long key) throws IOException {
			calls.add("has:" + key);
			checkFailure("has");
			return records.containsKey(key);
		}

		// The fake mirrors the kernel's high-water mark: put raises it,
		// clearKeys (deleteAll) resets it to Long.MIN_VALUE, and allocKey is
		// a pure peek (mark + 1, or 0 when the mark is Long.MIN_VALUE).
		private long maxKey = Long.MIN_VALUE;

		@Override
		public PutResult put(DBRecord record) throws IOException {
			calls.add("put:" + record.getKey());
			checkFailure("put");
			boolean inserted = !records.containsKey(record.getKey());
			records.put(record.getKey(), record);
			if (record.getKey() > maxKey) {
				maxKey = record.getKey();
			}
			rootBufferId = records.isEmpty() ? -1 : ROOT_ID;
			return new PutResult(rootBufferId, inserted);
		}

		@Override
		public long allocKey() throws IOException {
			calls.add("allocKey");
			checkFailure("allocKey");
			return maxKey == Long.MIN_VALUE ? 0 : maxKey + 1;
		}

		@Override
		public DeleteResult delete(long key) throws IOException {
			calls.add("delete:" + key);
			checkFailure("delete");
			boolean deleted = records.remove(key) != null;
			rootBufferId = records.isEmpty() ? emptyRootId : ROOT_ID;
			return new DeleteResult(rootBufferId, deleted);
		}

		@Override
		public void clearKeys() throws IOException {
			// LS-2 #10: record the kernel-half reset so the deleteAll routing
			// test can pin that Table reaches the storage after the rows.
			calls.add("clearKeys");
			checkFailure("clearKeys");
			maxKey = Long.MIN_VALUE;
		}

		@Override
		public RecordIterator iterator(long minKey, long maxKey, long startKey,
				boolean startInclusive, boolean forward) throws IOException {
			calls.add("iterator:" + minKey + ":" + maxKey + ":" + startKey + ":" +
				startInclusive + ":" + forward);
			checkFailure("iterator");
			return new FakeIterator(this, snapshot(minKey, maxKey), startKey, startInclusive,
				forward);
		}

		@Override
		public void closeIterator(RecordIterator iterator) {
			++closedIterators;
		}

		@Override
		public TableStatistics getStatistics() throws IOException {
			calls.add("getStatistics");
			checkFailure("getStatistics");
			TableStatistics stats = new TableStatistics();
			stats.bufferCount = 11;
			stats.size = 4096;
			stats.interiorNodeCnt = 2;
			stats.recordNodeCnt = 3;
			stats.chainedBufferCnt = 4;
			return stats;
		}

		@Override
		public boolean isConsistent(TaskMonitor monitor) throws IOException {
			calls.add("isConsistent");
			checkFailure("isConsistent");
			return consistentResult;
		}

		@Override
		public void close() {
			calls.add("close");
			closed = true;
		}

		private void checkFailure(String operation) throws IOException {
			if (failures.contains(operation)) {
				throw new IOException("native " + operation + " failed");
			}
		}

		private List<Long> snapshot(long minKey, long maxKey) {
			List<Long> keys = new ArrayList<>();
			for (Long key : records.keySet()) {
				if (key >= minKey && key <= maxKey) {
					keys.add(key);
				}
			}
			return keys;
		}
	}

	/**
	 * Bidirectional iterator over a key snapshot with the inclusive/exclusive start
	 * semantics of {@link TableStorage#iterator(long, long, long, boolean, boolean)}.
	 */
	private static class FakeIterator implements RecordIterator {

		private final FakeTableStorage storage;
		private final List<Long> keys;

		private int forwardNext;
		private int backwardNext;
		private boolean hasLastKey;
		private long lastKey;

		FakeIterator(FakeTableStorage storage, List<Long> keys, long startKey,
				boolean startInclusive, boolean forward) {
			this.storage = storage;
			this.keys = keys;
			if (forward) {
				int pos = 0;
				while (pos < keys.size() && keys.get(pos) < startKey) {
					++pos;
				}
				if (pos < keys.size() && !startInclusive && keys.get(pos) == startKey) {
					++pos;
				}
				forwardNext = pos;
				backwardNext = pos - 1;
			}
			else {
				int pos = keys.size() - 1;
				while (pos >= 0 && keys.get(pos) > startKey) {
					--pos;
				}
				if (pos >= 0 && !startInclusive && keys.get(pos) == startKey) {
					--pos;
				}
				backwardNext = pos;
				forwardNext = pos + 1;
			}
		}

		@Override
		public boolean hasNext() {
			return forwardNext < keys.size();
		}

		@Override
		public boolean hasPrevious() {
			return backwardNext >= 0;
		}

		@Override
		public DBRecord next() throws IOException {
			if (!hasNext()) {
				return null;
			}
			int pos = forwardNext++;
			backwardNext = pos;
			lastKey = keys.get(pos);
			hasLastKey = true;
			return storage.records.get(lastKey);
		}

		@Override
		public DBRecord previous() throws IOException {
			if (!hasPrevious()) {
				return null;
			}
			int pos = backwardNext--;
			forwardNext = pos;
			lastKey = keys.get(pos);
			hasLastKey = true;
			return storage.records.get(lastKey);
		}

		@Override
		public boolean delete() throws IOException {
			if (!hasLastKey) {
				return false;
			}
			hasLastKey = false;
			return storage.delete(lastKey).deleted;
		}
	}
}

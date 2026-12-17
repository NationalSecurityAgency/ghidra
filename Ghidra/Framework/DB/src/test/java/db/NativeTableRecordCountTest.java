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

import org.junit.After;
import org.junit.Assume;
import org.junit.Before;
import org.junit.Test;

import generic.test.AbstractGenericTest;
import utilities.util.FileUtilities;

/**
 * LS-2 storage repair: {@link Table#getRecordCount()} must report the row count
 * of the selected backend, not only the Java mirror kept in master-record
 * column 6.
 * <p>
 * The mirror is advanced by the Java put/delete paths only, so a kernel write
 * ({@code gn_table_put}/{@code gn_table_delete}, or a C11 memory-block creation)
 * leaves it behind - and a Java delete of a kernel-inserted row used to drive it
 * negative. These tests pin the repaired semantics against a real native
 * {@link DBHandle} (the three switches on, test DLL from
 * {@code -I docs/programdb/tools/native-linux.init.gradle}); the Java-backend
 * case is pinned too, because it must keep returning the master column verbatim.
 */
public class NativeTableRecordCountTest extends AbstractGenericTest {

	private static final String TABLE_SWITCH = "ghidra.db.nativeTable.enabled";
	private static final String BUFFERMGR_SWITCH = "ghidra.db.nativeBufferMgr.enabled";
	private static final String MANAGED_SWITCH = "ghidra.db.nativeManaged.enabled";

	private static final Schema SCHEMA = new Schema(0, LongField.INSTANCE, "Key",
		new Field[] { IntField.INSTANCE, StringField.INSTANCE },
		new String[] { "id", "name" }, null);

	private static final String TABLE_NAME = "RecordCountTable";

	private File testDir;
	private DBHandle dbh;

	private String savedTableSwitch;
	private String savedBufferMgrSwitch;
	private String savedManagedSwitch;

	@Before
	public void setUp() throws Exception {
		savedTableSwitch = System.getProperty(TABLE_SWITCH);
		savedBufferMgrSwitch = System.getProperty(BUFFERMGR_SWITCH);
		savedManagedSwitch = System.getProperty(MANAGED_SWITCH);
		System.setProperty(TABLE_SWITCH, "true");
		System.setProperty(BUFFERMGR_SWITCH, "true");
		System.setProperty(MANAGED_SWITCH, "true");

		testDir = createTempDirectory(getClass().getSimpleName());
		dbh = new DBHandle(256, 4 * 1024 * 1024);
		if (dbh.getBufferMgr() == null || dbh.getBufferMgr().getNativeHandle() == 0) {
			Assume.assumeTrue(
				"native BufferMgr unavailable (switch off, DLL or build-id missing)", false);
		}
	}

	@After
	public void tearDown() throws Exception {
		restore(TABLE_SWITCH, savedTableSwitch);
		restore(BUFFERMGR_SWITCH, savedBufferMgrSwitch);
		restore(MANAGED_SWITCH, savedManagedSwitch);
		if (dbh != null) {
			dbh.close();
			dbh = null;
		}
		FileUtilities.deleteDir(testDir);
	}

	private static void restore(String property, String value) {
		if (value == null) {
			System.clearProperty(property);
		}
		else {
			System.setProperty(property, value);
		}
	}

	private Table createTable() throws IOException {
		long txId = dbh.startTransaction();
		try {
			return dbh.createTable(TABLE_NAME, SCHEMA);
		}
		finally {
			dbh.endTransaction(txId, true);
		}
	}

	private DBRecord newRecord(long key) {
		DBRecord record = SCHEMA.createRecord(key);
		record.setIntValue(0, (int) (key * 10));
		record.setString(1, "record-" + key);
		return record;
	}

	private void putRecord(Table table, long key) throws IOException {
		long txId = dbh.startTransaction();
		try {
			table.putRecord(newRecord(key));
		}
		finally {
			dbh.endTransaction(txId, true);
		}
	}

	/** The native storage the table selected, or a failed assertion. */
	private NativeTableStorage nativeStorage(Table table) {
		TableStorage storage = table.getStorageForTest();
		assertTrue("native table backend expected, got " + storage,
			storage instanceof NativeTableStorage);
		return (NativeTableStorage) storage;
	}

	/** Master-record mirror of the row count: Java's own bookkeeping column. */
	private int masterRecordCount() {
		for (TableRecord tableRecord : dbh.getMasterTable().getTableRecords()) {
			if (TABLE_NAME.equals(tableRecord.getName())) {
				return tableRecord.getRecordCount();
			}
		}
		fail("master record for " + TABLE_NAME + " not found");
		return Integer.MIN_VALUE;
	}

	private void setMasterRecordCount(int count) throws IOException {
		long txId = dbh.startTransaction();
		try {
			for (TableRecord tableRecord : dbh.getMasterTable().getTableRecords()) {
				if (TABLE_NAME.equals(tableRecord.getName())) {
					tableRecord.setRecordCount(count);
				}
			}
		}
		finally {
			dbh.endTransaction(txId, true);
		}
	}

	/* ==================== kernel puts are visible ==================== */

	/**
	 * A put issued straight at the engine never touches the Java mirror, so the
	 * count can only come from the kernel: one row, then N rows.
	 */
	@Test
	public void testKernelPutAdvancesRecordCount() throws IOException {
		Table table = createTable();
		assertEquals("a fresh table has no rows", 0, table.getRecordCount());
		NativeTableStorage storage = nativeStorage(table);

		int rows = 64;
		long txId = dbh.startTransaction();
		try {
			storage.put(newRecord(1));
			assertEquals("one kernel row", 1, table.getRecordCount());
			assertEquals("the first kernel put is a single insert", 1, storage.recordCount());

			for (int i = 2; i <= rows; i++) {
				storage.put(newRecord(i));
				assertEquals("row " + i + " of the kernel insert", i, table.getRecordCount());
			}
			assertEquals("the engine agrees after N kernel puts", rows, storage.recordCount());
		}
		finally {
			dbh.endTransaction(txId, true);
		}

		assertEquals("kernel rows stay counted after the commit", rows, table.getRecordCount());
		assertEquals("the Java mirror never saw the kernel puts", 0, masterRecordCount());
	}

	/* ==================== kernel deletes are visible ==================== */

	/**
	 * Every kernel delete steps the count down by one, and an empty table reports
	 * zero - never a negative value - for a delete of a row which is not there.
	 */
	@Test
	public void testKernelDeleteDecrementsAndClampsAtZero() throws IOException {
		Table table = createTable();
		NativeTableStorage storage = nativeStorage(table);

		long txId = dbh.startTransaction();
		try {
			for (int i = 0; i < 3; i++) {
				storage.put(newRecord(i));
			}
			assertEquals(3, table.getRecordCount());

			assertTrue("kernel delete of a present row", storage.delete(1).deleted);
			assertEquals("one kernel delete", 2, table.getRecordCount());
			assertTrue(storage.delete(0).deleted);
			assertEquals("two kernel deletes", 1, table.getRecordCount());
			assertTrue(storage.delete(2).deleted);
			assertEquals("an emptied table has no rows", 0, table.getRecordCount());

			assertFalse("deleting the last row again removes nothing",
				storage.delete(2).deleted);
			assertEquals("an empty table stays at zero", 0, table.getRecordCount());
			assertFalse("deleting an unknown key removes nothing", storage.delete(99).deleted);
			assertEquals("a no-op delete stays at zero", 0, table.getRecordCount());
			assertEquals("the engine reports zero for an empty table", 0,
				storage.recordCount());
		}
		finally {
			dbh.endTransaction(txId, true);
		}
	}

	/* ==================== transaction rollback ==================== */

	/**
	 * A rolled-back transaction must leave the count where it was. The abort runs
	 * {@code gn_bmgr_undo(false)} and reloads the tables; the reload drops this
	 * table's native storage, so the assertion also proves the count reaches the
	 * re-selected engine rather than only the restored master column.
	 * <p>
	 * The engine-side transaction API is {@code gn_txn_begin}/{@code gn_txn_abort}
	 * (G2), but the Java shell reaches the same boundary through
	 * {@link DBHandle#endTransaction(long, boolean)} with {@code commit == false},
	 * which is what the production rollback path uses.
	 */
	@Test
	public void testRollbackRestoresRecordCount() throws IOException {
		Table table = createTable();
		assertEquals(0, table.getRecordCount());
		nativeStorage(table);

		long txId = dbh.startTransaction();
		try {
			table.putRecord(newRecord(10));
			table.putRecord(newRecord(11));
			table.putRecord(newRecord(12));
			assertEquals("the open transaction counts its rows", 3, table.getRecordCount());
		}
		finally {
			dbh.endTransaction(txId, false);
		}

		assertEquals("rollback returns to the pre-transaction count", 0,
			table.getRecordCount());
		TableStorage reselected = table.getStorageForTest();
		assertTrue("the rollback reload re-selects the native backend",
			reselected instanceof NativeTableStorage);
		assertEquals("the engine agrees after the rollback", 0, reselected.recordCount());
	}

	/* ==================== range delete ==================== */

	/**
	 * {@link Table#deleteRecords(long, long)} deletes key ranges record by record,
	 * so the count must fall by the number actually removed: a middle segment
	 * leaves the rest, a range covering everything reaches zero, and a repeat of
	 * the range on an empty table stays at zero.
	 */
	@Test
	public void testDeleteRecordsDecrementsByActualCount() throws IOException {
		Table table = createTable();
		for (int i = 0; i < 6; i++) {
			putRecord(table, i);
		}
		assertEquals(6, table.getRecordCount());

		long txId = dbh.startTransaction();
		try {
			// Middle segment only: keys 2, 3, 4 go, keys 0, 1, 5 stay.
			assertTrue(table.deleteRecords(2, 4));
			assertEquals("only the three rows in the range are gone", 3,
				table.getRecordCount());
			assertNotNull(table.getRecord(0));
			assertNotNull(table.getRecord(1));
			assertNotNull(table.getRecord(5));
			assertNull(table.getRecord(2));
			assertNull(table.getRecord(3));
			assertNull(table.getRecord(4));

			// The range holds no record, so the count must not move. The boolean is
			// not pinned here: the native range fallback reports "processed" whenever
			// a key still exists at or before endKey, mirroring the Java node path.
			table.deleteRecords(2, 4);
			assertEquals("an empty range deletes nothing", 3, table.getRecordCount());

			// The rest of the table.
			assertTrue(table.deleteRecords(0, 5));
			assertEquals("deleting the remaining rows empties the table", 0,
				table.getRecordCount());

			assertFalse("a range delete on an empty table removes nothing",
				table.deleteRecords(0, 5));
			assertEquals("an empty table stays at zero", 0, table.getRecordCount());
		}
		finally {
			dbh.endTransaction(txId, true);
		}
		assertEquals("the engine reports an empty table", 0, table.getRecordCount());
	}

	/* ==================== Java backend ==================== */

	/**
	 * With no native backend the master column is the only count there is, and it
	 * must be returned verbatim - including the negative value a kernel-era
	 * database can still carry.
	 */
	@Test
	public void testNoNativeBackendReturnsMasterColumnValue() throws IOException {
		System.setProperty(TABLE_SWITCH, "false");
		Table table = createTable();
		assertFalse("the table must stay on the Java B+ tree",
			table.hasNativeStorageForTest());

		putRecord(table, 1);
		putRecord(table, 2);
		assertEquals("the Java path counts its own rows", 2, table.getRecordCount());
		assertEquals("the mirror is the master column here", 2, masterRecordCount());

		// Column 6 of the master record is the whole count on this path: a negative
		// value from a kernel-first history must be reported, not clamped.
		setMasterRecordCount(-1);
		assertEquals("the master column is returned verbatim", -1, table.getRecordCount());
	}

	/* ==================== Java mirror clamp ==================== */

	/**
	 * The Java mirror only follows Java writes, so deleting kernel-inserted rows
	 * used to drive it to {@code -1, -2, ...}. It must clamp at zero while the
	 * engine count still reaches zero.
	 */
	@Test
	public void testMirrorNeverGoesNegative() throws IOException {
		Table table = createTable();
		NativeTableStorage storage = nativeStorage(table);

		// One Java insert teaches the shell the root, then two kernel inserts move
		// the engine ahead of the mirror.
		putRecord(table, 0);
		long txId = dbh.startTransaction();
		try {
			storage.put(newRecord(1));
			storage.put(newRecord(2));
		}
		finally {
			dbh.endTransaction(txId, true);
		}
		assertEquals("the engine counts all three rows", 3, table.getRecordCount());
		assertEquals("the mirror only saw the Java put", 1, masterRecordCount());

		txId = dbh.startTransaction();
		try {
			assertTrue(table.deleteRecord(0));
			assertEquals(2, table.getRecordCount());
			assertTrue(table.deleteRecord(1));
			assertEquals(1, table.getRecordCount());
			assertTrue(table.deleteRecord(2));
			assertEquals("deleting the last row empties the engine", 0,
				table.getRecordCount());
			assertFalse("a second delete of the last key removes nothing",
				table.deleteRecord(2));
		}
		finally {
			dbh.endTransaction(txId, true);
		}

		assertEquals("the mirror must clamp at zero, not go negative", 0,
			masterRecordCount());
		assertEquals("the engine count stays at zero", 0, storage.recordCount());
		assertEquals("the table count stays at zero", 0, table.getRecordCount());
	}

	/** Sanity: the fixture really uses a native table (guards silent skips). */
	@Test
	public void testFixtureSelectsNativeStorage() throws IOException {
		Table table = createTable();
		assertEquals("NATIVE", table.getStorageForTest().impl());
		assertTrue(table.keyBindingBoundForTest());
	}
}

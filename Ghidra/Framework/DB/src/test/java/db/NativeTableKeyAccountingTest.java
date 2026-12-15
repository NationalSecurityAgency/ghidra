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

import db.buffers.BufferFile;
import db.buffers.BufferFileManager;
import db.buffers.BufferMgr;
import db.buffers.LocalManagedBufferFile;
import generic.test.AbstractGenericTest;
import utilities.util.FileUtilities;
import ghidra.util.exception.CancelledException;

/**
 * LS-2 #10 (UC-C2 residual, DA181): {@code Table.deleteAll} must reset the
 * kernel-owned key high-water mark, not only the Java mirror.
 * <p>
 * The native table owns the persisted mark (master column 7, G1); before this
 * unit {@code deleteNativeAll} reset only {@code maximumKey} in the shell, so
 * the next {@code getKey()} still handed out the stale high-water + 1 while
 * the Java path returned 0. These tests run against a real native
 * {@link DBHandle} (the three switches on, test DLL from
 * {@code -I docs/programdb/tools/native-table.init.gradle}) and are skipped
 * when no native buffer manager is available.
 */
public class NativeTableKeyAccountingTest extends AbstractGenericTest {

	private static final String TABLE_SWITCH = "ghidra.db.nativeTable.enabled";
	private static final String BUFFERMGR_SWITCH = "ghidra.db.nativeBufferMgr.enabled";
	private static final String MANAGED_SWITCH = "ghidra.db.nativeManaged.enabled";

	private static final Schema SCHEMA = new Schema(0, LongField.INSTANCE, "Key",
		new Field[] { IntField.INSTANCE, StringField.INSTANCE },
		new String[] { "id", "name" }, null);

	private static final String TABLE_NAME = "KeyAccountingTable";

	private File testDir;
	private DBHandle dbh;
	private BufferFileManager fileMgr;
	private BufferFile bfile;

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
		if (bfile != null) {
			bfile.close();
			bfile = null;
		}
		if (fileMgr != null) {
			// BufferFileManager has no close(); the temp dir removal owns cleanup.
			fileMgr = null;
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

	private DBRecord newRecord(long key, int value) {
		DBRecord record = SCHEMA.createRecord(key);
		record.setIntValue(0, value);
		record.setString(1, "record-" + key);
		return record;
	}

	private void putRecord(Table table, long key, int value) throws IOException {
		long txId = dbh.startTransaction();
		try {
			table.putRecord(newRecord(key, value));
		}
		finally {
			dbh.endTransaction(txId, true);
		}
	}

	private void saveAndReopen()
			throws IOException, CancelledException {
		BufferFileManager mgr = DBTestUtils.getBufferFileManager(testDir, "db");
		BufferFile bf = new LocalManagedBufferFile(dbh.getBufferSize(), mgr, -1);
		try {
			dbh.saveAs(bf, true, null);
		}
		catch (CancelledException e) {
			fail("saveAs cancelled: " + e.getMessage());
		}
		dbh.close();
		fileMgr = mgr;
		bfile = new LocalManagedBufferFile(fileMgr, true, -1, -1);
		dbh = new DBHandle(bfile);
	}

	/* ==================== DA181: deleteAll resets the kernel mark ==================== */

	@Test
	public void testDeleteAllResetsNativeKeyAndPeekStaysStable() throws IOException {
		Table table = createTable();

		putRecord(table, 10, 1);
		putRecord(table, 20, 2);
		assertEquals("non-empty table hands out max + 1", 21, table.getKey());
		assertEquals("getKey is a peek, not a reservation", 21, table.getKey());

		long txId = dbh.startTransaction();
		try {
			table.deleteAll();
		}
		finally {
			dbh.endTransaction(txId, true);
		}
		assertEquals(0, table.getRecordCount());
		assertEquals(Long.MIN_VALUE, table.getMaxKey());
		assertEquals("deleteAll resets the kernel mark too", 0, table.getKey());
		assertEquals("the reset key is still a peek", 0, table.getKey());

		// The first insert after the reset reuses key 0, like the Java path.
		putRecord(table, table.getKey(), 3);
		assertNotNull("the post-reset record is stored at key 0", table.getRecord(0));
		assertEquals(0, table.getMaxKey());
		assertEquals(1, table.getKey());
	}

	@Test
	public void testDeleteAllResetSurvivesReload() throws Exception {
		Table table = createTable();
		putRecord(table, 7, 1);
		putRecord(table, 9, 2);
		assertEquals(10, table.getKey());

		long txId = dbh.startTransaction();
		try {
			table.deleteAll();
		}
		finally {
			dbh.endTransaction(txId, true);
		}

		saveAndReopen();
		Table reloaded = dbh.getTable(TABLE_NAME);
		assertNotNull(reloaded);
		assertEquals(0, reloaded.getRecordCount());
		assertEquals("the cleared mark is persisted, not just cached", 0, reloaded.getKey());
	}

	@Test
	public void testSingleDeleteNeverLowersTheMark() throws IOException {
		Table table = createTable();
		putRecord(table, 10, 1);
		putRecord(table, 20, 2);

		long txId = dbh.startTransaction();
		try {
			assertTrue(table.deleteRecord(20));
		}
		finally {
			dbh.endTransaction(txId, true);
		}
		// DA181 resets only on whole-table deleteAll; a single-row delete
		// keeps the high-water mark, exactly like the Java path.
		assertEquals("single delete must not reset the kernel mark", 21, table.getKey());
	}

	@Test
	public void testUndoRestoresMarkAndRedoRestoresReset() throws IOException {
		Table table = createTable();
		putRecord(table, 10, 1);
		putRecord(table, 20, 2);
		assertEquals(21, table.getKey());

		long txId = dbh.startTransaction();
		try {
			table.deleteAll();
		}
		finally {
			dbh.endTransaction(txId, true);
		}
		assertEquals(0, table.getKey());

		Assume.assumeTrue("undo checkpoint available", dbh.canUndo());
		assertTrue(dbh.undo());
		Table undone = dbh.getTable(TABLE_NAME);
		assertEquals("undo restores the rows", 2, undone.getRecordCount());
		assertEquals("undo restores the raised mark from column 7", 21, undone.getKey());

		Assume.assumeTrue("redo checkpoint available", dbh.canRedo());
		assertTrue(dbh.redo());
		Table redone = dbh.getTable(TABLE_NAME);
		assertEquals("redo replays the clear", 0, redone.getRecordCount());
		assertEquals(0, redone.getKey());
	}
}

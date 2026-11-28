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

import static org.junit.Assert.*;

import java.io.File;
import java.io.IOException;

import org.junit.*;

import db.buffers.BufferFile;
import db.buffers.BufferMgr;
import db.buffers.DataBuffer;
import generic.test.AbstractGenericTest;
import ghidra.framework.store.DatabaseItem;
import ghidra.framework.store.FolderItem;
import ghidra.framework.store.local.LocalFileSystem;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.CancelledListener;
import ghidra.util.task.TaskMonitor;
import utilities.util.FileUtilities;

public class RecoveryDBTest extends AbstractGenericTest {

	private static int BUFFER_SIZE = 512;
	private static int RECORD_COUNT = 1000;

	private static Schema SCHEMA =
		new Schema(1, "key", new Field[] { StringField.INSTANCE }, new String[] { "field1" });

	private static final File testDir =
		new File(AbstractGenericTest.getTestDirectoryPath(), "test");

	private LocalFileSystem fileSystem;

	/**
	 * Constructor for RecoveryFileTest.
	 * @param arg0
	 */
	public RecoveryDBTest() {
		super();
	}

	@Before
	public void setUp() throws Exception {

		FileUtilities.deleteDir(testDir);
		testDir.mkdir();
		fileSystem =
			LocalFileSystem.getLocalFileSystem(testDir.getPath(), true, false, false, true);
	}

	@After
	public void tearDown() throws Exception {
		fileSystem.dispose();
		FileUtilities.deleteDir(testDir);

	}

	/**
	 *
	 * File created:
	 *
	 *
	 * Recovery snapshot taken after each transaction.
	 * Transaction 1:
	 *
	 * Transaction 2:
	 *
	 * Transaction 3:
	 *
	 * Transaction 4:
	 *
	 *
	 * @throws Exception
	 */
	private DBHandle init(int initialRecCnt) throws Exception {

		DBHandle dbh = new DBHandle(BUFFER_SIZE);
		BufferFile bf =
			fileSystem.createDatabase("/", "testDb", null, "Test", dbh.getBufferSize(), null, null);
		dbh.saveAs(bf, true, TaskMonitor.DUMMY);
		dbh.close();
		bf.dispose();

		DatabaseItem dbItem = (DatabaseItem) fileSystem.getItem("/", "testDb");
		assertTrue(!dbItem.canRecover());
		bf = dbItem.openForUpdate(FolderItem.DEFAULT_CHECKOUT_ID);
		dbh = new DBHandle(bf, true, TaskMonitor.DUMMY);

		long txId = dbh.startTransaction();
		Table table1 = dbh.createTable("table1", SCHEMA);
		tableFill(table1, initialRecCnt, "initTable1_");
		dbh.endTransaction(txId, true);

		txId = dbh.startTransaction();
		tableDelete(table1, initialRecCnt, 0, 2);
		dbh.endTransaction(txId, true);

		assertTrue(dbh.takeRecoverySnapshot(null, TaskMonitor.DUMMY));

		txId = dbh.startTransaction();
		Table table2 = dbh.createTable("table2", SCHEMA);
		tableFill(table2, initialRecCnt, "initTable2_");
		dbh.endTransaction(txId, true);

		txId = dbh.startTransaction();
		tableDelete(table2, initialRecCnt, 0, 2);
		dbh.endTransaction(txId, true);

		assertTrue(dbh.takeRecoverySnapshot(null, TaskMonitor.DUMMY));

		return dbh;
	}

	private void tableFill(Table table, int recCnt, String baseName) throws Exception {
		for (int i = 0; i < recCnt; i++) {
			DBRecord rec = SCHEMA.createRecord(i);
			rec.setString(0, baseName + i);
			table.putRecord(rec);
		}
	}

	private void tableDelete(Table table, int recCnt, int startKey, int inc) throws Exception {
		for (int i = startKey; i < recCnt; i += inc) {
			table.deleteRecord(i);
		}
	}

	@Test
	public void testRecovery() throws Exception {

		DBHandle dbh = init(RECORD_COUNT);
		DBHandle dbh2 = null;
		try {
			DatabaseItem dbItem = (DatabaseItem) fileSystem.getItem("/", "testDb");
			assertTrue(dbItem.canRecover());
			BufferFile bf = dbItem.openForUpdate(FolderItem.DEFAULT_CHECKOUT_ID);
			dbh2 = new DBHandle(bf, true, TaskMonitor.DUMMY);

			Table table1 = dbh2.getTable("table1");
			assertNotNull(table1);
			assertEquals(RECORD_COUNT / 2, table1.getRecordCount());

			for (int i = 0; i < RECORD_COUNT; i += 2) {
				DBRecord rec = table1.getRecord(i);
				assertNull(rec);
			}

			for (int i = 1; i < RECORD_COUNT; i += 2) {
				DBRecord rec = table1.getRecord(i);
				assertNotNull(rec);
				assertEquals("initTable1_" + i, rec.getString(0));
			}

			Table table2 = dbh2.getTable("table2");
			assertNotNull(table2);
			assertEquals(RECORD_COUNT / 2, table2.getRecordCount());

			for (int i = 0; i < RECORD_COUNT; i += 2) {
				assertNull(table2.getRecord(i));
			}

			for (int i = 1; i < RECORD_COUNT; i += 2) {
				DBRecord rec = table2.getRecord(i);
				assertNotNull(rec);
				assertEquals("initTable2_" + i, rec.getString(0));
			}
		}
		finally {
			dbh.close();
			if (dbh2 != null) {
				dbh2.close();
			}
		}

	}

	@Test
	public void testRecoveryWithUndo() throws Exception {

		DBHandle dbh = init(RECORD_COUNT);
		DBHandle dbh2 = null;
		try {

			assertTrue(dbh.undo());
			assertTrue(dbh.undo());

			assertTrue(dbh.takeRecoverySnapshot(null, TaskMonitor.DUMMY));

			DatabaseItem dbItem = (DatabaseItem) fileSystem.getItem("/", "testDb");
			assertTrue(dbItem.canRecover());
			BufferFile bf = dbItem.openForUpdate(FolderItem.DEFAULT_CHECKOUT_ID);
			dbh2 = new DBHandle(bf, true, TaskMonitor.DUMMY);

			Table table1 = dbh2.getTable("table1");
			assertNotNull(table1);
			assertEquals(RECORD_COUNT / 2, table1.getRecordCount());

			for (int i = 0; i < RECORD_COUNT; i += 2) {
				DBRecord rec = table1.getRecord(i);
				assertNull(rec);
			}

			for (int i = 1; i < RECORD_COUNT; i += 2) {
				DBRecord rec = table1.getRecord(i);
				assertNotNull(rec);
				assertEquals("initTable1_" + i, rec.getString(0));
			}

			assertNull(dbh.getTable("table2"));
			assertNull(dbh2.getTable("table2"));

		}
		finally {
			dbh.close();
			if (dbh2 != null) {
				dbh2.close();
			}
		}

	}

	@Test
	public void testRecoveryWithUndoRedo() throws Exception {

		DBHandle dbh = init(RECORD_COUNT);
		DBHandle dbh2 = null;
		try {

			assertTrue(dbh.undo());
			assertTrue(dbh.undo());

			assertTrue(dbh.takeRecoverySnapshot(null, TaskMonitor.DUMMY));

			assertTrue(dbh.redo());
			assertTrue(dbh.redo());

			assertTrue(dbh.takeRecoverySnapshot(null, TaskMonitor.DUMMY));

			assertNotNull(dbh.getTable("table2"));

			DatabaseItem dbItem = (DatabaseItem) fileSystem.getItem("/", "testDb");
			assertTrue(dbItem.canRecover());
			BufferFile bf = dbItem.openForUpdate(FolderItem.DEFAULT_CHECKOUT_ID);
			dbh2 = new DBHandle(bf, true, TaskMonitor.DUMMY);

			Table table1 = dbh2.getTable("table1");
			assertNotNull(table1);
			assertEquals(RECORD_COUNT / 2, table1.getRecordCount());

			for (int i = 0; i < RECORD_COUNT; i += 2) {
				DBRecord rec = table1.getRecord(i);
				assertNull(rec);
			}

			for (int i = 1; i < RECORD_COUNT; i += 2) {
				DBRecord rec = table1.getRecord(i);
				assertNotNull(rec);
				assertEquals("initTable1_" + i, rec.getString(0));
			}

			Table table2 = dbh2.getTable("table2");
			assertNotNull(table2);
			assertEquals(RECORD_COUNT / 2, table2.getRecordCount());

			for (int i = 0; i < RECORD_COUNT; i += 2) {
				assertNull(table2.getRecord(i));
			}

			for (int i = 1; i < RECORD_COUNT; i += 2) {
				DBRecord rec = table2.getRecord(i);
				assertNotNull(rec);
				assertEquals("initTable2_" + i, rec.getString(0));
			}
		}
		finally {
			dbh.close();
			if (dbh2 != null) {
				dbh2.close();
			}
		}

	}

	@Test
	public void testRecoveryWithSave() throws Exception {

		DBHandle dbh = init(RECORD_COUNT);
		DBHandle dbh2 = null;
		try {
			DatabaseItem dbItem = (DatabaseItem) fileSystem.getItem("/", "testDb");
			assertTrue(dbItem.canRecover());
			BufferFile bf = dbItem.openForUpdate(FolderItem.DEFAULT_CHECKOUT_ID);
			dbh2 = new DBHandle(bf, true, TaskMonitor.DUMMY);

			dbh2.save(null, null, TaskMonitor.DUMMY);
			dbh2.close();

			assertTrue(!dbItem.canRecover());
			bf = dbItem.openForUpdate(FolderItem.DEFAULT_CHECKOUT_ID);
			dbh2 = new DBHandle(bf);

			Table table1 = dbh2.getTable("table1");
			assertNotNull(table1);
			assertEquals(RECORD_COUNT / 2, table1.getRecordCount());

			for (int i = 0; i < RECORD_COUNT; i += 2) {
				DBRecord rec = table1.getRecord(i);
				assertNull(rec);
			}

			for (int i = 1; i < RECORD_COUNT; i += 2) {
				DBRecord rec = table1.getRecord(i);
				assertNotNull(rec);
				assertEquals("initTable1_" + i, rec.getString(0));
			}

			Table table2 = dbh2.getTable("table2");
			assertNotNull(table2);
			assertEquals(RECORD_COUNT / 2, table2.getRecordCount());

			for (int i = 0; i < RECORD_COUNT; i += 2) {
				assertNull(table2.getRecord(i));
			}

			for (int i = 1; i < RECORD_COUNT; i += 2) {
				DBRecord rec = table2.getRecord(i);
				assertNotNull(rec);
				assertEquals("initTable2_" + i, rec.getString(0));
			}
		}
		finally {
			dbh.close();
			if (dbh2 != null) {
				dbh2.close();
			}
		}
	}

	@Test
	public void testRecoveryChangeSetAndModifiedSinceSnapshot() throws Exception {
		DBHandle dbh = init(10);
		DBHandle dbh2 = null;
		try {
			assertFalse(dbh.getBufferMgr().modifiedSinceSnapshot());
			long txId = dbh.startTransaction();
			Table table = dbh.getTable("table1");
			DBRecord record = table.getRecord(1);
			record.setString(0, "changed");
			table.putRecord(record);
			dbh.endTransaction(txId, true);
			assertTrue(dbh.getBufferMgr().modifiedSinceSnapshot());

			DBChangeSet changeSet = new DBChangeSet() {
				@Override
				public void read(DBHandle dbh) { }
				@Override
				public void write(DBHandle dbh, boolean isRecoverySave) throws IOException {
					long changeTx = dbh.startTransaction();
					Table changeTable = dbh.createTable("changeData", SCHEMA);
					DBRecord changeRecord = SCHEMA.createRecord(42);
					changeRecord.setString(0, "recognizable-change-data");
					changeTable.putRecord(changeRecord);
					dbh.endTransaction(changeTx, true);
				}
			};
			assertTrue(dbh.takeRecoverySnapshot(changeSet, TaskMonitor.DUMMY));
			assertFalse(dbh.getBufferMgr().modifiedSinceSnapshot());

			DatabaseItem dbItem = (DatabaseItem) fileSystem.getItem("/", "testDb");
			BufferFile bf = dbItem.openForUpdate(FolderItem.DEFAULT_CHECKOUT_ID);
			dbh2 = new DBHandle(bf, true, TaskMonitor.DUMMY);
			BufferFile changes = dbh2.getRecoveryChangeSetFile();
			assertNotNull(changes);
			DBHandle changeDb = new DBHandle(changes);
			try {
				Table changeTable = changeDb.getTable("changeData");
				assertNotNull(changeTable);
				assertEquals("recognizable-change-data",
					changeTable.getRecord(42).getString(0));
			}
			finally {
				changeDb.close();
			}

			txId = dbh.startTransaction();
			Table afterSnapshotTable = dbh.getTable("table1");
			DBRecord afterSnapshotRecord = afterSnapshotTable.getRecord(1);
			afterSnapshotRecord.setString(0, "after-snapshot");
			afterSnapshotTable.putRecord(afterSnapshotRecord);
			dbh.endTransaction(txId, true);
			assertTrue("a post-snapshot mutation must set modifiedSinceSnapshot",
				dbh.getBufferMgr().modifiedSinceSnapshot());
		}
		finally {
			dbh.close();
			if (dbh2 != null) {
				dbh2.close();
			}
		}
	}

	@Test
	public void testCancelledRecoveryQuarantinesNativeManager() throws Exception {
		DBHandle dbh = init(10);
		BufferMgr recovered = null;
		try {
			DatabaseItem dbItem = (DatabaseItem) fileSystem.getItem("/", "testDb");
			BufferFile bf = dbItem.openForUpdate(FolderItem.DEFAULT_CHECKOUT_ID);
			recovered = new BufferMgr(bf);
			long nativeHandleBefore = nativeHandle(recovered);
			if (isNative(recovered)) {
				assertTrue("native quarantine test must select native", nativeHandleBefore != 0);
			}
			else {
				assertEquals("Java quarantine test must have no native handle", 0, nativeHandleBefore);
			}
			TaskMonitor cancelled = new TaskMonitor() {
				@Override public boolean isCancelled() { return true; }
				@Override public void setShowProgressValue(boolean show) { }
				@Override public void setMessage(String message) { }
				@Override public String getMessage() { return ""; }
				@Override public void setProgress(long value) { }
				@Override public void initialize(long max) { }
				@Override public void setMaximum(long max) { }
				@Override public long getMaximum() { return 0; }
				@Override public void setIndeterminate(boolean value) { }
				@Override public boolean isIndeterminate() { return false; }
				@Override public void checkCancelled() throws CancelledException {
					throw new CancelledException();
				}
				@Override public void incrementProgress(long amount) { }
				@Override public long getProgress() { return 0; }
				@Override public void cancel() { }
				@Override public void addCancelledListener(CancelledListener listener) { }
				@Override public void removeCancelledListener(CancelledListener listener) { }
				@Override public void setCancelEnabled(boolean enabled) { }
				@Override public boolean isCancelEnabled() { return false; }
				@Override public void clearCancelled() { }
			};
			try {
				recovered.recover(cancelled);
				fail("Expected cancelled recovery");
			}
			catch (CancelledException expected) { }
			assertTrue(recovered.isCorrupted());
			assertEquals("recovery failure must zero the native Bm handle", 0,
				nativeHandle(recovered));
			BufferMgr failedRecovery = recovered;
			assertRejected(failedRecovery::createBuffer);
			assertRejected(() -> failedRecovery.getBuffer(0));
			assertRejected(() -> failedRecovery.releaseBuffer(new DataBuffer()));
			assertRejected(() -> failedRecovery.deleteBuffer(0));
			assertRejected(failedRecovery::checkpoint);
			assertRejected(failedRecovery::getModCount);
		}
		finally {
			dbh.close();
			if (recovered != null) {
				recovered.dispose();
			}
		}
	}

	private static boolean isNative(BufferMgr mgr) throws Exception {
		java.lang.reflect.Method method = BufferMgr.class.getDeclaredMethod("isNative");
		method.setAccessible(true);
		return (Boolean) method.invoke(mgr);
	}

	private static long nativeHandle(BufferMgr mgr) throws Exception {
		java.lang.reflect.Field field = BufferMgr.class.getDeclaredField("nativeHandle");
		field.setAccessible(true);
		return field.getLong(mgr);
	}

	private static void assertRejected(ThrowingRunnable action) throws Exception {
		try {
			action.run();
			fail("Expected corrupted manager to reject operation");
		}
		catch (IOException | RuntimeException expected) { }
	}

	@FunctionalInterface
	private interface ThrowingRunnable {
		void run() throws Exception;
	}
}

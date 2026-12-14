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

import db.buffers.LocalBufferFile;
import ghidra.util.task.TaskMonitor;

/**
 * U0 shell-side G1 tail: master binding, kernel key allocation, and the
 * master column-7 dual-write sequence across save/reopen/rebind.
 */
public class NativeTableKeyWiringTest {

	private static final String TABLE_SWITCH = "ghidra.db.nativeTable.enabled";
	private static final String BUFFERMGR_SWITCH = "ghidra.db.nativeBufferMgr.enabled";
	private static final String MANAGED_SWITCH = "ghidra.db.nativeManaged.enabled";
	private static final String TABLE_NAME = "U0Keys";
	private static final Schema SCHEMA = new Schema(0, LongField.INSTANCE, "Key",
		new Field[] { IntField.INSTANCE }, new String[] { "value" }, null);

	private String savedTableSwitch;
	private String savedBufferMgrSwitch;
	private String savedManagedSwitch;

	@Before
	public void setUp() {
		savedTableSwitch = System.getProperty(TABLE_SWITCH);
		savedBufferMgrSwitch = System.getProperty(BUFFERMGR_SWITCH);
		savedManagedSwitch = System.getProperty(MANAGED_SWITCH);
		System.setProperty(TABLE_SWITCH, "true");
		System.setProperty(BUFFERMGR_SWITCH, "true");
		System.setProperty(MANAGED_SWITCH, "true");
		Assume.assumeTrue("requires the native table kernel", kernelAvailable());
	}

	@After
	public void tearDown() {
		restore(TABLE_SWITCH, savedTableSwitch);
		restore(BUFFERMGR_SWITCH, savedBufferMgrSwitch);
		restore(MANAGED_SWITCH, savedManagedSwitch);
	}

	private static void restore(String key, String value) {
		if (value == null) {
			System.clearProperty(key);
		}
		else {
			System.setProperty(key, value);
		}
	}

	private static boolean kernelAvailable() {
		DBHandle db;
		try {
			db = new DBHandle(1024, 4 * 1024 * 1024);
		}
		catch (IOException e) {
			return false;
		}
		try {
			long tx = db.startTransaction();
			Table table;
			try {
				table = db.createTable("KernelProbe", SCHEMA);
			}
			finally {
				db.endTransaction(tx, true);
			}
			return table.hasNativeStorageForTest();
		}
		catch (Exception e) {
			return false;
		}
		finally {
			db.close();
		}
	}

	private static TableRecord tableRecord(DBHandle db, String name) {
		for (TableRecord record : db.getMasterTable().getTableRecords()) {
			if (name.equals(record.getName())) {
				return record;
			}
		}
		throw new AssertionError("missing table record: " + name);
	}

	private static int masterRowBodyLength(DBHandle db, long tableNum) throws Exception {
		DBRecord row = db.getMasterTable().tableRecordForTest(tableNum).getRecord();
		assertNotNull("master row for table " + tableNum, row);
		return row.length();
	}

	@Test
	public void testBindAllocWriteSaveReopenRebindSameMaxKey() throws Exception {
		File saved = File.createTempFile("u0-keys", ".gbf");
		assertTrue(saved.delete());
		saved.deleteOnExit();

		long tableNum;
		long boundKey;
		int rowLength;
		DBHandle initial = new DBHandle(1024, 4 * 1024 * 1024);
		try {
			long tx = initial.startTransaction();
			Table table;
			try {
				table = initial.createTable(TABLE_NAME, SCHEMA);
			}
			finally {
				initial.endTransaction(tx, true);
			}
			assertTrue("U0 table must use the native backend", table.hasNativeStorageForTest());
			assertTrue("native master binding must be observable", table.keyBindingBoundForTest());

			TableRecord record = tableRecord(initial, TABLE_NAME);
			tableNum = record.getTableNum();
			rowLength = masterRowBodyLength(initial, tableNum);
			assertEquals("an empty table reports the sentinel master maxKey", Long.MIN_VALUE,
				table.getMaxKey());

			long first = table.getKey();
			assertEquals("first allocation from an empty table", 0, first);
			assertEquals("allocation is a kernel peek and does not change maxKey", Long.MIN_VALUE,
				table.getMaxKey());

			DBRecord body = SCHEMA.createRecord(first);
			body.setIntValue(0, 42);
			long tx2 = initial.startTransaction();
			try {
				table.putRecord(body);
			}
			finally {
				initial.endTransaction(tx2, true);
			}
			assertEquals("kernel and Java mirror agree on maxKey", first, table.getMaxKey());
			assertEquals("master mirror agrees on maxKey", first, record.getMaxKey());
			boundKey = first;
			initial.saveAs(saved, true, TaskMonitor.DUMMY);
		}
		finally {
			initial.close();
		}

		LocalBufferFile file = new LocalBufferFile(saved, true);
		DBHandle reopened = new DBHandle(file);
		try {
			Table table = reopened.getTable(TABLE_NAME);
			assertTrue("reopened table must use the native backend",
				table.hasNativeStorageForTest());
			assertTrue("reopen must rebind the new native handle",
				table.keyBindingBoundForTest());
			assertEquals("reopen restores the persisted maxKey", boundKey, table.getMaxKey());
			assertEquals("reopened allocation continues the kernel high-water mark",
				boundKey + 1, table.getKey());
			TableRecord record = tableRecord(reopened, TABLE_NAME);
			assertEquals("col7 survives the save/reopen cycle", boundKey, record.getMaxKey());
			assertEquals("master row length is unchanged", rowLength,
				masterRowBodyLength(reopened, record.getTableNum()));
		}
		finally {
			reopened.close();
			file.close();
		}
	}

	@Test
	public void testMasterRowBodyLengthUnchanged() throws Exception {
		DBHandle db = new DBHandle(1024, 4 * 1024 * 1024);
		try {
			long tx = db.startTransaction();
			Table table;
			try {
				table = db.createTable(TABLE_NAME, SCHEMA);
			}
			finally {
				db.endTransaction(tx, true);
			}
			Assume.assumeTrue("requires the native table kernel",
				table.hasNativeStorageForTest());

			TableRecord record = tableRecord(db, TABLE_NAME);
			long tableNum = record.getTableNum();
			int before = masterRowBodyLength(db, tableNum);
			long[] keys = { 7, 21, 9, 34, 34 };
			for (long key : keys) {
				DBRecord body = SCHEMA.createRecord(key);
				body.setIntValue(0, (int) key);
				long writeTx = db.startTransaction();
				try {
					table.putRecord(body);
				}
				finally {
					db.endTransaction(writeTx, true);
				}
				assertTrue("kernel high-water mark never falls back", key <= record.getMaxKey());
				assertEquals("master row body keeps its length", before,
					masterRowBodyLength(db, tableNum));
			}
			assertEquals("the largest key is retained", 34, record.getMaxKey());
			assertEquals("next allocation is one past the largest key", 35, table.getKey());
		}
		finally {
			db.close();
		}
	}
}

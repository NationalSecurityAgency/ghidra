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

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

import org.junit.*;

import generic.test.AbstractGenericTest;

/**
 * Differential test of the record-key policy (M3 D2/D5/D6) on both storage engines.
 * <p>
 * The same script runs once against a table on the Java engine and once against a table
 * on the kernel engine, and the two runs must answer every question identically.  The
 * engine is selected the way production selects it - the three switches plus a native
 * buffer manager - so the kernel run is skipped when the kernel cannot be loaded, and the
 * Java run asserts that it really is on the Java engine.
 * <p>
 * Three questions are asked:
 * <ol>
 * <li>D2: after the oldest record is deleted, is its key handed out again?</li>
 * <li>D5: what happens to an iterator that is still open when the table changes?</li>
 * <li>D6: after a rollback, is an allocation that was handed out before the rollback
 * handed out again, and is that observable?</li>
 * </ol>
 */
public class TableKeyPolicyDifferentialTest extends AbstractGenericTest {

	private static final int BUFFER_SIZE = 256;
	private static final int CACHE_SIZE = 4 * 1024 * 1024;

	private static final String TABLE_SWITCH = "ghidra.db.nativeTable.enabled";
	private static final String BUFFERMGR_SWITCH = "ghidra.db.nativeBufferMgr.enabled";
	private static final String MANAGED_SWITCH = "ghidra.db.nativeManaged.enabled";

	private static final String TABLE_NAME = "TableKeyPolicy";

	private static final Schema SCHEMA = new Schema(0, LongField.INSTANCE, "Key",
		new Field[] { IntField.INSTANCE }, new String[] { "value" }, null);

	private String savedTableSwitch;
	private String savedBufferMgrSwitch;
	private String savedManagedSwitch;

	@Before
	public void saveSwitches() {
		savedTableSwitch = System.getProperty(TABLE_SWITCH);
		savedBufferMgrSwitch = System.getProperty(BUFFERMGR_SWITCH);
		savedManagedSwitch = System.getProperty(MANAGED_SWITCH);
	}

	@After
	public void restoreSwitches() {
		restore(TABLE_SWITCH, savedTableSwitch);
		restore(BUFFERMGR_SWITCH, savedBufferMgrSwitch);
		restore(MANAGED_SWITCH, savedManagedSwitch);
	}

	private static void restore(String property, String value) {
		if (value == null) {
			System.clearProperty(property);
		}
		else {
			System.setProperty(property, value);
		}
	}

	private static void enableEngine(boolean kernel) {
		if (kernel) {
			System.setProperty(TABLE_SWITCH, "true");
			System.setProperty(BUFFERMGR_SWITCH, "true");
			System.setProperty(MANAGED_SWITCH, "true");
			return;
		}
		System.clearProperty(TABLE_SWITCH);
		System.clearProperty(BUFFERMGR_SWITCH);
		System.clearProperty(MANAGED_SWITCH);
	}

	@Test
	public void testKeyPolicyMatchesBetweenEngines() throws Exception {
		String java = runScript(false);
		Assume.assumeTrue("the kernel table storage is not available", kernelAvailable());

		String kernel = runScript(true);
		assertEquals("the two engines must answer every key question the same way",
			java, kernel);
	}

	/**
	 * Report whether a kernel table can be selected here, without touching the switches
	 * that the runs themselves set.
	 * @return true if a native buffer manager is available
	 */
	private boolean kernelAvailable() {
		enableEngine(true);
		DBHandle dbh = null;
		try {
			dbh = new DBHandle(BUFFER_SIZE, CACHE_SIZE);
			long tx = dbh.startTransaction();
			Table table = dbh.createTable(TABLE_NAME + "Probe", SCHEMA);
			boolean available = table.hasNativeStorageForTest();
			dbh.endTransaction(tx, false);
			return available;
		}
		catch (IOException e) {
			return false;
		}
		finally {
			if (dbh != null) {
				dbh.close();
			}
			enableEngine(false);
		}
	}

	private String runScript(boolean kernel) throws IOException {
		enableEngine(kernel);
		DBHandle dbh = new DBHandle(BUFFER_SIZE, CACHE_SIZE);
		try {
			List<String> trace = new ArrayList<>();

			// The table has to exist in a committed checkpoint: a rollback then restores it
			// to an empty table instead of removing it.
			long setup = dbh.startTransaction();
			Table table = dbh.createTable(TABLE_NAME, SCHEMA);
			dbh.endTransaction(setup, true);

			if (kernel) {
				assertTrue("the kernel run must use the kernel table storage",
					table.hasNativeStorageForTest());
			}
			else {
				assertFalse("the Java run must not use the kernel table storage",
					table.hasNativeStorageForTest());
			}

			long tx = dbh.startTransaction();

			// D2: deleting the oldest record must not hand its key out again.
			long first = table.getKey();
			table.putRecord(newRecord(first, 1));
			long second = table.getKey();
			table.putRecord(newRecord(second, 2));
			assertTrue(table.deleteRecord(first));
			long third = table.getKey();
			table.putRecord(newRecord(third, 3));
			trace.add("d2 " + first + " " + second + " " + third + " max=" + table.getMaxKey() +
				" count=" + table.getRecordCount());
			assertTrue("D2: a deleted key must not be handed out again", third > second);

			// D5: an iterator that is still open while the table changes.
			trace.add("d5 " + iterateWhileWriting(table));

			// D6: a rollback returns the allocation, and that has to be observable.
			long nextBeforeRollback = table.getKey();
			dbh.endTransaction(tx, false);

			long tx2 = dbh.startTransaction();
			long reused = table.getKey();
			table.putRecord(newRecord(reused, 4));
			trace.add("d6 next=" + nextBeforeRollback + " reused=" + reused + " count=" +
				table.getRecordCount());
			// The rollback removed every record, so the key that was handed out first is
			// handed out again: an allocation is not consumed by a transaction that dies.
			assertEquals("D6: the rollback must make the first allocation available again",
				first, reused);
			dbh.endTransaction(tx2, true);

			return String.join(";", trace);
		}
		finally {
			dbh.close();
		}
	}

	/**
	 * Iterate the table while writing to it, and report what the iterator did: the keys it
	 * handed out in order, followed by either {@code done} or the exception it threw.
	 * @param table table to iterate
	 * @return the observable outcome
	 * @throws IOException if the table cannot be iterated
	 */
	private String iterateWhileWriting(Table table) throws IOException {
		StringBuilder result = new StringBuilder();
		RecordIterator it = table.iterator();
		int seen = 0;
		try {
			while (it.hasNext() && seen < 4) {
				DBRecord record = it.next();
				seen++;
				result.append(record.getKey()).append(',');
				if (seen == 1) {
					table.putRecord(newRecord(table.getKey(), 99));
				}
			}
			result.append("done");
		}
		catch (Exception e) {
			result.append(e.getClass().getSimpleName());
		}
		return result.toString();
	}

	private static DBRecord newRecord(long key, int value) {
		DBRecord record = SCHEMA.createRecord(key);
		record.setIntValue(0, value);
		return record;
	}
}

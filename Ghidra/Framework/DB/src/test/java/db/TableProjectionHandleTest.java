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

import org.junit.After;
import org.junit.Assume;
import org.junit.Before;
import org.junit.Test;

import generic.test.AbstractGenericTest;

/**
 * Task 7: the package-private projection handle of {@link Table} and
 * {@link NativeTableStorage}. Native mode requires the DLL and the three
 * native switches; the native tests are skipped when the backend is absent.
 */
public class TableProjectionHandleTest extends AbstractGenericTest {

	private static final String BUFFERMGR_SWITCH = "ghidra.db.nativeBufferMgr.enabled";
	private static final String MANAGED_SWITCH = "ghidra.db.nativeManaged.enabled";
	private static final String TABLE_SWITCH = "ghidra.db.nativeTable.enabled";

	private static final Schema SCHEMA = new Schema(0, "Address",
		new Field[] { LongField.INSTANCE }, new String[] { "value" });

	private String oldBufferMgr;
	private String oldManaged;
	private String oldTable;

	@Before
	public void saveSwitches() {
		oldBufferMgr = System.getProperty(BUFFERMGR_SWITCH);
		oldManaged = System.getProperty(MANAGED_SWITCH);
		oldTable = System.getProperty(TABLE_SWITCH);
	}

	@After
	public void restoreSwitches() {
		restore(BUFFERMGR_SWITCH, oldBufferMgr);
		restore(MANAGED_SWITCH, oldManaged);
		restore(TABLE_SWITCH, oldTable);
	}

	private static void restore(String key, String value) {
		if (value == null) {
			System.clearProperty(key);
		}
		else {
			System.setProperty(key, value);
		}
	}

	private static void enableNativeTables() {
		System.setProperty(BUFFERMGR_SWITCH, "true");
		System.setProperty(MANAGED_SWITCH, "true");
		System.setProperty(TABLE_SWITCH, "true");
	}

	@Test
	public void nativeTableExposesHandleAndReselectsAfterReset() throws Exception {
		enableNativeTables();
		DBHandle db = new DBHandle(1024, 4 * 1024 * 1024);
		try {
			Table table;
			long tx = db.startTransaction();
			try {
				table = db.createTable("ProjectionHandle", SCHEMA);
			}
			finally {
				db.endTransaction(tx, true);
			}
			Assume.assumeTrue("native table backend unavailable",
				table.hasNativeStorageForTest());

			long before = table.nativeProjectionHandle();
			assertNotEquals("native table must expose a handle", 0, before);

			table.resetNativeStorage();
			long after = table.nativeProjectionHandle();
			assertNotEquals("re-selection must open a new native handle", 0, after);
			assertNotEquals("the disposed generation must not be reused", before, after);
		}
		finally {
			db.close();
		}
	}

	@Test
	public void javaTableReportsZero() throws Exception {
		enableNativeTables();
		System.setProperty(TABLE_SWITCH, "false");
		DBHandle db = new DBHandle(1024, 4 * 1024 * 1024);
		try {
			Table table;
			long tx = db.startTransaction();
			try {
				table = db.createTable("JavaProjectionHandle", SCHEMA);
			}
			finally {
				db.endTransaction(tx, true);
			}
			assertFalse("Java table must not select native storage",
				table.hasNativeStorageForTest());
			assertEquals(0, table.nativeProjectionHandle());
		}
		finally {
			db.close();
		}
	}
}

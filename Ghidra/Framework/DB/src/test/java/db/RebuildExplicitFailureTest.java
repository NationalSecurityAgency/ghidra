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

import java.io.IOException;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import generic.test.AbstractGenericTest;
import ghidra.util.task.TaskMonitor;

/**
 * A18/D8 explicit-failure regression (LS-1, DA176/DA185):
 * product {@code DBHandle.rebuild} and {@code Table.rebuild} must fail
 * explicitly with {@link UnsupportedOperationException} and must not fall
 * back to the Java rebuild engine. The Java rebuild survives only as a
 * test-tree oracle behind {@link Table#setRebuildOracleForTests(boolean)}.
 */
public class RebuildExplicitFailureTest extends AbstractGenericTest {

	private static final int BUFFER_SIZE = 256;
	private static final int CACHE_SIZE = 4 * 1024 * 1024;

	private static final Schema SCHEMA = new Schema(0, LongField.INSTANCE, "Key",
		new Field[] { IntField.INSTANCE, StringField.INSTANCE },
		new String[] { "id", "name" }, null);

	private DBHandle dbh;
	private long txId;
	private Table table;

	@Before
	public void setUp() throws Exception {
		Table.setRebuildOracleForTests(false);
		dbh = new DBHandle(BUFFER_SIZE, CACHE_SIZE);
		txId = dbh.startTransaction();
		table = dbh.createTable("RebuildExplicitFailure", SCHEMA);
		DBRecord rec = SCHEMA.createRecord(10L);
		rec.setIntValue(0, 1);
		rec.setString(1, "ten");
		table.putRecord(rec);
	}

	@After
	public void tearDown() throws Exception {
		Table.setRebuildOracleForTests(false);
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

	@Test
	public void testProductTableRebuildThrowsUnsupported() throws Exception {
		try {
			table.rebuild(TaskMonitor.DUMMY);
			fail("product Table.rebuild must throw UnsupportedOperationException");
		}
		catch (UnsupportedOperationException e) {
			assertTrue(e.getMessage(), e.getMessage().contains("rebuild"));
			assertTrue(e.getMessage(), e.getMessage().contains("product runtime"));
		}
		// No silent Java fallback ran: the table is untouched.
		assertEquals(1, table.getRecordCount());
		assertEquals(10L, table.getMaxKey());
	}

	@Test
	public void testProductDBHandleRebuildThrowsUnsupported() throws Exception {
		try {
			dbh.rebuild(TaskMonitor.DUMMY);
			fail("product DBHandle.rebuild must throw UnsupportedOperationException");
		}
		catch (UnsupportedOperationException e) {
			assertTrue(e.getMessage(), e.getMessage().contains("rebuild"));
			assertTrue(e.getMessage(), e.getMessage().contains("product runtime"));
		}
		assertEquals(1, table.getRecordCount());
	}

	@Test
	public void testJavaOracleRebuildStillWorksForTests() throws Exception {
		Table.setRebuildOracleForTests(true);
		try {
			dbh.rebuild(TaskMonitor.DUMMY);
		}
		finally {
			Table.setRebuildOracleForTests(false);
		}
		assertEquals(1, table.getRecordCount());
		assertEquals(10L, table.getMaxKey());
		assertTrue(table.isConsistent(TaskMonitor.DUMMY));
	}

	@Test
	public void testIsConsistentUnaffectedByRebuildGuard() throws Exception {
		// isConsistent is not part of the D8 guard: the product path keeps it.
		assertTrue(table.isConsistent(TaskMonitor.DUMMY));
		assertTrue(dbh.isConsistent(TaskMonitor.DUMMY));
		try {
			dbh.rebuild(TaskMonitor.DUMMY);
			fail("product DBHandle.rebuild must throw UnsupportedOperationException");
		}
		catch (UnsupportedOperationException e) {
			// expected
		}
		assertTrue(dbh.isConsistent(TaskMonitor.DUMMY));
	}

	@Test
	public void testProductRebuildOnEmptyTableThrows() throws Exception {
		// The guard fires before the rootless early-return, so even a table
		// with no root buffer fails explicitly in the product runtime.
		Table empty = dbh.createTable("RebuildExplicitFailureEmpty", SCHEMA);
		try {
			empty.rebuild(TaskMonitor.DUMMY);
			fail("product Table.rebuild must throw even for a rootless table");
		}
		catch (UnsupportedOperationException e) {
			assertTrue(e.getMessage(), e.getMessage().contains("product runtime"));
		}
	}

	@Test
	public void testOracleRebuildOnEmptyTableIsNoOp() throws Exception {
		Table.setRebuildOracleForTests(true);
		try {
			Table empty = dbh.createTable("RebuildOracleEmpty", SCHEMA);
			empty.rebuild(TaskMonitor.DUMMY); // rootless early-return preserved
		}
		finally {
			Table.setRebuildOracleForTests(false);
		}
	}
}

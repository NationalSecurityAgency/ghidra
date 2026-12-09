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

import org.junit.After;
import org.junit.Assume;
import org.junit.Before;
import org.junit.Test;

import generic.test.AbstractGenericTest;

/**
 * Two programs live in one JVM: a bound projection view must keep serving its own
 * database after a second program binds and after that second database closes.
 * <p>
 * The failure this pins down was observed on 2026-12-09 while measuring the LS-2
 * code projection end to end: a shell32 import binds the loader-side
 * {@code ProgramDB} after the project program, {@code Loaded.close()} then closes
 * those native table handles, and every later projection read of the program
 * under analysis failed with {@code ClosedException: native code table is closed}.
 */
public class NativeCodeViewIsolationTest extends AbstractGenericTest {

	private static final String CODE_SWITCH = "ghidra.db.nativeCode.enabled";
	private static final String BUFFERMGR_SWITCH = "ghidra.db.nativeBufferMgr.enabled";
	private static final String MANAGED_SWITCH = "ghidra.db.nativeManaged.enabled";
	private static final String TABLE_SWITCH = "ghidra.db.nativeTable.enabled";
	private static final String REQUIRE_NATIVE_PROP = "ghidra.db.nativeCode.requireNative";

	private static final Schema INST_SCHEMA = new Schema(1, "Address",
		new Field[] { IntField.INSTANCE, ByteField.INSTANCE },
		new String[] { "Proto ID", "Flags" });
	private static final Schema DATA_SCHEMA = new Schema(0, "Address",
		new Field[] { LongField.INSTANCE }, new String[] { "Data Type ID" });
	private static final Schema COMMENTS_SCHEMA = new Schema(1, "Address",
		new Field[] { StringField.INSTANCE, StringField.INSTANCE, StringField.INSTANCE,
			StringField.INSTANCE, StringField.INSTANCE },
		new String[] { "EOL", "Pre", "Post", "Plate", "Repeatable" });
	private static final Schema PROTO_SCHEMA = new Schema(1, "Keys",
		new Field[] { BinaryField.INSTANCE, LongField.INSTANCE, BooleanField.INSTANCE },
		new String[] { "Bytes", "Address", "InDelaySlot" });
	private static final Schema CONTEXT_SCHEMA = new Schema(1, "Keys",
		new Field[] { StringField.INSTANCE }, new String[] { "Register Context" });

	private static final long INST_A = 0x1000;

	private String oldCode;
	private String oldBufferMgr;
	private String oldManaged;
	private String oldTable;

	private DBHandle db1;
	private DBHandle db2;

	@Before
	public void saveSwitches() {
		oldCode = System.getProperty(CODE_SWITCH);
		oldBufferMgr = System.getProperty(BUFFERMGR_SWITCH);
		oldManaged = System.getProperty(MANAGED_SWITCH);
		oldTable = System.getProperty(TABLE_SWITCH);
	}

	@After
	public void tearDown() {
		if (db1 != null) {
			db1.close();
			db1 = null;
		}
		if (db2 != null) {
			db2.close();
			db2 = null;
		}
		restore(CODE_SWITCH, oldCode);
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

	/** One database whose single instruction row carries {@code protoId}. */
	private DBHandle build(int protoId) throws Exception {
		DBHandle db = new DBHandle(1024, 4 * 1024 * 1024);
		long tx = db.startTransaction();
		try {
			Table inst = db.createTable("Instructions", INST_SCHEMA);
			db.createTable("Data", DATA_SCHEMA);
			db.createTable("Comments", COMMENTS_SCHEMA);
			db.createTable("Prototypes", PROTO_SCHEMA);
			db.createTable("ContextTable", CONTEXT_SCHEMA);

			DBRecord record = INST_SCHEMA.createRecord(INST_A);
			record.setIntValue(0, protoId);
			record.setByteValue(1, (byte) 0x40);
			inst.putRecord(record);
		}
		finally {
			db.endTransaction(tx, true);
		}
		return db;
	}

	private static Table[] tables(DBHandle db) {
		return new Table[] { db.getTable("Instructions"), db.getTable("Data"),
			db.getTable("Comments"), db.getTable("Prototypes"), db.getTable("ContextTable") };
	}

	private static void requireNativeTables(Table[] tables) {
		for (Table table : tables) {
			if (!table.hasNativeStorageForTest()) {
				if (Boolean.getBoolean(REQUIRE_NATIVE_PROP)) {
					fail("native table backend unavailable while " + REQUIRE_NATIVE_PROP +
						" is set: " + table.getName());
				}
				Assume.assumeTrue("native table backend unavailable", false);
			}
		}
	}

	@Test
	public void aSecondBindingDoesNotTakeOverTheFirstView() throws Exception {
		boolean required = Boolean.getBoolean(REQUIRE_NATIVE_PROP);
		if (!NativeCodeView.isRequested()) {
			if (required) {
				fail(CODE_SWITCH + " is off while " + REQUIRE_NATIVE_PROP + " is set");
			}
			Assume.assumeTrue(CODE_SWITCH + " is off", false);
		}
		if (NativeCodeView.get() == null) {
			if (required) {
				fail("NativeCodeView did not load while " + REQUIRE_NATIVE_PROP + " is set");
			}
			Assume.assumeTrue("NativeCodeView did not load", false);
		}

		db1 = build(7);
		db2 = build(99);
		Table[] tables1 = tables(db1);
		Table[] tables2 = tables(db2);
		requireNativeTables(tables1);
		requireNativeTables(tables2);

		NativeCodeView first = NativeCodeView.create();
		first.bind(tables1[0], tables1[1], tables1[2], tables1[3], tables1[4]);
		NativeCodeView second = NativeCodeView.create();
		second.bind(tables2[0], tables2[1], tables2[2], tables2[3], tables2[4]);
		assertNotSame("two programs must not share one binding", first, second);

		assertEquals("first view must still read its own database", 7,
			first.instGet(INST_A).protoId());
		assertEquals("second view must read its own database", 99,
			second.instGet(INST_A).protoId());

		// The production failure: the loader-side program closes while the program
		// under analysis keeps reading through the projection.
		db2.close();
		db2 = null;

		assertEquals("first view must survive the second database closing", 7,
			first.instGet(INST_A).protoId());
	}
}

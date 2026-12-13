/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License. You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the specific language governing permissions and limitations under the License.
 */
package ghidra.program.database.data;

import static org.junit.Assert.*;

import java.io.IOException;

import org.junit.*;

import db.DBHandle;
import db.DBRecord;
import db.Field;
import db.LongField;
import db.RecordIterator;
import generic.test.AbstractGenericTest;

/**
 * LS-5b M1 oracles (contract §10.4):
 * <ul>
 * <li>Built-in seeding surface: rows created through
 * {@link BuiltinDBAdapterV0#createRecord} read back exactly, and the key
 * clamp ({@code tableKey<=100 → 100}) keeps every built-in id at kind
 * BUILT_IN with {@code tableKey>=100} (invariant 4 / DA159 proof).</li>
 * <li>Typedef fallback caliber (sheet design §8 item 1): both corpora carry
 * zero Typedefs rows under {@code -noanalysis}, so the digest-pair surface
 * cannot cover this table; this test instead builds typedef rows in an
 * in-memory handle and pins the V2 adapter surface field-by-field, plus the
 * empty-table read-back (zero-row == zero-row) the corpora do exercise.</li>
 * <li>Leaf dangling fallback (§10.4 invariant 2 / sheet design §8 item 5
 * lineage): a deleted leaf id (POINTER kind) resolves to null through
 * {@code getDataType(long)} on a live transient manager, never to a
 * fabricated placeholder — the surface the M2 codec must preserve.</li>
 * </ul>
 */
public class DataTypeLeafAdapterOracleTest extends AbstractGenericTest {

	private DBHandle handle;
	private long txId;

	@Before
	public void setUp() throws Exception {
		handle = new DBHandle();
		txId = handle.startTransaction();
	}

	@After
	public void tearDown() throws Exception {
		if (handle != null) {
			handle.endTransaction(txId, true);
			handle.close();
		}
	}

	/**
	 * Empty Built-in and Typedefs tables (the two-corpus {@code -noanalysis}
	 * state for Typedefs; the pre-seed state for Built-in) iterate zero rows
	 * and miss on point reads — the zero-row leg of the fallback caliber.
	 */
	@Test
	public void testEmptyTablesReadBackEmpty() throws Exception {
		BuiltinDBAdapterV0 builtin =
			new BuiltinDBAdapterV0(handle, "", true);
		assertNotNull(handle.getTable(BuiltinDBAdapterV0.BUILT_IN_TABLE_NAME));
		assertFalse("empty Built-in table must iterate zero rows",
			builtin.getRecords().hasNext());
		assertNull("point read on empty Built-in table must miss",
			builtin.getRecord(DataTypeManagerDB.createKey(DataTypeManagerDB.BUILT_IN, 100)));

		TypedefDBAdapterV2 typedefs = new TypedefDBAdapterV2(handle, "", true);
		assertNotNull(handle.getTable(TypedefDBAdapter.TYPEDEF_TABLE_NAME));
		assertFalse("empty Typedefs table must iterate zero rows",
			typedefs.getRecords().hasNext());
		assertNull("point read on empty Typedefs table must miss",
			typedefs.getRecord(DataTypeManagerDB.createKey(DataTypeManagerDB.TYPEDEF, 0)));
	}

	/**
	 * Built-in rows read back exactly, and the first key is clamped to
	 * tableKey 100 (never 0), so no built-in id can collide with DEFAULT=0
	 * (contract §10.4 invariant 4).
	 */
	@Test
	public void testBuiltinRowsRoundTripAndKeyClamp() throws Exception {
		BuiltinDBAdapterV0 builtin =
			new BuiltinDBAdapterV0(handle, "", true);

		DBRecord created = builtin.createRecord("byte",
			"ghidra.program.model.data.BuiltInDataType", 0L);
		long key = created.getKey();
		assertEquals("first built-in tableKey must clamp to 100",
			DataTypeManagerDB.createKey(DataTypeManagerDB.BUILT_IN, 100), key);
		assertEquals("built-in kind must decode as BUILT_IN",
			DataTypeManagerDB.BUILT_IN, key >> 56);

		DBRecord readBack = builtin.getRecord(key);
		assertNotNull(readBack);
		assertEquals("byte", readBack.getString(BuiltinDBAdapterV0.V0_BUILT_IN_NAME_COL));
		assertEquals("ghidra.program.model.data.BuiltInDataType",
			readBack.getString(BuiltinDBAdapterV0.V0_BUILT_IN_CLASSNAME_COL));
		assertEquals(0L,
			readBack.getLongValue(BuiltinDBAdapterV0.V0_BUILT_IN_CAT_COL));

		// Seeding more rows keeps keys strictly above the clamp and unique.
		DBRecord second = builtin.createRecord("ushort",
			"ghidra.program.model.data.BuiltInDataType", 0L);
		long secondKey = second.getKey();
		assertTrue("second built-in key must exceed the clamp",
			(secondKey & 0x00FFFFFFFFFFFFFFL) > 100);
		assertTrue("built-in keys must be unique", secondKey != key);
	}

	/**
	 * Typedef fallback construction: rows built in-memory through the V2
	 * adapter read back field-by-field exactly (all 8 columns), and the
	 * TYPEDEF-kind key decodes back to kind 5.
	 */
	@Test
	public void testTypedefFallbackRowsRoundTripExactly() throws Exception {
		TypedefDBAdapterV2 typedefs = new TypedefDBAdapterV2(handle, "", true);
		long baseTypeId = DataTypeManagerDB.createKey(DataTypeManagerDB.BUILT_IN, 100);
		long categoryId = 7L;
		long sourceArchiveId = 0L;
		long universalId = 424242L;
		long lastChange = 1_700_000_000_000L;

		DBRecord created = typedefs.createRecord(baseTypeId, "my_byte",
			(short) 3, categoryId, sourceArchiveId, universalId, lastChange);
		long key = created.getKey();
		assertEquals("typedef kind must decode as TYPEDEF",
			DataTypeManagerDB.TYPEDEF, key >> 56);

		DBRecord readBack = typedefs.getRecord(key);
		assertNotNull(readBack);
		assertEquals(baseTypeId,
			readBack.getLongValue(TypedefDBAdapterV2.V2_TYPEDEF_DT_ID_COL));
		assertEquals(3,
			readBack.getShortValue(TypedefDBAdapterV2.V2_TYPEDEF_FLAGS_COL));
		assertEquals("my_byte",
			readBack.getString(TypedefDBAdapterV2.V2_TYPEDEF_NAME_COL));
		assertEquals(categoryId,
			readBack.getLongValue(TypedefDBAdapterV2.V2_TYPEDEF_CAT_COL));
		assertEquals(sourceArchiveId,
			readBack.getLongValue(TypedefDBAdapterV2.V2_TYPEDEF_SOURCE_ARCHIVE_ID_COL));
		assertEquals(universalId,
			readBack.getLongValue(TypedefDBAdapterV2.V2_TYPEDEF_UNIVERSAL_DT_ID_COL));
		assertEquals(lastChange,
			readBack.getLongValue(TypedefDBAdapterV2.V2_TYPEDEF_SOURCE_SYNC_TIME_COL));
		assertEquals(lastChange,
			readBack.getLongValue(TypedefDBAdapterV2.V2_TYPEDEF_LAST_CHANGE_TIME_COL));

		// Category index and full iteration see exactly the one built row.
		Field[] inCategory = typedefs.getRecordIdsInCategory(categoryId);
		assertEquals(1, inCategory.length);
		assertEquals(key, ((LongField) inCategory[0]).getLongValue());

		int count = 0;
		RecordIterator it = typedefs.getRecords();
		while (it.hasNext()) {
			it.next();
			count++;
		}
		assertEquals(1, count);

		typedefs.removeRecord(key);
		assertNull("removed typedef row must miss on re-read",
			typedefs.getRecord(key));
	}

	/**
	 * Leaf dangling fallback: after a POINTER-kind datatype is deleted from
	 * a live transient manager, its id dangles and {@code getDataType}
	 * returns null (never a placeholder). Mirrors the LS-5a dangling oracle
	 * for the leaf kinds this slice owns.
	 */
	@Test
	public void testDeletedLeafIdDanglesToNull() {
		TransientDataTypeManager dataMgr = new TransientDataTypeManager("dummyLeafDangle");
		int tx = dataMgr.startTransaction("Test");
		try {
			ghidra.program.model.data.PointerDataType ptr =
				new ghidra.program.model.data.PointerDataType(dataMgr);
			ghidra.program.model.data.DataType resolved = dataMgr.resolve(ptr, null);
			assertNotNull("pointer must resolve in the transient manager", resolved);
			long id = dataMgr.getID(resolved);
			assertEquals("pointer id must decode as POINTER kind",
				DataTypeManagerDB.POINTER, id >> 56);

			assertTrue("removal of a fresh leaf datatype must succeed",
				dataMgr.remove(resolved));

			ghidra.program.model.data.DataType dangling = dataMgr.getDataType(id);
			assertNull("dangling leaf id must resolve to null", dangling);
		}
		finally {
			dataMgr.endTransaction(tx, false);
			dataMgr.close();
		}
	}
}

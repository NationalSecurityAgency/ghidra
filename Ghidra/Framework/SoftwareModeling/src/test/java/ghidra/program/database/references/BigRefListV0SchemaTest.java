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
package ghidra.program.database.references;

import static org.junit.Assert.*;

import java.io.IOException;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import db.DBRecord;
import generic.test.AbstractGenericTest;
import ghidra.program.database.ProgramDB;
import ghidra.program.database.map.AddressMap;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.CompilerSpec;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.SymbolUtilities;
import ghidra.program.util.DefaultLanguageService;

/** Regression tests for big reference-list record schema selection. */
public class BigRefListV0SchemaTest extends AbstractGenericTest {

	private ProgramDB program;
	private AddressMap map;
	private Address from;
	private Address to;
	private int transactionId = -1;

	@Before
	public void setUp() throws Exception {
		Language language = getLanguage("Toy:BE:64:default");
		CompilerSpec compilerSpec = language.getDefaultCompilerSpec();
		program = new ProgramDB("Test", language, compilerSpec, this);
		transactionId = program.startTransaction("test");
		map = program.getAddressMap();
		from = language.getAddressFactory().getDefaultAddressSpace().getAddress(0x1000);
		to = language.getAddressFactory().getDefaultAddressSpace().getAddress(0x2000);
	}

	private static Language getLanguage(String languageName) throws Exception {
		return DefaultLanguageService.getLanguageService().getLanguage(new LanguageID(languageName));
	}

	@After
	public void tearDown() throws Exception {
		if (transactionId >= 0) {
			program.endTransaction(transactionId, true);
		}
		if (program != null) {
			program.release(this);
		}
	}

	@Test
	public void testFromListUsesFromRefsSchema() throws IOException {
		CapturingAdapter adapter = new CapturingAdapter();
		BigRefListV0 list = BigRefListV0.createNew(from, adapter, map, program, true);

		list.addRefs(new Reference[0]);

		assertNotNull(adapter.record);
		assertTrue("FROM REFS record must match its two-column table schema",
			adapter.record.hasSameSchema(FromAdapter.FROM_REFS_SCHEMA));
		assertEquals(2, adapter.record.getColumnCount());

		list.addRef(from, to, RefType.FLOW, 0, -1, true, SourceType.USER_DEFINED, false, false, 0);

		assertEquals(1, adapter.record.getIntValue(FromAdapter.REF_COUNT_COL));
		assertNull(adapter.record.getBinaryData(FromAdapter.REF_DATA_COL));
	}

	@Test
	public void testToListUsesToRefsSchema() throws IOException {
		CapturingAdapter adapter = new CapturingAdapter();
		BigRefListV0 list = BigRefListV0.createNew(to, adapter, map, program, false);

		list.addRefs(new Reference[0]);

		assertNotNull(adapter.record);
		assertTrue("TO REFS record must match its three-column table schema",
			adapter.record.hasSameSchema(ToAdapter.TO_REFS_SCHEMA));
		assertEquals(3, adapter.record.getColumnCount());
		assertEquals("An empty TO list must initialize its reference level to -1", (byte) -1,
			adapter.record.getByteValue(ToAdapter.REF_LEVEL_COL));

		list.addRef(from, to, RefType.FLOW, 0, -1, true, SourceType.USER_DEFINED, false, false, 0);

		assertEquals(1, adapter.record.getIntValue(ToAdapter.REF_COUNT_COL));
		assertNull(adapter.record.getBinaryData(ToAdapter.REF_DATA_COL));
		assertEquals(SymbolUtilities.LAB_LEVEL,
			adapter.record.getByteValue(ToAdapter.REF_LEVEL_COL));
	}

	private static class CapturingAdapter implements RecordAdapter {
		DBRecord record;

		@Override
		public DBRecord createRecord(long key, int numRefs, byte refLevel, byte[] refData) {
			throw new UnsupportedOperationException();
		}

		@Override
		public DBRecord getRecord(long key) {
			return null;
		}

		@Override
		public void putRecord(DBRecord record) {
			this.record = record;
		}

		@Override
		public void removeRecord(long key) {
			throw new UnsupportedOperationException();
		}
	}
}

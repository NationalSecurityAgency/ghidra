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
package ghidra.program.database.data;

import static org.junit.Assert.*;

import org.junit.*;

import generic.test.AbstractGenericTest;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.Structure;
import ghidra.program.model.data.StructureDataType;

/**
 * LS-5a M1 oracle: dangling datatype ids (DA159 item 5) resolve to null
 * through the stock Java read path today — the read-only projection must
 * preserve this exactly when it lands.
 * <p>
 * {@code getDataType(long)} routes every id outside the negative sentinels and
 * the built-in range through the {@code DbCache} factory
 * ({@code DtFactory#createObject}), which reads the four long-key adapters and
 * returns null when the row is absent from all of them. A dangling id therefore
 * yields null today; this test pins that null on a live transient manager.
 */
public class DataTypeDanglingIdTest extends AbstractGenericTest {

	private TransientDataTypeManager dataMgr;
	private int txId;

	@Before
	public void setUp() throws Exception {
		dataMgr = new TransientDataTypeManager("dummyDangling");
		txId = dataMgr.startTransaction("Test");
	}

	@After
	public void tearDown() {
		dataMgr.endTransaction(txId, false);
		dataMgr.close();
	}

	/**
	 * A never-allocated id (well above the built-in range) resolves to null,
	 * not to a fabricated placeholder. This is the dangling-id fallback the
	 * read-only projection must keep (including its cache side effects).
	 */
	@Test
	public void testNeverAllocatedIdResolvesToNull() {
		DataType dangling = dataMgr.getDataType(9_999_999L);
		assertNull("dangling id must resolve to null", dangling);
	}

	/**
	 * After a datatype is deleted, the same id dangles and resolves to null;
	 * the manager must not hand back the deleted instance.
	 */
	@Test
	public void testDeletedIdDanglesToNull() {
		Structure s = new StructureDataType(new CategoryPath("/Dangle"), "Ephemeral", 0, dataMgr);
		DataType resolved = dataMgr.resolve(s, null);
		assertNotNull(resolved);
		long id = dataMgr.getID(resolved);
		assertTrue("allocated id must be positive", id > 0);

		boolean removed = dataMgr.remove(resolved);
		assertTrue("removal of a fresh datatype must succeed", removed);

		DataType after = dataMgr.getDataType(id);
		assertNull("deleted id must dangle to null", after);
		assertFalse("manager must not return the deleted instance", resolved == after);
	}
}

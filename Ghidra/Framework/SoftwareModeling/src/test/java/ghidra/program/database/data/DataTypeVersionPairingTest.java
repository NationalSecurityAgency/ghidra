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

import java.io.IOException;

import org.junit.*;

import db.DBHandle;
import generic.test.AbstractGenericTest;
import ghidra.program.database.DBStringMapAdapter;

/**
 * LS-5a M1 oracle: the two DTM version keys ("DB Version", "GHIDRA Version")
 * round-trip through the existing named map table ({@code DataTypeManager})
 * byte-identically (contract §10.3 invariant 5 / evidence caliber 2).
 * <p>
 * The pending-key read path {@link DBStringMapAdapter#get} is the Java-side
 * reading surface the read-only projection must preserve; this test pins that
 * surface with a pure in-memory handle before any native binding exists.
 */
public class DataTypeVersionPairingTest extends AbstractGenericTest {

	private DBHandle handle;
	private DBStringMapAdapter dataMap;
	private long txId;

	@Before
	public void setUp() throws Exception {
		handle = new DBHandle();
		txId = handle.startTransaction();
		dataMap = new DBStringMapAdapter(handle, "DataTypeManager", true);
		assertNotNull("map table must exist after create", handle.getTable("DataTypeManager"));
	}

	@After
	public void tearDown() throws Exception {
		if (handle != null) {
			handle.endTransaction(txId, true);
			handle.close();
		}
	}

	/**
	 * The two version keys written by {@code updateManagerAndAppVersion}
	 * read back exactly, and an unparsed/absent key keeps its default.
	 */
	@Test
	public void testVersionKeysRoundTripExactly() throws IOException {
		dataMap.put("DB Version", "3");
		dataMap.put("GHIDRA Version", "12.1.2");

		assertEquals("3", dataMap.get("DB Version"));
		assertEquals(3, dataMap.getInt("DB Version", 1));
		assertEquals("12.1.2", dataMap.get("GHIDRA Version"));

		dataMap.put("DB Version", "4");
		assertEquals("4", dataMap.get("DB Version"));
		assertEquals(4, dataMap.getInt("DB Version", 1));
	}

	@Test
	public void testVersionKeyDefaultsAndMissing() throws IOException {
		assertNull(dataMap.get("DB Version"));
		assertEquals(1, dataMap.getInt("DB Version", 1));
		assertNull(dataMap.get("GHIDRA Version"));

		// Non-numeric stored value falls back to the default (parse error ignored).
		dataMap.put("DB Version", "not-a-version");
		assertEquals("not-a-version", dataMap.get("DB Version"));
		assertEquals(1, dataMap.getInt("DB Version", 1));
	}
}

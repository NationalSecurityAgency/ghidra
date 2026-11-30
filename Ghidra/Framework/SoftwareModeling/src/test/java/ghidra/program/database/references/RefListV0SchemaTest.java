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

import java.lang.reflect.Proxy;
import java.io.IOException;

import org.junit.Test;

import db.DBRecord;
import ghidra.program.database.map.AddressMap;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.address.GenericAddressSpace;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;

/** Regression tests for reference-list record schema selection. */
public class RefListV0SchemaTest {

	@Test
	public void testFromListUsesFromRefsSchema() throws IOException {
		CapturingAdapter adapter = new CapturingAdapter();
		Fixture fixture = new Fixture();
		RefListV0 list = RefListV0.createNew(fixture.from, adapter, fixture.map, null, true);

		list.addRef(fixture.from, fixture.to, RefType.FLOW, 0, -1, true, SourceType.USER_DEFINED,
			false, false, 0);

		assertNotNull(adapter.record);
		assertTrue("FROM REFS record must match its two-column table schema",
			adapter.record.hasSameSchema(FromAdapter.FROM_REFS_SCHEMA));
		assertEquals(2, adapter.record.getColumnCount());
	}

	@Test
	public void testToListUsesToRefsSchema() throws IOException {
		CapturingAdapter adapter = new CapturingAdapter();
		Fixture fixture = new Fixture();
		RefListV0 list = RefListV0.createNew(fixture.to, adapter, fixture.map, null, false);

		list.addRef(fixture.from, fixture.to, RefType.FLOW, 0, -1, true, SourceType.USER_DEFINED,
			false, false, 0);

		assertNotNull(adapter.record);
		assertTrue("TO REFS record must match its three-column table schema",
			adapter.record.hasSameSchema(ToAdapter.TO_REFS_SCHEMA));
		assertEquals(3, adapter.record.getColumnCount());
	}

	private static class Fixture {
		final AddressSpace space = new GenericAddressSpace("ram", 32, AddressSpace.TYPE_RAM, 0);
		final Address from = space.getAddress(0x1000);
		final Address to = space.getAddress(0x2000);
		final AddressMap map = (AddressMap) Proxy.newProxyInstance(AddressMap.class.getClassLoader(),
			new Class<?>[] { AddressMap.class }, (proxy, method, args) -> {
				if ("getKey".equals(method.getName())) return 1L;
				if ("decodeAddress".equals(method.getName())) return from;
				throw new UnsupportedOperationException(method.getName());
			});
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

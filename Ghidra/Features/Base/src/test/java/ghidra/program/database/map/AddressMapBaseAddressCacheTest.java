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
package ghidra.program.database.map;

import static org.junit.Assert.*;

import java.io.IOException;
import java.lang.reflect.Method;

import org.junit.*;

import db.*;
import db.buffers.BufferMgr;
import generic.test.AbstractGenericTest;
import ghidra.program.model.address.*;

/**
 * LS-4 M1 criterion 4: the {@code getBaseAddresses(forceRead=false)} cache semantics must
 * survive the move of the address-map row reads into the kernel.
 * <p>
 * {@link AddressMapDBAdapterV1#getBaseAddresses(boolean)} re-reads only when
 * {@code forceRead || table.getRecordCount() != addresses.length}. That predicate leans on
 * two facts about the table layer, and those two facts are exactly what this test pins:
 * <ul>
 * <li>{@code getRecordCount()} reflects a write at once (no reopen, no flush),</li>
 * <li>the cached array is kept when the count did not change, so an in-place edit of a
 * record is not picked up without {@code forceRead}.</li>
 * </ul>
 * The adapter is the production code path (it is what {@link AddressMapDB} constructs and
 * calls); the test does not re-implement the predicate. The address space is 64-bit because
 * the adapter shifts the segment number by {@link AddressMapDB#ADDR_OFFSET_SIZE}.
 * <p>
 * Run it with the native kernel available to exercise the native table layer, e.g.
 * {@code gradlew :Base:test --tests "*AddressMapBaseAddressCacheTest" -I docs/programdb/tools/native-mem.init.gradle}.
 * Without the kernel the same assertions run against the Java table layer, which is the
 * behaviour being preserved - but {@link #nativeTableLayerIsLive()} skips instead of
 * pretending, so a "green" run never implies "verified on the kernel".
 */
public class AddressMapBaseAddressCacheTest extends AbstractGenericTest {

	private static final int BUFFER_SIZE = 4096;
	private static final int CACHE_SIZE = 4 * 1024 * 1024;

	private static final String DEVICE_NAME = "ram";

	private DBHandle handle;
	private long transactionId;
	private Table table;
	private Schema schema;
	private AddressSpace space;
	private AddressMapDBAdapter adapter;

	@Before
	public void setUp() throws Exception {
		handle = new DBHandle(BUFFER_SIZE, CACHE_SIZE);
		transactionId = handle.startTransaction();
		AddressSpace[] spaces =
			new AddressSpace[] { new GenericAddressSpace(DEVICE_NAME, 64, AddressSpace.TYPE_RAM, 0) };
		AddressFactory factory = new DefaultAddressFactory(spaces);
		space = factory.getDefaultAddressSpace();

		adapter = new AddressMapDBAdapterV1(handle, factory, true);
		table = handle.getTable(AddressMapDBAdapter.TABLE_NAME);
		assertNotNull("the address map table must exist after creation", table);
		schema = table.getSchema();
	}

	@After
	public void tearDown() throws IOException {
		if (handle != null) {
			if (handle.isTransactionActive()) {
				handle.endTransaction(transactionId, true);
			}
			handle.close();
		}
	}

	@Test
	public void aChangedRecordCountForcesAReRead() throws Exception {
		// Nothing cached yet, and the table is empty: the count and the cache agree.
		assertEquals("a fresh adapter caches an empty array", 0,
			adapter.getBaseAddresses(false).length);
		assertEquals(0, table.getRecordCount());

		putEntry(0, 0);
		assertEquals("the table layer must report the new row at once", 1, table.getRecordCount());

		Address[] addresses = adapter.getBaseAddresses(false);
		assertEquals("count moved from 0 to 1, so the cache had to be re-read", 1, addresses.length);
		assertEquals("row 0 is the base of segment 0", space.getAddressInThisSpaceOnly(0),
			addresses[0]);

		putEntry(1, 4);
		assertEquals(2, table.getRecordCount());
		addresses = adapter.getBaseAddresses(false);
		assertEquals("count moved from 1 to 2", 2, addresses.length);
		assertEquals(space.getAddressInThisSpaceOnly(4L << AddressMapDB.ADDR_OFFSET_SIZE),
			addresses[1]);
	}

	@Test
	public void anInPlaceEditIsNotPickedUpWithoutForceRead() throws Exception {
		putEntry(0, 0);
		Address[] first = adapter.getBaseAddresses(false);
		assertEquals(1, first.length);
		assertEquals(space.getAddressInThisSpaceOnly(0), first[0]);

		// Same record count, different payload: the documented behaviour is to keep the cache.
		putEntry(0, 7);
		assertEquals("an in-place edit must not change the record count", 1, table.getRecordCount());

		Address[] cached = adapter.getBaseAddresses(false);
		assertEquals("same count, so the cached array is returned", 1, cached.length);
		assertEquals("the cache must still hold the old base", space.getAddressInThisSpaceOnly(0),
			cached[0]);

		Address[] forced = adapter.getBaseAddresses(true);
		assertEquals(1, forced.length);
		assertEquals("forceRead must pick up the edit",
			space.getAddressInThisSpaceOnly(7L << AddressMapDB.ADDR_OFFSET_SIZE), forced[0]);
	}

	@Test
	public void aDeletionShrinksTheCache() throws Exception {
		putEntry(0, 0);
		putEntry(1, 1);
		assertEquals(2, adapter.getBaseAddresses(false).length);

		table.deleteRecord(1);
		assertEquals("the count must drop at once", 1, table.getRecordCount());
		assertEquals("count moved from 2 to 1, so the cache is re-read", 1,
			adapter.getBaseAddresses(false).length);
	}

	/**
	 * Guard against silently testing the Java fallback and calling it a kernel result: both
	 * the buffer manager and the table backend must be native in a run that claims to cover
	 * the kernel.
	 */
	@Test
	public void nativeTableLayerIsLive() throws Exception {
		Assume.assumeTrue("native buffer manager is not active - run with -I native-mem.init.gradle",
			nativeHandle() != 0);
		assertNotEquals("the address map table must be served by the native table layer", 0,
			nativeProjectionHandle());
	}

	private long nativeHandle() {
		BufferMgr mgr = (BufferMgr) getInstanceField("bufferMgr", handle);
		return mgr.getNativeHandle();
	}

	/** {@code Table.nativeProjectionHandle()} - the kernel table handle, 0 for the Java backend. */
	private long nativeProjectionHandle() throws Exception {
		Method method = Table.class.getDeclaredMethod("nativeProjectionHandle");
		method.setAccessible(true);
		return (Long) method.invoke(table);
	}

	private void putEntry(long key, long segment) throws IOException {
		DBRecord rec = schema.createRecord(key);
		rec.setString(0, DEVICE_NAME);
		rec.setIntValue(1, (int) segment);
		rec.setBooleanValue(2, false);
		table.putRecord(rec);
	}
}

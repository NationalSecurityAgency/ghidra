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
package ghidra.program.database;

import static org.junit.Assert.*;

import java.util.ArrayList;
import java.util.List;

import org.junit.*;

import db.*;
import ghidra.program.model.address.KeyRange;
import ghidra.util.Lock;

/**
 * Unit tests for {@link DbCache} identity, invalidation, deletion and the hard cache
 * limit. The 1000 entry limit is the value the product uses for the code unit cache.
 */
public class DbCacheTest {

	private static final int PRODUCT_HARD_CACHE_SIZE = 1000;

	private static final Schema SCHEMA = new Schema(0, "Key",
		new Field[] { LongField.INSTANCE }, new String[] { "Value" });

	private Lock lock;
	private TestFactory factory;
	private DbCache<TestObject> cache;

	@Before
	public void setUp() {
		lock = new Lock("DbCacheTest");
		factory = new TestFactory();
		cache = new DbCache<>(factory, lock, PRODUCT_HARD_CACHE_SIZE);
	}

	@Test
	public void testSameKeyReturnsSameInstance() {
		TestObject first = cache.getCachedInstance(1L);
		TestObject second = cache.getCachedInstance(1L);

		assertNotNull(first);
		assertSame(first, second);
		assertEquals("the factory must only run once per key", 1, factory.keyInstances);
		assertEquals(1, cache.size());
	}

	@Test
	public void testSameKeyFromRecordReturnsSameInstance() {
		DBRecord record = SCHEMA.createRecord(2L);
		TestObject first = cache.getCachedInstance(record);
		TestObject second = cache.getCachedInstance(record);
		TestObject byKey = cache.getCachedInstance(2L);

		assertSame(first, second);
		assertSame("record and key lookups must share one instance", first, byKey);
		assertEquals(1, factory.recordInstances);
		assertEquals(0, factory.keyInstances);
	}

	@Test
	public void testNullRecordReturnsNull() {
		assertNull(cache.getCachedInstance((DBRecord) null));
		assertEquals(0, cache.size());
		assertEquals(0, factory.recordInstances);
	}

	@Test
	public void testGetIfValidAndGetRaw() {
		TestObject cached = cache.getCachedInstance(3L);

		assertSame(cached, cache.getIfValid(3L));
		assertSame(cached, cache.getRaw(3L));

		cache.invalidate();

		assertNull("an invalidated object is not returned by getIfValid", cache.getIfValid(3L));
		assertSame("the weak entry is still present", cached, cache.getRaw(3L));

		TestObject refreshed = cache.getCachedInstance(3L);
		assertSame("a refreshable object is revived, not replaced", cached, refreshed);
		assertEquals(1, cached.refreshCalls);
		assertTrue(cached.isValid());
		assertEquals(1, factory.keyInstances);
	}

	@Test
	public void testInvalidateIncrementsModificationCount() {
		assertEquals(0, cache.getModificationCount());
		cache.invalidate();
		assertEquals(1, cache.getModificationCount());
		cache.invalidate();
		assertEquals(2, cache.getModificationCount());
	}

	@Test
	public void testInvalidateDropsObjectThatCannotRefresh() {
		TestObject cached = cache.getCachedInstance(4L);
		cached.refreshable = false;

		cache.invalidate();
		TestObject replacement = cache.getCachedInstance(4L);

		assertNotSame(cached, replacement);
		assertTrue("the stale object must be marked deleted", cached.isDeleted(lock));
		assertEquals(1, cached.refreshCalls);
		assertEquals(2, factory.keyInstances);
		assertEquals(1, cache.size());
	}

	@Test
	public void testDeleteKeyRemovesAndMarksDeleted() {
		TestObject cached = cache.getCachedInstance(5L);
		cache.delete(5L);

		assertNull(cache.getIfValid(5L));
		assertNull(cache.getRaw(5L));
		assertTrue(cached.isDeleted(lock));
		assertEquals(0, cache.size());

		TestObject replacement = cache.getCachedInstance(5L);
		assertNotSame(cached, replacement);
		assertEquals(2, factory.keyInstances);
	}

	@Test
	public void testDeleteUnknownKeyIsNoOp() {
		TestObject cached = cache.getCachedInstance(6L);
		cache.delete(99L);

		assertSame(cached, cache.getIfValid(6L));
		assertEquals(1, cache.size());
	}

	@Test
	public void testDeleteKeyRangesSmallPath() {
		List<TestObject> objects = new ArrayList<>();
		for (long key = 1; key <= 5; key++) {
			objects.add(cache.getCachedInstance(key));
		}

		cache.delete(List.of(new KeyRange(2, 3)));

		assertEquals(3, cache.size());
		assertTrue(objects.get(1).isDeleted(lock));
		assertTrue(objects.get(2).isDeleted(lock));
		assertFalse(objects.get(0).isDeleted(lock));
		assertFalse(objects.get(3).isDeleted(lock));
		assertFalse(objects.get(4).isDeleted(lock));
		assertNull(cache.getRaw(2L));
		assertNull(cache.getRaw(3L));
		assertNotNull(cache.getRaw(1L));
	}

	@Test
	public void testDeleteKeyRangesLargePath() {
		// the range is much larger than the cache, which selects the predicate path
		List<TestObject> objects = new ArrayList<>();
		for (long key = 1; key <= 3; key++) {
			objects.add(cache.getCachedInstance(key));
		}

		cache.delete(List.of(new KeyRange(2, 5000)));

		assertEquals(1, cache.size());
		assertTrue(objects.get(1).isDeleted(lock));
		assertTrue(objects.get(2).isDeleted(lock));
		assertFalse(objects.get(0).isDeleted(lock));
	}

	@Test
	public void testKeyChangedReKeysAndInvalidates() {
		TestObject cached = cache.getCachedInstance(7L);

		cache.keyChanged(7L, 8L);

		assertNull(cache.getRaw(7L));
		assertSame(cached, cache.getRaw(8L));
		assertFalse("the re-keyed object is stale", cached.isValid());
		assertNull(cache.getIfValid(8L));

		TestObject revived = cache.getCachedInstance(8L);
		assertSame(cached, revived);
		assertTrue(revived.isValid());
		assertEquals(1, factory.keyInstances);
	}

	@Test
	public void testHardCacheLimitKeepsLiveEntries() {
		List<TestObject> objects = new ArrayList<>();
		for (long key = 1; key <= PRODUCT_HARD_CACHE_SIZE + 1; key++) {
			objects.add(cache.getCachedInstance(key));
		}

		// weakening entries are only dropped by the garbage collector: with the objects still
		// strongly reachable the cache keeps all of them, no eager eviction happens
		assertEquals(PRODUCT_HARD_CACHE_SIZE + 1, cache.size());
		for (int i = 0; i < objects.size(); i++) {
			long key = i + 1;
			assertSame(objects.get(i), cache.getIfValid(key));
		}
		assertEquals(objects.size(), cache.getCachedObjects().size());
		assertEquals(objects.size(), factory.keyInstances);
	}

	@Test
	@SuppressWarnings("unchecked")
	public void testDummyCacheIsEmpty() {
		DbCache<TestObject> dummy = (DbCache<TestObject>) DbCache.DUMMY;

		assertEquals(0, dummy.size());
		assertEquals(0, dummy.getModificationCount());
		assertNull(dummy.getCachedInstance(1L));
		assertNull(dummy.getIfValid(1L));
		assertNull(dummy.getCachedInstance(SCHEMA.createRecord(1L)));
		assertTrue(dummy.getCachedObjects().isEmpty());

		TestObject object = new TestObject(1L);
		assertSame(object, dummy.add(object));
		dummy.delete(1L);
		dummy.delete(List.of(new KeyRange(1, 10)));
		dummy.keyChanged(1L, 2L);
		assertEquals(0, dummy.size());
	}

	private static class TestObject extends DbObject {

		private int refreshCalls;
		private boolean refreshable = true;

		TestObject(long key) {
			super(key);
		}

		@Override
		protected boolean refresh(DBRecord record) {
			refreshCalls++;
			return refreshable;
		}
	}

	private static class TestFactory implements DbFactory<TestObject> {

		private int keyInstances;
		private int recordInstances;

		@Override
		public TestObject instantiate(long key) {
			keyInstances++;
			return new TestObject(key);
		}

		@Override
		public TestObject instantiate(DBRecord record) {
			recordInstances++;
			return new TestObject(record.getKey());
		}
	}
}

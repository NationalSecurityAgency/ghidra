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

import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import org.junit.After;
import org.junit.Assume;
import org.junit.Before;
import org.junit.Test;

import db.buffers.BufferMgr;
import generic.test.AbstractGenericTest;
import ghidra.util.exception.ClosedException;

/**
 * Tests for the {@link NativeTableStorage} FFM facade over the {@code gn_table_*}
 * ABI (design §5.1, §7, §9.3).
 * <p>
 * The native side is the test-only engine selected by the cargo feature
 * {@code test-table-engine}; a production DLL answers
 * {@code GN_E_ILLEGAL_STATE} ("native table engine not linked") from every
 * export, so these tests are gated on a native {@link BufferMgr} actually being
 * available. Run them with
 * {@code -I docs/programdb/tools/native-table.init.gradle}; without that gate the
 * tests are skipped because {@link BufferMgr#getNativeHandle()} is {@code 0}.
 * <p>
 * The test engine validates (but does not otherwise use) the buffer-manager
 * handle passed to {@code gn_table_open}, so the fixture opens a real native
 * {@link BufferMgr} and hands its handle to
 * {@link NativeTableStorage#openWithHandleForTest(long, int, Schema)}.
 */
public class NativeTableStorageTest extends AbstractGenericTest {

	private static final String BUFFERMGR_SWITCH = "ghidra.db.nativeBufferMgr.enabled";
	private static final String MANAGED_SWITCH = "ghidra.db.nativeManaged.enabled";
	private static final String TABLE_SWITCH = "ghidra.db.nativeTable.enabled";
	/** Task 14d (F1) rollback switch; read once per iterator. */
	private static final String INPLACE_REVERSE_SWITCH = "ghidra.db.nativeCursor.inplaceReverse";
	/** Task 14d-2 key-range probe switch; read per call. */
	private static final String RANGE_PROBE_SWITCH = "ghidra.db.nativeCursor.rangeProbe";
	/** DA61 anchored-open switch; read once per iterator. */
	private static final String ANCHORED_OPEN_SWITCH = "ghidra.db.nativeCursor.anchoredOpen";
	/** L1′ session switch; read once per table open. */
	private static final String SESSION_SWITCH = "ghidra.db.nativeSession.enabled";
	/** L1′ step-2 record-view switch; read per positioned read. */
	private static final String RECORD_VIEW_SWITCH = "ghidra.db.nativeRecordView.enabled";

	private static final Schema SCHEMA = new Schema(0, LongField.INSTANCE, "Key",
		new Field[] { IntField.INSTANCE, StringField.INSTANCE, BinaryField.INSTANCE },
		new String[] { "id", "name", "data" }, null);

	private String oldBufferMgrSwitch;
	private String oldManagedSwitch;
	private String oldTableSwitch;
	private String oldInPlaceReverse;
	private String oldRangeProbe;
	private String oldAnchoredOpen;
	private String oldSession;
	private String oldRecordView;

	@Before
	public void setUp() {
		oldBufferMgrSwitch = System.getProperty(BUFFERMGR_SWITCH);
		oldManagedSwitch = System.getProperty(MANAGED_SWITCH);
		oldTableSwitch = System.getProperty(TABLE_SWITCH);
		oldInPlaceReverse = System.getProperty(INPLACE_REVERSE_SWITCH);
		oldRangeProbe = System.getProperty(RANGE_PROBE_SWITCH);
		oldAnchoredOpen = System.getProperty(ANCHORED_OPEN_SWITCH);
		oldSession = System.getProperty(SESSION_SWITCH);
		oldRecordView = System.getProperty(RECORD_VIEW_SWITCH);
	}

	@After
	public void tearDown() {
		restore(BUFFERMGR_SWITCH, oldBufferMgrSwitch);
		restore(MANAGED_SWITCH, oldManagedSwitch);
		restore(TABLE_SWITCH, oldTableSwitch);
		restore(INPLACE_REVERSE_SWITCH, oldInPlaceReverse);
		restore(RANGE_PROBE_SWITCH, oldRangeProbe);
		restore(ANCHORED_OPEN_SWITCH, oldAnchoredOpen);
		restore(SESSION_SWITCH, oldSession);
		restore(RECORD_VIEW_SWITCH, oldRecordView);
	}

	/* ==================== LS-1 T2: kernel mutation count ==================== */

	/**
	 * The kernel's mutation count has to move on a kernel write and hold still on
	 * a read: it is the only signal a Java page cache has for a write it never saw
	 * through {@link db.Table#modCount}. Delete moves it too, so the cache can not
	 * be re-anchored on a page whose rows a delete has just dropped.
	 */
	@Test
	public void kernelModCountMovesOnWritesAndHoldsOnReads() throws IOException {
		BufferMgr bmgr = nativeBufferMgr();
		try (NativeTableStorage storage =
			NativeTableStorage.openWithHandleForTest(bmgr.getNativeHandle(), -1, SCHEMA)) {

			assertEquals("a fresh table has seen no kernel write", 0, storage.kernelModCount());

			DBRecord record = SCHEMA.createRecord(7);
			record.setIntValue(0, 1);
			record.setString(1, "one");
			record.setBinaryData(2, new byte[] { 4, 5, 6 });
			storage.put(record);
			long afterPut = storage.kernelModCount();
			assertTrue("a kernel put must move the kernel count", afterPut > 0);

			assertNotNull(storage.get(7));
			assertTrue(storage.has(7));
			assertEquals("reads must not move the count", afterPut, storage.kernelModCount());

			storage.delete(7);
			assertTrue("a kernel delete must move the kernel count too",
				storage.kernelModCount() > afterPut);
		}
	}
	/* ==================== CRUD through the FFM facade ==================== */

	@Test
	public void testCrudRoundtripThroughFfm() throws IOException {
		BufferMgr bmgr = nativeBufferMgr();
		try (NativeTableStorage storage =
			NativeTableStorage.openWithHandleForTest(bmgr.getNativeHandle(), -1, SCHEMA)) {

			assertEquals("NATIVE", storage.impl());
			assertEquals(0, storage.nativeCalls());

			assertFalse("empty table has no key 42", storage.has(42));
			assertNull("missing record decodes to null", storage.get(42));

			DBRecord record = SCHEMA.createRecord(42);
			record.setIntValue(0, 7);
			record.setString(1, "alpha");
			record.setBinaryData(2, new byte[] { 1, 2, 3 });

			TableStorage.PutResult put = storage.put(record);
			assertTrue("first put inserts", put.inserted);
			assertTrue("put reports the new root buffer id", put.rootBufferId >= -1);
			assertTrue("put issues at least one downcall", storage.nativeCalls() > 0);

			assertTrue(storage.has(42));
			DBRecord fetched = storage.get(42);
			assertNotNull(fetched);
			assertEquals(42, fetched.getKey());
			assertEquals(7, fetched.getIntValue(0));
			assertEquals("alpha", fetched.getString(1));
			assertArrayEquals(new byte[] { 1, 2, 3 }, fetched.getBinaryData(2));
			assertFalse("decoded record is not dirty", fetched.isDirty());

			record.setIntValue(0, 8);
			TableStorage.PutResult again = storage.put(record);
			assertFalse("overwriting an existing key is not an insert", again.inserted);
			assertEquals(8, storage.get(42).getIntValue(0));

			TableStorage.DeleteResult deleted = storage.delete(42);
			assertTrue(deleted.deleted);
			assertTrue("delete reports a root buffer id", deleted.rootBufferId >= -1);

			assertFalse(storage.has(42));
			assertNull(storage.get(42));
			assertFalse("deleting a missing key reports false", storage.delete(42).deleted);
		}
		finally {
			bmgr.dispose();
		}
	}

	/**
	 * L1′ step 2: with the session and record-view switches on, a positioned
	 * read takes the view path first. The flat test engine has no page images, so
	 * the native side answers {@code GN_E_ILLEGAL_STATE} and every query must
	 * still produce exactly the window-read result. This proves the dispatch and
	 * the fallback; the zero-copy itself is covered by the Rust engine tests
	 * against a real page store.
	 */
	@Test
	public void testRecordViewFallsBackToWindowReadWithoutPageImages() throws IOException {
		BufferMgr bmgr = nativeBufferMgr();
		System.setProperty(SESSION_SWITCH, "true");
		long[][] queries = { { 0, 1, 1 }, { 10, 1, 1 }, { 11, 1, 1 }, { 30, 0, 1 },
			{ 31, 1, 1 }, { 999, 1, 1 }, { 1000, 1, 1 }, { 1001, 1, 1 }, { 1000, 1, 0 },
			{ 30, 0, 0 }, { 29, 1, 0 }, { 10, 1, 0 }, { 9, 1, 0 }, { 0, 1, 0 } };
		DBRecord[] baseline = new DBRecord[queries.length];
		int root = -1;
		try (NativeTableStorage storage =
			NativeTableStorage.openWithHandleForTest(bmgr.getNativeHandle(), -1, SCHEMA)) {
			long[] keys = { 10, 20, 30, 50, 90, 1000 };
			for (long key : keys) {
				root = storage.put(record(key)).rootBufferId;
			}
			for (int i = 0; i < queries.length; i++) {
				baseline[i] = storage.getRecordAt(queries[i][0], queries[i][1] != 0,
					queries[i][2] != 0);
			}
		}
		System.setProperty(RECORD_VIEW_SWITCH, "true");
		try (NativeTableStorage view =
			NativeTableStorage.openWithHandleForTest(bmgr.getNativeHandle(), root, SCHEMA)) {
			for (int i = 0; i < queries.length; i++) {
				DBRecord actual = view.getRecordAt(queries[i][0], queries[i][1] != 0,
					queries[i][2] != 0);
				assertEquals("query " + Arrays.toString(queries[i]),
					baseline[i] == null ? -1 : baseline[i].getKey(),
					actual == null ? -1 : actual.getKey());
			}
		}
		finally {
			System.clearProperty(RECORD_VIEW_SWITCH);
			bmgr.dispose();
		}
	}
	/**
	 * Task 14d-2: the key-range probe must agree with a full iterator scan for
	 * every boundary query, both when the range is empty and when it holds
	 * records. This is the record-by-record parity check for the primitive that
	 * replaces "open a cursor just to discover the range is empty".
	 */
	@Test
	public void testKeyRangeProbeMatchesIteratorScan() throws IOException {
		BufferMgr bmgr = nativeBufferMgr();
		try (NativeTableStorage storage =
			NativeTableStorage.openWithHandleForTest(bmgr.getNativeHandle(), -1, SCHEMA)) {
			long[] keys = { 10, 20, 30, 50, 90, 1000 };
			for (long key : keys) {
				storage.put(SCHEMA.createRecord(key));
			}

			System.setProperty(RANGE_PROBE_SWITCH, "true");
			try {
				assertTrue("probe switch reports support", storage.supportsKeyRangeProbe());
				long[][] ranges = { { 0, 9 }, { 0, 10 }, { 10, 10 }, { 11, 29 }, { 21, 50 },
					{ 51, 89 }, { 90, 90 }, { 91, 999 }, { 1000, 2000 }, { 1001, 2000 },
					{ 1000, 0 } };
				for (long[] range : ranges) {
					assertEquals("first in " + range[0] + ".." + range[1],
						firstByScan(storage, range[0], range[1]),
						storage.firstKeyInRange(range[0], range[1]));
					assertEquals("last in " + range[0] + ".." + range[1],
						lastByScan(storage, range[0], range[1]),
						storage.lastKeyInRange(range[0], range[1]));
				}
			}
			finally {
				System.setProperty(RANGE_PROBE_SWITCH, "false");
			}
		}
		finally {
			bmgr.dispose();
		}
	}

	private static Long firstByScan(NativeTableStorage storage, long minKey, long maxKey)
			throws IOException {
		if (minKey > maxKey) {
			return null;
		}
		RecordIterator iterator = storage.iterator(minKey, maxKey, minKey, true, true);
		try {
			return iterator.hasNext() ? iterator.next().getKey() : null;
		}
		finally {
			storage.closeIterator(iterator);
		}
	}

	private static Long lastByScan(NativeTableStorage storage, long minKey, long maxKey)
			throws IOException {
		if (minKey > maxKey) {
			return null;
		}
		RecordIterator iterator = storage.iterator(minKey, maxKey, maxKey, true, false);
		try {
			return iterator.hasPrevious() ? iterator.previous().getKey() : null;
		}
		finally {
			storage.closeIterator(iterator);
		}
	}

	/**
	 * DA61: with the anchored open switched on, every forward, reverse, mixed and
	 * exclusive-anchor sequence must produce exactly the same key sequence as the
	 * HEAD direction-trimmed open.
	 */
	@Test
	public void testAnchoredOpenMatchesDirectionalIteration() throws IOException {
		BufferMgr bmgr = nativeBufferMgr();
		try (NativeTableStorage storage =
			NativeTableStorage.openWithHandleForTest(bmgr.getNativeHandle(), -1, SCHEMA)) {
			long[] keys = { 10, 20, 30, 50, 90, 1000 };
			for (long key : keys) {
				storage.put(SCHEMA.createRecord(key));
			}

			List<List<Long>> baseline = new ArrayList<>();
			baseline.add(forwardKeys(storage, 0, 2000, 0, true));
			baseline.add(forwardKeys(storage, 0, 2000, 50, true));
			baseline.add(forwardKeys(storage, 0, 2000, 50, false));
			baseline.add(forwardKeys(storage, 25, 95, 25, true));
			baseline.add(reverseKeys(storage, 0, 2000, 2000, true));
			baseline.add(reverseKeys(storage, 0, 2000, 50, true));
			baseline.add(reverseKeys(storage, 0, 2000, 50, false));
			baseline.add(reverseKeys(storage, 25, 95, 95, true));
			baseline.add(mixedKeys(storage, 0, 2000, 30, true));

			System.setProperty(ANCHORED_OPEN_SWITCH, "true");
			try {
				assertEquals(baseline.get(0), forwardKeys(storage, 0, 2000, 0, true));
				assertEquals(baseline.get(1), forwardKeys(storage, 0, 2000, 50, true));
				assertEquals(baseline.get(2), forwardKeys(storage, 0, 2000, 50, false));
				assertEquals(baseline.get(3), forwardKeys(storage, 25, 95, 25, true));
				assertEquals(baseline.get(4), reverseKeys(storage, 0, 2000, 2000, true));
				assertEquals(baseline.get(5), reverseKeys(storage, 0, 2000, 50, true));
				assertEquals(baseline.get(6), reverseKeys(storage, 0, 2000, 50, false));
				assertEquals(baseline.get(7), reverseKeys(storage, 25, 95, 95, true));
				assertEquals(baseline.get(8), mixedKeys(storage, 0, 2000, 30, true));
			}
			finally {
				System.setProperty(ANCHORED_OPEN_SWITCH, "false");
			}
		}
		finally {
			bmgr.dispose();
		}
	}

	private static List<Long> forwardKeys(NativeTableStorage storage, long minKey, long maxKey,
			long startKey, boolean inclusive) throws IOException {
		RecordIterator iterator = storage.iterator(minKey, maxKey, startKey, inclusive, true);
		List<Long> keys = new ArrayList<>();
		try {
			while (iterator.hasNext()) {
				keys.add(iterator.next().getKey());
			}
		}
		finally {
			storage.closeIterator(iterator);
		}
		return keys;
	}

	private static List<Long> reverseKeys(NativeTableStorage storage, long minKey, long maxKey,
			long startKey, boolean inclusive) throws IOException {
		RecordIterator iterator = storage.iterator(minKey, maxKey, startKey, inclusive, false);
		List<Long> keys = new ArrayList<>();
		try {
			while (iterator.hasPrevious()) {
				keys.add(iterator.previous().getKey());
			}
		}
		finally {
			storage.closeIterator(iterator);
		}
		return keys;
	}

	/** next() to the end, then previous() back to the start. */
	private static List<Long> mixedKeys(NativeTableStorage storage, long minKey, long maxKey,
			long startKey, boolean inclusive) throws IOException {
		RecordIterator iterator = storage.iterator(minKey, maxKey, startKey, inclusive, true);
		List<Long> keys = new ArrayList<>();
		try {
			while (iterator.hasNext()) {
				keys.add(iterator.next().getKey());
			}
			while (iterator.hasPrevious()) {
				keys.add(iterator.previous().getKey());
			}
		}
		finally {
			storage.closeIterator(iterator);
		}
		return keys;
	}

	@Test
	public void testStringAndBinaryFieldsRoundtrip() throws IOException {
		BufferMgr bmgr = nativeBufferMgr();
		try (NativeTableStorage storage =
			NativeTableStorage.openWithHandleForTest(bmgr.getNativeHandle(), -1, SCHEMA)) {

			DBRecord nullRecord = SCHEMA.createRecord(1);
			nullRecord.setString(1, null);
			nullRecord.setBinaryData(2, null);
			storage.put(nullRecord);

			DBRecord emptyRecord = SCHEMA.createRecord(2);
			emptyRecord.setString(1, "");
			emptyRecord.setBinaryData(2, new byte[0]);
			storage.put(emptyRecord);

			String unicode = "h\u00e9llo \u6f22\u5b57 \ud83d\ude00";
			byte[] blob = new byte[1024];
			for (int i = 0; i < blob.length; i++) {
				blob[i] = (byte) (i * 31);
			}
			DBRecord richRecord = SCHEMA.createRecord(3);
			richRecord.setIntValue(0, -12345);
			richRecord.setString(1, unicode);
			richRecord.setBinaryData(2, blob);
			storage.put(richRecord);

			DBRecord nullOut = storage.get(1);
			assertTrue("null string stays null", nullOut.getFieldValue(1).isNull());
			assertTrue("null binary stays null", nullOut.getFieldValue(2).isNull());
			assertNull(nullOut.getString(1));
			assertNull(nullOut.getBinaryData(2));

			DBRecord emptyOut = storage.get(2);
			assertFalse("empty string is not null", emptyOut.getFieldValue(1).isNull());
			assertFalse("empty binary is not null", emptyOut.getFieldValue(2).isNull());
			assertEquals("", emptyOut.getString(1));
			assertEquals(0, emptyOut.getBinaryData(2).length);

			DBRecord richOut = storage.get(3);
			assertEquals(-12345, richOut.getIntValue(0));
			assertEquals(unicode, richOut.getString(1));
			assertArrayEquals(blob, richOut.getBinaryData(2));
		}
		finally {
			bmgr.dispose();
		}
	}

	@Test
	public void testVariableGetPutDoesNotOverwriteIteratorPage() throws IOException {
		BufferMgr bmgr = nativeBufferMgr();
		try (NativeTableStorage storage =
			NativeTableStorage.openWithHandleForTest(bmgr.getNativeHandle(), -1, SCHEMA)) {
			storage.put(variableRecord(100, 70000, 1));
			storage.put(variableRecord(101, 3, 2));
			storage.put(variableRecord(102, 20000, 3));
			storage.put(variableRecord(103, 1, 4));

			RecordIterator forward = storage.iterator(100, 103, 100, true, true);
			try {
				assertTrue(forward.hasNext());
				DBRecord first = forward.next();
				assertVariableRecord(first, 100, 70000, 1);
				for (int i = 0; i < 4; i++) {
					long key = 1000 + i;
					int length = i % 2 == 0 ? 90000 + i : 2 + i;
					storage.put(variableRecord(key, length, 10 + i));
					assertVariableRecord(storage.get(key), key, length, 10 + i);
				}
				assertVariableRecord(first, 100, 70000, 1);
				assertVariableRecord(forward.next(), 101, 3, 2);
				assertVariableRecord(storage.get(1002), 1002, 90002, 12);
				assertVariableRecord(forward.next(), 102, 20000, 3);
				storage.put(variableRecord(2000, 60000, 20));
				assertVariableRecord(storage.get(2000), 2000, 60000, 20);
				assertVariableRecord(forward.next(), 103, 1, 4);
				assertFalse(forward.hasNext());
			}
			finally {
				storage.closeIterator(forward);
			}

			RecordIterator reverse = storage.iterator(100, 103, 103, true, false);
			try {
				assertTrue(reverse.hasPrevious());
				assertVariableRecord(reverse.previous(), 103, 1, 4);
				storage.put(variableRecord(3000, 80000, 30));
				assertVariableRecord(storage.get(3000), 3000, 80000, 30);
				assertTrue(reverse.hasPrevious());
				assertVariableRecord(reverse.previous(), 102, 20000, 3);
				assertVariableRecord(storage.get(100), 100, 70000, 1);
				assertTrue(reverse.hasPrevious());
				assertVariableRecord(reverse.previous(), 101, 3, 2);
				storage.put(variableRecord(3001, 5, 31));
				assertVariableRecord(storage.get(3001), 3001, 5, 31);
				assertTrue(reverse.hasPrevious());
				assertVariableRecord(reverse.previous(), 100, 70000, 1);
				assertFalse(reverse.hasPrevious());
			}
			finally {
				storage.closeIterator(reverse);
			}
		}
		finally {
			bmgr.dispose();
		}
	}

	/* ==================== iterators ==================== */

	@Test
	public void testIteratorForwardReverse() throws IOException {
		BufferMgr bmgr = nativeBufferMgr();
		try (NativeTableStorage storage =
			NativeTableStorage.openWithHandleForTest(bmgr.getNativeHandle(), -1, SCHEMA)) {

			long[] keys = { 10, 20, 30, 40, 50 };
			for (long key : keys) {
				storage.put(record(key));
			}

			assertEquals(List.of(10L, 20L, 30L, 40L, 50L),
				forwardKeys(storage, Long.MIN_VALUE, Long.MAX_VALUE, Long.MIN_VALUE));
			assertEquals(List.of(50L, 40L, 30L, 20L, 10L),
				reverseKeys(storage, Long.MIN_VALUE, Long.MAX_VALUE, Long.MAX_VALUE));

			// range bounds are inclusive
			assertEquals(List.of(20L, 30L, 40L),
				forwardKeys(storage, 20, 40, 20));
			assertEquals(List.of(40L, 30L, 20L),
				reverseKeys(storage, 20, 40, 40));

			// positional iterator: exclusive start for before/after semantics
			assertEquals(List.of(40L, 50L), forwardKeys(storage, Long.MIN_VALUE,
				Long.MAX_VALUE, 30, false, true));
			assertEquals(List.of(20L, 10L), reverseKeys(storage, Long.MIN_VALUE,
				Long.MAX_VALUE, 30, false, false));

			// Java bidirectional semantics: next() then previous() repeats the record
			RecordIterator it = storage.iterator(10, 30, 10, true, true);
			assertTrue(it.hasNext());
			assertEquals(10, it.next().getKey());
			assertEquals(10, it.previous().getKey());
			assertEquals(10, it.next().getKey());
			assertEquals(20, it.next().getKey());
			assertEquals(30, it.next().getKey());
			assertFalse(it.hasNext());
			assertNull("next past the last record is null", it.next());

			RecordIterator switching = storage.iterator(10, 30, 20, true, true);
			assertEquals(20, switching.next().getKey());
			long beforeDirectionSwitch = storage.nativeCalls();
			assertEquals(20, switching.previous().getKey());
			assertEquals("previous repeats the current record without a downcall",
				beforeDirectionSwitch, storage.nativeCalls());
			assertEquals(10, switching.previous().getKey());
			assertEquals(10, switching.next().getKey());
			assertEquals(20, switching.next().getKey());
			long switchCalls = storage.nativeCalls() - beforeDirectionSwitch;
			assertTrue("direction switches must reuse at least one cursor instead of two re-opens",
				switchCalls <= 3);

			// multiple pages: 200 records with 100 byte strings cross a 4 KiB page
			for (long key = 1000; key < 1200; key++) {
				DBRecord rec = SCHEMA.createRecord(key);
				rec.setString(1, "x".repeat(100));
				storage.put(rec);
			}
			List<Long> paged = forwardKeys(storage, 1000, 1200, 1000);
			assertEquals(200, paged.size());
			assertEquals(1000L, paged.get(0).longValue());
			assertEquals(1199L, paged.get(199).longValue());
			List<Long> pagedReverse = reverseKeys(storage, 1000, 1200, 1200);
			assertEquals(200, pagedReverse.size());
			assertEquals(1199L, pagedReverse.get(0).longValue());
			assertEquals(1000L, pagedReverse.get(199).longValue());
		}
		finally {
			bmgr.dispose();
		}
	}

	/* ==================== task 14d: in-page reverse (F1) ==================== */

	/**
	 * Task 14d (F1): a direction flip inside the decoded page steps back through
	 * that page instead of re-opening the cursor from the root. Enabled through the
	 * per-iterator rollback switch; the values match HEAD, only the downcall count
	 * differs.
	 */
	@Test
	public void testInPageDirectionFlipCostsNoDowncall() throws IOException {
		System.setProperty(INPLACE_REVERSE_SWITCH, "true");
		BufferMgr bmgr = nativeBufferMgr();
		try (NativeTableStorage storage =
			NativeTableStorage.openWithHandleForTest(bmgr.getNativeHandle(), -1, SCHEMA)) {

			for (long key = 10; key <= 50; key += 10) {
				storage.put(record(key));
			}
			RecordIterator it = storage.iterator(10, 50, 10, true, true);
			try {
				assertEquals(10, it.next().getKey());
				assertEquals(20, it.next().getKey());
				long before = storage.nativeCalls();
				assertEquals(20, it.previous().getKey());
				assertEquals(10, it.previous().getKey());
				assertEquals(10, it.next().getKey());
				assertEquals(20, it.next().getKey());
				assertEquals("in-page flips must not open the cursor", before,
					storage.nativeCalls());
			}
			finally {
				storage.closeIterator(it);
			}
		}
		finally {
			bmgr.dispose();
		}
	}

	/**
	 * Task 14d (F1): alternating {@code next()}/{@code previous()} at every position
	 * of a multi-page iterator. The check runs with the rollback switch off (HEAD)
	 * and on, so both paths must yield the same records across every page boundary.
	 */
	@Test
	public void testAlternatingDirectionAcrossPageBoundaries() throws IOException {
		BufferMgr bmgr = nativeBufferMgr();
		try (NativeTableStorage storage =
			NativeTableStorage.openWithHandleForTest(bmgr.getNativeHandle(), -1, SCHEMA)) {

			for (long key = 0; key < 200; key++) {
				DBRecord rec = SCHEMA.createRecord(key);
				rec.setString(1, "y".repeat(100));
				storage.put(rec);
			}
			for (boolean inPlace : new boolean[] { false, true }) {
				setInPlaceReverse(inPlace);
				RecordIterator it = storage.iterator(0, 199, 0, true, true);
				try {
					List<Long> seen = new ArrayList<>();
					while (it.hasNext()) {
						long key = it.next().getKey();
						seen.add(key);
						assertEquals("previous repeats the current record", key,
							it.previous().getKey());
						assertEquals("next repeats it again", key, it.next().getKey());
					}
					assertEquals(200, seen.size());
					for (int i = 0; i < 200; i++) {
						assertEquals(i, seen.get(i).longValue());
					}
				}
				finally {
					storage.closeIterator(it);
				}
			}
		}
		finally {
			bmgr.dispose();
		}
	}

	/**
	 * Task 14d (F1): walking off an end keeps the decoded page, so the first real
	 * predecessor after exhaustion is a Java-side step. HEAD re-opens the cursor
	 * there; the rollback switch restores that behaviour, and both must yield the
	 * same records. The native slot itself is still released (never pinned per
	 * drained iterator).
	 */
	@Test
	public void testDirectionFlipAfterExhaustionStaysInPage() throws IOException {
		BufferMgr bmgr = nativeBufferMgr();
		try (NativeTableStorage storage =
			NativeTableStorage.openWithHandleForTest(bmgr.getNativeHandle(), -1, SCHEMA)) {

			for (long key = 10; key <= 50; key += 10) {
				storage.put(record(key));
			}
			for (boolean inPlace : new boolean[] { false, true }) {
				setInPlaceReverse(inPlace);
				RecordIterator it = storage.iterator(10, 50, 10, true, true);
				try {
					for (long key = 10; key <= 50; key += 10) {
						assertEquals(key, it.next().getKey());
					}
					assertFalse(it.hasNext());
					assertEquals("an exhausted iterator releases its native slot", 0,
						storage.openIteratorCountForTest());

					long before = storage.nativeCalls();
					assertEquals(50, it.previous().getKey());
					assertEquals(40, it.previous().getKey());
					assertEquals(inPlace ? before : before + 1, storage.nativeCalls());
					assertEquals(40, it.next().getKey());
					assertEquals(50, it.next().getKey());
					assertFalse(it.hasNext());
				}
				finally {
					storage.closeIterator(it);
				}
			}
		}
		finally {
			bmgr.dispose();
		}
	}

	/**
	 * Task 14d (F1): a flip which runs off the page start re-anchors exclusively at
	 * the current key (not at the start key and not inclusively), so the current
	 * record is never repeated and the bound is honoured. Same values in both modes.
	 */
	@Test
	public void testFlipAcrossPageStartUsesExclusiveAnchor() throws IOException {
		BufferMgr bmgr = nativeBufferMgr();
		try (NativeTableStorage storage =
			NativeTableStorage.openWithHandleForTest(bmgr.getNativeHandle(), -1, SCHEMA)) {

			for (long key = 10; key <= 50; key += 10) {
				storage.put(record(key));
			}
			for (boolean inPlace : new boolean[] { false, true }) {
				setInPlaceReverse(inPlace);
				RecordIterator it = storage.iterator(10, 50, 40, true, true);
				try {
					assertEquals(40, it.next().getKey());
					assertEquals(40, it.previous().getKey());
					assertEquals("the flip re-anchors exclusively at the current key", 30,
						it.previous().getKey());
					assertEquals(30, it.next().getKey());
					assertEquals(40, it.next().getKey());
				}
				finally {
					storage.closeIterator(it);
				}

				RecordIterator low = storage.iterator(40, 50, 40, true, true);
				try {
					assertEquals(40, low.next().getKey());
					assertEquals(40, low.previous().getKey());
					assertNull("nothing below the lower bound", low.previous());
				}
				finally {
					storage.closeIterator(low);
				}
			}
		}
		finally {
			bmgr.dispose();
		}
	}

	/**
	 * Task 14d: a same-table write while positioned mid-page (not on the page's last
	 * entry) must relocate through the key, not replay the stale page. This is the
	 * <code>reopen</code> path, distinct from the cursor-at-current-entry refresh.
	 */
	@Test
	public void testStalePageMidPageContinuesAtNeighbour() throws IOException {
		BufferMgr bmgr = nativeBufferMgr();
		DBHandle dbh = new DBHandle();
		long transaction = dbh.startTransaction();
		NativeTableStorage storage = null;
		try {
			// An owning Table is required: the relocation is driven by Table.modCount,
			// which the ownerless test storage of the other tests cannot observe.
			Table table = dbh.createTable("MidPage", SCHEMA);
			storage = NativeTableStorage.tryOpen(table, bmgr, -1, SCHEMA);
			Assume.assumeTrue("native table backend unavailable", storage != null);
			table.setStorageForTest(storage);
			for (long key = 10; key <= 50; key += 10) {
				table.putRecord(record(key));
			}
			RecordIterator it = table.iterator(10, 50, 10);
			try {
				assertEquals(10, it.next().getKey());
				assertEquals(20, it.next().getKey());

				table.putRecord(record(25));
				assertEquals("a mid-page write re-anchors exclusively after the current key",
					25, it.next().getKey());
				assertEquals(30, it.next().getKey());

				assertTrue(table.deleteRecord(30));
				assertEquals("a deleted current record is never replayed", 40,
					it.next().getKey());
				assertEquals(50, it.next().getKey());
				assertFalse(it.hasNext());
			}
			finally {
				storage.closeIterator(it);
			}
		}
		finally {
			if (storage != null) {
				storage.close();
			}
			dbh.endTransaction(transaction, false);
			dbh.close();
			bmgr.dispose();
		}
	}

	private static void setInPlaceReverse(boolean enabled) {
		if (enabled) {
			System.setProperty(INPLACE_REVERSE_SWITCH, "true");
		}
		else {
			System.clearProperty(INPLACE_REVERSE_SWITCH);
		}
	}

	/**
	 * An iterator owns one native cursor slot and one page of decoded bodies. A
	 * caller which reads a single record and drops the iterator
	 * ({@code Table.getRecordBefore/After}, range deletes) must not pin either for
	 * the life of the storage: the owner releases the iterator through
	 * {@link TableStorage#closeIterator(RecordIterator)}, and an iterator which is
	 * fully consumed in one direction releases itself.
	 */
	@Test
	public void testIteratorCursorRelease() throws IOException {
		BufferMgr bmgr = nativeBufferMgr();
		try (NativeTableStorage storage =
			NativeTableStorage.openWithHandleForTest(bmgr.getNativeHandle(), -1, SCHEMA)) {

			long[] keys = { 10, 20, 30, 40, 50 };
			for (long key : keys) {
				storage.put(record(key));
			}
			assertEquals("a fresh storage holds no iterator", 0, storage.openIteratorCountForTest());

			// A partially read iterator is tracked until its owner releases it.
			RecordIterator partial = storage.iterator(10, 50, 10, true, true);
			assertEquals("a live iterator is tracked", 1, storage.openIteratorCountForTest());
			assertTrue(partial.hasNext());
			assertEquals(10, partial.next().getKey());

			long callsBeforeRelease = storage.nativeCalls();
			storage.closeIterator(partial);
			assertEquals("the release closes the native cursor", callsBeforeRelease + 1,
				storage.nativeCalls());
			assertEquals("closeIterator unregisters the iterator", 0,
				storage.openIteratorCountForTest());
			assertThrows("a released iterator is unusable", ClosedException.class,
				partial::hasNext);
			assertThrows("a released iterator can not be stepped", ClosedException.class,
				partial::next);

			// Releasing twice, or releasing null, is harmless and costs no downcall.
			long callsAfterRelease = storage.nativeCalls();
			storage.closeIterator(partial);
			storage.closeIterator(null);
			assertEquals("a repeated release does not touch the native side", callsAfterRelease,
				storage.nativeCalls());
			assertEquals(0, storage.openIteratorCountForTest());

			// A fully consumed iterator releases itself.
			RecordIterator drained = storage.iterator(10, 50, 10, true, true);
			assertEquals("a live iterator is tracked", 1, storage.openIteratorCountForTest());
			List<Long> seen = new ArrayList<>();
			for (long key : keys) {
				assertTrue(drained.hasNext());
				assertEquals(key, drained.next().getKey());
				seen.add(key);
				assertEquals("the iterator stays live while a record remains", 1,
					storage.openIteratorCountForTest());
			}
			assertEquals(List.of(10L, 20L, 30L, 40L, 50L), seen);

			// Reading past the end closes the cursor and drops the decoded page.
			long callsBeforeEnd = storage.nativeCalls();
			assertFalse("no record past the range end", drained.hasNext());
			assertEquals("the end of the range closes the native cursor", callsBeforeEnd + 1,
				storage.nativeCalls());
			assertEquals("an exhausted iterator is no longer held", 0,
				storage.openIteratorCountForTest());

			// Repeated hasNext at the end must not reopen a cursor.
			long callsPastEnd = storage.nativeCalls();
			assertFalse(drained.hasNext());
			assertFalse(drained.hasNext());
			assertNull(drained.next());
			assertEquals("no downcall past the end of a range", callsPastEnd,
				storage.nativeCalls());
			assertEquals(0, storage.openIteratorCountForTest());

			// Exhaustion releases page storage, but the opposite direction can
			// re-anchor and rebuild it without replaying or losing the current record.
			assertTrue(drained.hasPrevious());
			assertEquals(50, drained.previous().getKey());
			for (long key = 40; key >= 10; key -= 10) {
				assertTrue(drained.hasPrevious());
				assertEquals(key, drained.previous().getKey());
			}
			assertFalse(drained.hasPrevious());
			assertEquals(0, storage.openIteratorCountForTest());

			// A reverse traversal releases itself as well.
			RecordIterator reversed = storage.iterator(10, 50, 50, true, false);
			List<Long> rseen = new ArrayList<>();
			while (reversed.hasPrevious()) {
				rseen.add(reversed.previous().getKey());
			}
			assertEquals(List.of(50L, 40L, 30L, 20L, 10L), rseen);
			assertFalse(reversed.hasPrevious());
			assertEquals("an exhausted reverse iterator is no longer held", 0,
				storage.openIteratorCountForTest());
		}
		finally {
			bmgr.dispose();
		}
	}

	/** A direction switch must discard stale decoded entries and resume the cursor. */
	@Test
	public void testIteratorRefreshesStalePageOnDirectionSwitch() throws IOException {
		BufferMgr bmgr = nativeBufferMgr();
		try (NativeTableStorage storage =
			NativeTableStorage.openWithHandleForTest(bmgr.getNativeHandle(), -1, SCHEMA)) {
			storage.put(record(10));
			storage.put(record(20));
			storage.put(record(30));
			RecordIterator it = storage.iterator(10, 30, 10, true, true);
			try {
				assertEquals(10, it.next().getKey());
				storage.put(record(15));
				assertTrue("the current record may be deleted after it was returned",
					storage.delete(10).deleted);
				assertTrue("a cached successor may be deleted before it is returned",
					storage.delete(20).deleted);
				assertEquals(10, it.previous().getKey());
				assertNull("the stale page's predecessor range is empty", it.previous());
				assertEquals(10, it.next().getKey());
				assertEquals("stale successor entries must not be replayed", 15,
					it.next().getKey());
				assertEquals(30, it.next().getKey());
				assertNull(it.next());
			}
			finally {
				storage.closeIterator(it);
			}
		}
		finally {
			bmgr.dispose();
		}
	}

	/**
	 * {@code delete()} removes the record {@code next()} or {@code previous()}
	 * returned last, once, and never the neighbour the cursor is about to produce
	 * (design §5.6). Without a table the iterator deletes straight through the
	 * storage.
	 */
	@Test
	public void testIteratorDeleteLastReturnedRecord() throws IOException {
		BufferMgr bmgr = nativeBufferMgr();
		try (NativeTableStorage storage =
			NativeTableStorage.openWithHandleForTest(bmgr.getNativeHandle(), -1, SCHEMA)) {

			storage.put(record(10));
			storage.put(record(20));
			storage.put(record(30));

			RecordIterator it = storage.iterator(10, 30, 10, true, true);
			try {
				assertFalse("nothing has been returned yet", it.delete());
				assertEquals(10, it.next().getKey());
				assertTrue("delete removes the last returned record", it.delete());
				assertFalse("a returned record is deleted only once", it.delete());
				assertFalse("the deleted record is gone", storage.has(10));

				// The cached page is unaffected: the next record is still 20.
				assertTrue(it.hasNext());
				assertEquals(20, it.next().getKey());
				assertTrue(it.delete());
				assertFalse(storage.has(20));
				assertEquals(30, it.next().getKey());
			}
			finally {
				storage.closeIterator(it);
			}
			assertFalse(storage.has(10));
			assertFalse(storage.has(20));
			assertTrue("an untouched record survives its neighbours' deletes", storage.has(30));
		}
		finally {
			bmgr.dispose();
		}
	}

	/* ==================== buffer-too-small retries ==================== */

	@Test
	public void testBufferTooSmallRetries() throws IOException {
		BufferMgr bmgr = nativeBufferMgr();
		try (NativeTableStorage storage =
			NativeTableStorage.openWithHandleForTest(bmgr.getNativeHandle(), -1, SCHEMA)) {

			// far larger than the facade's initial read buffer
			String large = "".concat("ab\u00e9".repeat(10000));
			DBRecord big = SCHEMA.createRecord(77);
			big.setString(1, large);
			big.setBinaryData(2, new byte[5000]);
			storage.put(big);

			DBRecord out = storage.get(77);
			assertNotNull(out);
			assertEquals("buffer-too-small is retried, never truncated", large,
				out.getString(1));
			assertEquals(5000, out.getBinaryData(2).length);

			// a single entry larger than the initial page must also be retried
			RecordIterator it = storage.iterator(77, 77, 77, true, true);
			assertTrue(it.hasNext());
			DBRecord pageRecord = it.next();
			assertEquals(large, pageRecord.getString(1));

			long before = storage.nativeCalls();
			assertNotNull(storage.get(77));
			assertTrue("retry costs more than one downcall", storage.nativeCalls() - before > 1);
		}
		finally {
			bmgr.dispose();
		}
	}

	/* ==================== lifecycle and error mapping ==================== */

	@Test
	public void testCloseDisposesHandle() throws IOException {
		BufferMgr bmgr = nativeBufferMgr();
		NativeTableStorage storage =
			NativeTableStorage.openWithHandleForTest(bmgr.getNativeHandle(), -1, SCHEMA);
		try {
			storage.put(record(1));
			assertNotNull(storage.get(1));
			RecordIterator iterator = storage.iterator(Long.MIN_VALUE, Long.MAX_VALUE,
				Long.MIN_VALUE, true, true);
			assertTrue(iterator.hasNext());

			assertEquals("an open storage has not disposed its native table", 0,
				storage.disposeCountForTest());

			storage.close();

			// gn_table_dispose releases the native table slot. It must actually run:
			// the export returns an int, so a void-typed invocation throws
			// WrongMethodTypeException and leaks the slot.
			assertEquals("close must run gn_table_dispose to completion", 1,
				storage.disposeCountForTest());

			assertThrows(ClosedException.class, () -> storage.get(1));
			assertThrows(ClosedException.class, () -> storage.has(1));
			assertThrows(ClosedException.class, () -> storage.put(record(2)));
			assertThrows(ClosedException.class, () -> storage.delete(1));
			assertThrows(ClosedException.class, () -> storage.iterator(Long.MIN_VALUE,
				Long.MAX_VALUE, Long.MIN_VALUE, true, true));
			assertThrows(ClosedException.class, () -> storage.getStatistics());
			assertThrows(ClosedException.class, iterator::hasNext);

			// close is idempotent from the Java side, and a repeated close must not
			// dispose the handle a second time
			storage.close();
			storage.close();
			assertEquals("a repeated close must not dispose twice", 1,
				storage.disposeCountForTest());
		}
		finally {
			bmgr.dispose();
		}
	}

	@Test
	public void testTryOpenRequiresThreeSwitches() throws IOException {
		Schema longKeySchema = SCHEMA;
		Schema intKeySchema = new Schema(0, IntField.INSTANCE, "Key",
			new Field[] { IntField.INSTANCE }, new String[] { "value" }, null);

		setSwitches(false, false, false);
		assertNull("all switches off", NativeTableStorage.tryOpen(null, null, -1, longKeySchema));

		setSwitches(true, false, false);
		assertNull("buffer-manager switch off",
			NativeTableStorage.tryOpen(null, null, -1, longKeySchema));

		setSwitches(false, true, false);
		assertNull("managed switch off",
			NativeTableStorage.tryOpen(null, null, -1, longKeySchema));

		setSwitches(true, true, false);
		assertNull("table switch off",
			NativeTableStorage.tryOpen(null, null, -1, longKeySchema));

		// all three on, but no native buffer manager behind the table
		setSwitches(true, true, true);
		assertNull("null buffer manager", NativeTableStorage.tryOpen(null, null, -1, longKeySchema));

		setSwitches(false, false, false);
		BufferMgr javaBufferMgr = new BufferMgr();
		try {
			assertEquals("fixture must be a Java buffer manager", 0,
				javaBufferMgr.getNativeHandle());
			setSwitches(true, true, true);
			assertNull("Java buffer manager", NativeTableStorage.tryOpen(null, javaBufferMgr, -1,
				longKeySchema));
		}
		finally {
			javaBufferMgr.dispose();
		}

		// unsupported schema (non-long key) stays on the Java path
		assertNull("fixed-key schema", NativeTableStorage.tryOpen(null, null, -1, intKeySchema));

		// the master table schema is supported by the codec but is never native
		assertNull("master table schema",
			NativeTableStorage.tryOpen(null, null, -1, TableRecord.getTableRecordSchema()));
	}

	/**
	 * The first-stage whitelist never opens the master table or a secondary index
	 * backing table, and an ordinary long-key table proves the refusals come from
	 * the whitelist rather than from an unusable buffer manager (design §5.2).
	 */
	@Test
	public void testWhitelistExcludesMasterAndIndexSchemas() throws IOException {
		// tryOpen() returns null for a closed switch chain and for a non-whitelisted
		// schema alike, so supply the switches here and assert the gate is open
		// first: a missing switch must fail as itself, not as a whitelist verdict.
		setSwitches(true, true, true);
		assertTrue("the three-switch native gate is open",
			NativeTableStorage.isRequested());
		BufferMgr bmgr = nativeBufferMgr();
		NativeTableStorage supported = null;
		try {
			// Positive control: this buffer manager really does open a plain table.
			supported = NativeTableStorage.tryOpen(null, bmgr, -1, SCHEMA);
			assertNotNull("an ordinary long-key schema is whitelisted", supported);

			Schema masterSchema = TableRecord.getTableRecordSchema();
			assertTrue("the master schema is codec-supported, so only the whitelist blocks it",
				DBRecordCodec.isSupported(masterSchema));
			assertNull("the master table is never native",
				NativeTableStorage.tryOpen(null, bmgr, -1, masterSchema));

			// Exactly the key type FieldIndexTable generates for a secondary index.
			IndexField indexKey = new IndexField(IntField.INSTANCE, LongField.INSTANCE);
			Schema indexSchema = new Schema(0, indexKey, "IndexKey", new Field[0],
				new String[0], null);
			assertFalse("an index backing table does not use long key nodes",
				indexSchema.useLongKeyNodes());
			assertNull("an index backing table is never native",
				NativeTableStorage.tryOpen(null, bmgr, -1, indexSchema));
		}
		finally {
			if (supported != null) {
				supported.close();
			}
			bmgr.dispose();
		}
	}

	/**
	 * Indexed put must observe the replaced record. Native storage uses the
	 * default {@link TableStorage#put(DBRecord, TableStorage.OldRecordConsumer)}
	 * implementation: it reads the old record first and then writes, and both
	 * steps run under the DBHandle lock in the Table path. A new key observes
	 * null; an update observes the stored value.
	 */
	@Test
	public void testIndexedPutObservesReplacedRecord() throws IOException {
		BufferMgr bmgr = nativeBufferMgr();
		try (NativeTableStorage storage =
			NativeTableStorage.openWithHandleForTest(bmgr.getNativeHandle(), -1, SCHEMA)) {

			DBRecord first = SCHEMA.createRecord(7);
			first.setIntValue(0, 1);
			DBRecord[] seen = new DBRecord[1];
			storage.put(first, old -> seen[0] = old);
			assertNull("new key has no old record", seen[0]);

			for (int value = 2; value <= 4; value++) {
				DBRecord update = SCHEMA.createRecord(7);
				update.setIntValue(0, value);
				storage.put(update, old -> seen[0] = old);
				assertNotNull("update must observe the replaced record", seen[0]);
				assertEquals("observer must see the old value", value - 1,
					seen[0].getIntValue(0));
			}
		}
		finally {
			bmgr.dispose();
		}
	}
	/* ==================== fixtures ==================== */

	private BufferMgr nativeBufferMgr() throws IOException {
		BufferMgr bmgr = new BufferMgr();
		if (bmgr.getNativeHandle() == 0) {
			bmgr.dispose();
			Assume.assumeTrue("native BufferMgr unavailable (switch off, DLL or build-id missing)",
				false);
		}
		return bmgr;
	}

	private static DBRecord variableRecord(long key, int binaryLength, int seed) {
		DBRecord record = SCHEMA.createRecord(key);
		record.setIntValue(0, (int) key);
		record.setString(1, "variable-" + key);
		byte[] data = new byte[binaryLength];
		for (int i = 0; i < data.length; i++) {
			data[i] = (byte) (seed + i * 31);
		}
		record.setBinaryData(2, data);
		return record;
	}

	private static void assertVariableRecord(DBRecord record, long key, int binaryLength,
			int seed) {
		assertNotNull(record);
		assertEquals(key, record.getKey());
		assertEquals((int) key, record.getIntValue(0));
		assertEquals("variable-" + key, record.getString(1));
		byte[] expected = new byte[binaryLength];
		for (int i = 0; i < expected.length; i++) {
			expected[i] = (byte) (seed + i * 31);
		}
		assertArrayEquals(expected, record.getBinaryData(2));
	}

	private static DBRecord record(long key) {
		DBRecord record = SCHEMA.createRecord(key);
		record.setIntValue(0, (int) key);
		record.setString(1, "record-" + key);
		return record;
	}

	private static List<Long> forwardKeys(NativeTableStorage storage, long minKey, long maxKey,
			long startKey) throws IOException {
		return forwardKeys(storage, minKey, maxKey, startKey, true, true);
	}

	private static List<Long> forwardKeys(NativeTableStorage storage, long minKey, long maxKey,
			long startKey, boolean startInclusive, boolean forward) throws IOException {
		RecordIterator it = storage.iterator(minKey, maxKey, startKey, startInclusive, forward);
		List<Long> keys = new ArrayList<>();
		while (it.hasNext()) {
			keys.add(it.next().getKey());
		}
		return keys;
	}

	private static List<Long> reverseKeys(NativeTableStorage storage, long minKey, long maxKey,
			long startKey) throws IOException {
		return reverseKeys(storage, minKey, maxKey, startKey, true, false);
	}

	private static List<Long> reverseKeys(NativeTableStorage storage, long minKey, long maxKey,
			long startKey, boolean startInclusive, boolean forward) throws IOException {
		RecordIterator it = storage.iterator(minKey, maxKey, startKey, startInclusive, forward);
		List<Long> keys = new ArrayList<>();
		while (it.hasPrevious()) {
			keys.add(it.previous().getKey());
		}
		return keys;
	}

	private static void setSwitches(boolean bufferMgr, boolean managed, boolean table) {
		setSwitch(BUFFERMGR_SWITCH, bufferMgr);
		setSwitch(MANAGED_SWITCH, managed);
		setSwitch(TABLE_SWITCH, table);
	}

	private static void setSwitch(String name, boolean on) {
		if (on) {
			System.setProperty(name, "true");
		}
		else {
			System.clearProperty(name);
		}
	}

	private static void restore(String name, String value) {
		if (value == null) {
			System.clearProperty(name);
		}
		else {
			System.setProperty(name, value);
		}
	}
}

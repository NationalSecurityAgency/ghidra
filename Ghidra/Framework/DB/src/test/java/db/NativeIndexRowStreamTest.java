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

import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import org.junit.*;

import db.buffers.BufferFile;
import db.buffers.BufferFileManager;
import db.buffers.BufferMgr;
import db.buffers.DataBuffer;
import db.buffers.LocalManagedBufferFile;
import generic.test.AbstractGenericTest;
import utilities.util.FileUtilities;

/**
 * Compares the kernel index row stream with the Java index iterator on the same database.
 * <p>
 * Every test builds one indexed table, then walks the same query twice: once with
 * {@code ghidra.db.nativeL2IndexRow.enabled} off (rows come from the Java B-tree) and
 * once with it on (rows come from the kernel page stream). The two row sequences must be
 * identical, including the one-row-per-distinct-index-value rule of
 * {@link FieldIndexTable.IndexFieldIterator}.
 * <p>
 * M1 serves forward scans of fixed-width index keys, with or without numeric bounds. A
 * variable-length index is counted and stays on Java, which keeps the Java behaviour
 * exactly: the Java iterator refuses those columns too.
 */
public class NativeIndexRowStreamTest extends AbstractGenericTest {

	private static final int BUFFER_SIZE = 256;
	private static final int CACHE_SIZE = 4 * 1024 * 1024;

	private static final String NATIVE_SWITCH = ChainedBufferNativeTest.NATIVE_SWITCH;
	private static final String DLL_PROPERTY = ChainedBufferNativeTest.DLL_PROPERTY;
	// BufferMgr's NATIVE_MANAGED_ENABLED_PROPERTY is package-private (db.buffers).
	private static final String NATIVE_MANAGED_SWITCH = "ghidra.db.nativeManaged.enabled";

	private static String savedSwitch;
	private static String savedDll;
	private static String savedManagedSwitch;

	private DBHandle dbh;

	/**
	 * Turn the kernel on before the first buffer manager of this class is created, and
	 * prove that the kernel and not a silent Java fallback answers the later queries.
	 */
	@BeforeClass
	public static void enableNativeImplementation() {
		savedSwitch = System.getProperty(NATIVE_SWITCH);
		savedDll = System.getProperty(DLL_PROPERTY);
		savedManagedSwitch = System.getProperty(NATIVE_MANAGED_SWITCH);

		File dll = ChainedBufferNativeTest.findNativeDll();
		Assume.assumeTrue("native kernel DLL not found - build and install it first", dll != null);

		System.setProperty(NATIVE_SWITCH, "true");
		System.setProperty(DLL_PROPERTY, dll.getAbsolutePath());
		// A reopened LocalManagedBufferFile only becomes native-eligible when the
		// managed-source gate is on; otherwise the BufferMgr stays Java, the kernel
		// index table opens as null and maintenance routing silently falls back to
		// Java. The init script used to supply this; the test must stand alone.
		System.setProperty(NATIVE_MANAGED_SWITCH, "true");
	}

	@AfterClass
	public static void restoreProperties() {
		restore(NATIVE_SWITCH, savedSwitch);
		restore(DLL_PROPERTY, savedDll);
		restore(NATIVE_MANAGED_SWITCH, savedManagedSwitch);
	}

	private static void restore(String name, String value) {
		if (value == null) {
			System.clearProperty(name);
		}
		else {
			System.setProperty(name, value);
		}
	}

	@Before
	public void setUp() throws IOException {
		dbh = new DBHandle(BUFFER_SIZE, CACHE_SIZE);
		BufferMgr bufferMgr = dbh.getBufferMgr();
		assertTrue("native BufferMgr expected but handle is 0; check the DLL build id",
			bufferMgr.getNativeHandle() != 0);
		System.setProperty(NativeIndexFieldIterator.ENABLED_PROPERTY, "false");
	}

	@After
	public void tearDown() throws IOException {
		System.setProperty(NativeIndexFieldIterator.ENABLED_PROPERTY, "false");
		if (dbh != null) {
			dbh.close();
		}
	}

	/* ==================== fixed-width index (0x33) ==================== */

	/**
	 * The kernel stream must return exactly the Java rows, in the same order, and count
	 * only the rows it actually served - not the records it skipped while collapsing
	 * duplicate index values.
	 */
	@Test
	public void testIndexRowsMatchJavaIncludingDuplicates() throws IOException {
		Table table = newIndexedLongTable("dup", 120, 40);

		List<Long> javaRows = rows(table);
		assertEquals("Java collapses equal index values", 40, javaRows.size());

		long served = NativeIndexFieldIterator.servedRows();
		long fallbackBefore = NativeIndexFieldIterator.fallbackWarnings();
		List<Long> kernelRows = rowsWithKernel(table);

		assertEquals(javaRows, kernelRows);
		assertEquals("kernel must yield one row per distinct index value", 40,
			NativeIndexFieldIterator.servedRows() - served);
		assertEquals("no fallback for a fixed-width index", fallbackBefore,
			NativeIndexFieldIterator.fallbackWarnings());
	}

	/**
	 * A bounded scan over non-negative index values must be served by the kernel, and the
	 * rows must be the Java rows. This is the shape the address index actually uses.
	 */
	@Test
	public void testBoundedScanMatchesJava() throws IOException {
		Table table = newIndexedLongTable("bounded", 100, 100);

		LongField min = new LongField(10);
		LongField max = new LongField(19);

		List<Long> javaRows = rangeRows(table, min, max);
		assertEquals(10, javaRows.size());

		long unsupportedBefore = NativeIndexFieldIterator.unsupportedIterators();
		long fallbackBefore = NativeIndexFieldIterator.fallbackWarnings();
		long servedBefore = NativeIndexFieldIterator.servedRows();

		List<Long> kernelRows = rangeRowsWithKernel(table, min, max);
		assertEquals(javaRows, kernelRows);
		assertEquals("a bounded fixed-width scan is served", servedBefore + 10,
			NativeIndexFieldIterator.servedRows());
		assertEquals(unsupportedBefore, NativeIndexFieldIterator.unsupportedIterators());
		assertEquals(fallbackBefore, NativeIndexFieldIterator.fallbackWarnings());
	}

	/**
	 * The interesting translation: two's-complement bytes of negative values sort the
	 * opposite way of their numeric values, so a range that crosses zero has to be read
	 * as a descending negative segment followed by an ascending non-negative one.
	 */
	@Test
	public void testBoundedScanAcrossZeroMatchesJava() throws IOException {
		Table table = newIndexedLongTable("acrossZero", new long[] { -50, -7, -3, -1, 0, 2, 3, 40 });

		LongField min = new LongField(-7);
		LongField max = new LongField(3);

		List<Long> javaRows = rangeRows(table, min, max);
		assertEquals(List.of(-7L, -3L, -1L, 0L, 2L, 3L), javaRows);
		long unsupportedBefore = NativeIndexFieldIterator.unsupportedIterators();
		assertEquals(javaRows, rangeRowsWithKernel(table, min, max));
		assertEquals(unsupportedBefore, NativeIndexFieldIterator.unsupportedIterators());
	}

	@Test
	public void testNegativeOnlyRangeMatchesJava() throws IOException {
		Table table = newIndexedLongTable("negative", new long[] { -50, -7, -3, -1, 0, 2, 3, 40 });

		LongField min = new LongField(-7);
		LongField max = new LongField(-3);

		List<Long> javaRows = rangeRows(table, min, max);
		assertEquals(List.of(-7L, -3L), javaRows);
		assertEquals(javaRows, rangeRowsWithKernel(table, min, max));
	}

	@Test
	public void testOpenEndedRangeMatchesJava() throws IOException {
		Table table = newIndexedLongTable("openEnded", new long[] { -50, -7, -3, -1, 0, 2, 3, 40 });

		assertEquals(rangeRows(table, new LongField(2), null),
			rangeRowsWithKernel(table, new LongField(2), null));
		assertEquals(rangeRows(table, new LongField(-7), null),
			rangeRowsWithKernel(table, new LongField(-7), null));
		assertEquals(rangeRows(table, null, new LongField(-1)),
			rangeRowsWithKernel(table, null, new LongField(-1)));
		assertEquals(rangeRows(table, null, new LongField(2)),
			rangeRowsWithKernel(table, null, new LongField(2)));
	}

	/**
	 * A backward start ({@code before=false}) is the shape the analysis hot spot uses:
	 * the iterator starts above the maximum and walks down. It is served by the kernel,
	 * and the rows must be the Java rows in the same order.
	 */
	@Test
	public void testBackwardStartIsServedByKernel() throws IOException {
		Table table = newIndexedLongTable("backward", 100, 100);

		LongField min = new LongField(10);
		LongField max = new LongField(19);

		List<Long> javaRows = previousRows(table, min, max);
		assertEquals(List.of(19L, 18L, 17L, 16L, 15L, 14L, 13L, 12L, 11L, 10L), javaRows);

		long unsupportedBefore = NativeIndexFieldIterator.unsupportedIterators();
		long servedBefore = NativeIndexFieldIterator.servedRows();

		assertEquals(javaRows, previousRowsWithKernel(table, min, max));
		assertEquals("a backward scan is served by the kernel", servedBefore + 10,
			NativeIndexFieldIterator.servedRows());
		assertEquals("no refusal for a backward scan", unsupportedBefore,
			NativeIndexFieldIterator.unsupportedIterators());
	}

	/**
	 * The same translation has to hold downward: negative index values sit above the
	 * non-negative ones in raw bytes but below them in numeric order.
	 */
	@Test
	public void testBackwardStartAcrossZeroMatchesJava() throws IOException {
		Table table = newIndexedLongTable("backwardZero",
			new long[] { -50, -7, -3, -1, 0, 2, 3, 40 });

		List<Long> javaRows = previousRows(table, new LongField(-7), new LongField(3));
		assertEquals(List.of(3L, 2L, 0L, -1L, -3L, -7L), javaRows);
		assertEquals(javaRows, previousRowsWithKernel(table, new LongField(-7),
			new LongField(3)));
	}

	/**
	 * A backward scan with no upper bound starts at the last row of the table.
	 */
	@Test
	public void testBackwardOpenEndedMatchesJava() throws IOException {
		Table table = newIndexedLongTable("backwardOpen",
			new long[] { -50, -7, -3, -1, 0, 2, 3, 40 });

		List<Long> javaRows = previousRows(table, new LongField(2), null);
		assertEquals(List.of(40L, 3L, 2L), javaRows);
		assertEquals(javaRows, previousRowsWithKernel(table, new LongField(2), null));

		List<Long> allRows = previousRows(table, null, null);
		assertEquals(List.of(40L, 3L, 2L, 0L, -1L, -3L, -7L, -50L), allRows);
		assertEquals(allRows, previousRowsWithKernel(table, null, null));
	}

	/**
	 * Turning around mid-scan hands out the neighbour of the current row, never the row
	 * itself and never the start of the range.
	 * <p>
	 * This is a deliberate divergence from {@link FieldIndexTable.IndexFieldIterator},
	 * which caches its pending row in {@code hasNext}/{@code hasPrev} flags and therefore
	 * repeats the current row on the first step after a turnaround. A caller that drives
	 * one direction per iterator - which is what the address index does - cannot observe
	 * either behaviour, so the kernel keeps the stream semantics.
	 */
	@Test
	public void testDirectionTurnaroundContinuesWithNeighbour() throws IOException {
		Table table = newIndexedLongTable("turnaround",
			new long[] { -50, -7, -3, -1, 0, 2, 3, 40 });

		// up, up, up, down, down, up, down
		long unsupportedBefore = NativeIndexFieldIterator.unsupportedIterators();
		List<Long> kernelRows = mixedRows(table, false);
		assertEquals(List.of(-50L, -7L, -3L, -7L, -50L, -7L, -50L), kernelRows);

		assertTrue("a turnaround reopens the cursor rather than restarting",
			NativeIndexFieldIterator.turnarounds() > 0);
		assertEquals("turning around is not a refusal", unsupportedBefore,
			NativeIndexFieldIterator.unsupportedIterators());
	}

	/**
	 * Deletes must be visible to the kernel stream, because they only touch the Java
	 * index table which the kernel reads.
	 */
	@Test
	public void testIndexRowsFollowDeletes() throws IOException {
		Table table = newIndexedLongTable("deletes", 60, 60);

		long txId = dbh.startTransaction();
		for (int value = 0; value < 60; value += 2) {
			table.deleteRecord(1000L + value);
		}
		dbh.endTransaction(txId, true);

		List<Long> javaRows = rows(table);
		assertEquals(30, javaRows.size());
		assertEquals(javaRows, rowsWithKernel(table));
	}

	/* ==================== primary-key stream (LS-2b M1) ==================== */

	/**
	 * The Comment History shape: {@code table.indexIterator(col, field, field, true)}
	 * walks one address value. The kernel primary-key stream must hand out every
	 * record at that address, one primary key per record and with no de-duplication,
	 * in exactly the Java order; the kernel must count every row it served.
	 */
	@Test
	public void testPrimaryKeyStreamMatchesJavaForSameAddressForward() throws IOException {
		Table table = newIndexedLongTable("primaryForward",
			new long[] { 100L, 200L, 100L, 300L, 100L, 200L });

		LongField address = new LongField(100L);
		List<Long> javaKeys = primaryKeys(table, address, address, true);
		assertEquals(List.of(1000L, 1002L, 1004L), javaKeys);

		long servedBefore = NativeIndexFieldIterator.servedRows();
		long fallbackBefore = NativeIndexFieldIterator.fallbackWarnings();
		long unsupportedBefore = NativeIndexFieldIterator.unsupportedIterators();

		List<Long> kernelKeys = primaryKeysWithKernel(table, address, address, true);

		assertEquals(javaKeys, kernelKeys);
		assertEquals("kernel yields one primary key per record, without collapsing",
			3L, NativeIndexFieldIterator.servedRows() - servedBefore);
		assertEquals("no fallback for a fixed-width primary-key stream", fallbackBefore,
			NativeIndexFieldIterator.fallbackWarnings());
		assertEquals("a fixed-width primary-key stream is not unsupported", unsupportedBefore,
			NativeIndexFieldIterator.unsupportedIterators());
	}

	/**
	 * Backward form of the primary-key stream ({@code atStart=false}): Comment
	 * History does not use it - it always calls {@code indexIterator(col, field,
	 * field, true)} - but {@code keyIterator(..., false)} shares the same kernel
	 * path, starting at the maximum and stepping down. Prove that path too.
	 */
	@Test
	public void testPrimaryKeyStreamMatchesJavaBackward() throws IOException {
		Table table = newIndexedLongTable("primaryBackward",
			new long[] { 100L, 200L, 100L, 300L, 100L, 200L });

		LongField address = new LongField(100L);
		List<Long> javaKeys = primaryKeys(table, address, address, false);
		assertEquals(List.of(1004L, 1002L, 1000L), javaKeys);

		long servedBefore = NativeIndexFieldIterator.servedRows();
		long fallbackBefore = NativeIndexFieldIterator.fallbackWarnings();
		long unsupportedBefore = NativeIndexFieldIterator.unsupportedIterators();

		List<Long> kernelKeys = primaryKeysWithKernel(table, address, address, false);

		assertEquals(javaKeys, kernelKeys);
		assertEquals("kernel yields one primary key per record, without collapsing",
			3L, NativeIndexFieldIterator.servedRows() - servedBefore);
		assertEquals("no fallback for a fixed-width primary-key stream", fallbackBefore,
			NativeIndexFieldIterator.fallbackWarnings());
		assertEquals("a fixed-width primary-key stream is not unsupported", unsupportedBefore,
			NativeIndexFieldIterator.unsupportedIterators());
	}

	/* ==================== keyIteratorBefore/After (LS-2b M1 closeout) ==================== */

	@FunctionalInterface
	private interface KeyIteratorSource {
		DBFieldIterator get() throws IOException;
	}

	private List<Long> collectKeyIterator(boolean kernel, KeyIteratorSource source, boolean forward)
			throws IOException {
		System.setProperty(NativeIndexFieldIterator.ENABLED_PROPERTY, Boolean.toString(kernel));
		DBFieldIterator it = source.get();
		List<Long> out = new ArrayList<>();
		if (forward) {
			while (it.hasNext()) {
				out.add(((LongField) it.next()).getLongValue());
			}
		}
		else {
			while (it.hasPrevious()) {
				out.add(((LongField) it.previous()).getLongValue());
			}
		}
		return out;
	}

	private void assertKernelMatchesJava(String tag, Table table, int column, LongField start)
			throws IOException {
		assertKernelMatchesJava(tag, table, column, start, null);
	}

	private void assertKernelMatchesJava(String tag, Table table, int column, LongField start,
			LongField primaryKey) throws IOException {
		KeyIteratorSource beforeSource;
		KeyIteratorSource afterSource;
		if (primaryKey == null) {
			beforeSource = () -> table.indexKeyIteratorBefore(column, start);
			afterSource = () -> table.indexKeyIteratorAfter(column, start);
		}
		else {
			beforeSource = () -> table.indexKeyIteratorBefore(column, start, primaryKey);
			afterSource = () -> table.indexKeyIteratorAfter(column, start, primaryKey);
		}
		for (boolean forward : new boolean[] { true, false }) {
			List<Long> javaBefore = collectKeyIterator(false, beforeSource, forward);
			List<Long> javaAfter = collectKeyIterator(false, afterSource, forward);
			String step = tag + (forward ? " forward" : " backward");

			long served = NativeIndexFieldIterator.servedRows();
			long fallback = NativeIndexFieldIterator.fallbackWarnings();
			assertEquals(step + ": before must match Java", javaBefore,
				collectKeyIterator(true, beforeSource, forward));
			assertEquals(step + ": after must match Java", javaAfter,
				collectKeyIterator(true, afterSource, forward));
			assertTrue(step + ": both scans must be served by the kernel",
				NativeIndexFieldIterator.servedRows() > served);
			assertEquals(step + ": the two scans must not fall back to Java", fallback,
				NativeIndexFieldIterator.fallbackWarnings());
		}
	}

	/**
	 * The four keyIteratorBefore/After overloads must give the kernel the same
	 * before/after and boundary semantics as the Java PrimaryKeyIterator.
	 */
	@Test
	public void testKeyIteratorBeforeAfterFieldMatchesJava() throws IOException {
		Table table = newIndexedLongTable("keyBeforeAfterField",
			new long[] { -50, -7, -3, -1, 0, 2, 3, 40 });
		assertKernelMatchesJava("middle", table, 0, new LongField(0));
		assertKernelMatchesJava("lowest", table, 0, new LongField(-50));
		assertKernelMatchesJava("highest", table, 0, new LongField(40));
		assertKernelMatchesJava("empty", table, 0, new LongField(1));
	}

	/**
	 * The two-primary-key overloads sit just before/after one exact index row,
	 * including a primary key with no row of its own.
	 */
	@Test
	public void testKeyIteratorBeforeAfterFieldPrimaryKeyMatchesJava() throws IOException {
		Table table = newIndexedLongTable("keyBeforeAfterPk",
			new long[] { -50, -7, -3, -1, 0, 2, 3, 40 });
		LongField start = new LongField(0);
		assertKernelMatchesJava("present", table, 0, start, new LongField(1004L));
		assertKernelMatchesJava("missing", table, 0, start, new LongField(1003L));
		assertKernelMatchesJava("first", table, 0, new LongField(-50), new LongField(1000L));
		assertKernelMatchesJava("last", table, 0, new LongField(40), new LongField(1007L));
	}

	/**
	 * Variable-length indexed values have no fixed-width key; all four overloads
	 * must count the refusal and leave the scan to Java.
	 */
	@Test
	public void testKeyIteratorBeforeAfterVariableLengthStaysOnJava() throws IOException {
		long txId = dbh.startTransaction();
		Table table = DBTestUtils.createLongKeyTable(dbh, "varlenKeys", DBTestUtils.SINGLE_STRING,
			true, false);
		for (int i = 0; i < 5; i++) {
			DBRecord rec = table.getSchema().createRecord(1000L + i);
			rec.setString(0, "row-" + i);
			table.putRecord(rec);
		}
		dbh.endTransaction(txId, true);

		StringField start = new StringField("row-2");

		System.setProperty(NativeIndexFieldIterator.ENABLED_PROPERTY, "false");
		List<Long> javaBefore = collectKeyIterator(false,
			() -> table.indexKeyIteratorBefore(0, start), false);
		List<Long> javaAfter = collectKeyIterator(false,
			() -> table.indexKeyIteratorAfter(0, start), false);
		List<Long> javaBeforePk = collectKeyIterator(false,
			() -> table.indexKeyIteratorBefore(0, start, new LongField(1002L)), false);
		List<Long> javaAfterPk = collectKeyIterator(false,
			() -> table.indexKeyIteratorAfter(0, start, new LongField(1003L)), false);

		long unsupported = NativeIndexFieldIterator.unsupportedIterators();
		long served = NativeIndexFieldIterator.servedRows();
		assertEquals("before must leave variable-length keys to Java", javaBefore,
			collectKeyIterator(true, () -> table.indexKeyIteratorBefore(0, start), false));
		assertEquals(javaAfter,
			collectKeyIterator(true, () -> table.indexKeyIteratorAfter(0, start), false));
		assertEquals(javaBeforePk,
			collectKeyIterator(true,
				() -> table.indexKeyIteratorBefore(0, start, new LongField(1002L)), false));
		assertEquals(javaAfterPk,
			collectKeyIterator(true,
				() -> table.indexKeyIteratorAfter(0, start, new LongField(1003L)), false));
		assertEquals(4, NativeIndexFieldIterator.unsupportedIterators() - unsupported);
		assertEquals("the kernel must not have served a variable-length row", served,
			NativeIndexFieldIterator.servedRows());
	}
	/* ==================== DA150 construction-time open failure ==================== */

	/**
	 * DA150/DA149 shape (DA155 wording): the index root page is already
	 * borrowed (locked) via the native BufferMgr, so a kernel cursor open
	 * fails with Locked buffer (-101). DA155 removed the eager prime: the
	 * failure now surfaces on the first advance, where the DA151 wrapper
	 * counts exactly one fallback and rebuilds the Java stream (zero rows
	 * handed out, so the replay is continuous). The borrowed page is held
	 * across construction AND the first advance here: the lazy open fails
	 * Locked, the wrapper rebuilds the Java stream, and the caller still
	 * sees the exact rows with no kernel rows counted. (The Java rebuild
	 * opens the same root page, so it is released the moment the advance
	 * has triggered the fallback.)
	 */
	@Test
	public void testPrimaryKeyConstructionFallsBackWhenRootPageBorrowed() throws IOException {
		Table table = newIndexedLongTable("borrowedPrimary",
			new long[] { 100L, 200L, 100L, 300L, 100L, 200L });
		LongField address = new LongField(100L);

		int rootId = primaryIndexRootBufferId(table);
		assertTrue("index backing table must have a root", rootId >= 0);
		long servedBefore = NativeIndexFieldIterator.servedRows();
		long fallbackBefore = NativeIndexFieldIterator.fallbackWarnings();

		System.setProperty(NativeIndexFieldIterator.ENABLED_PROPERTY, "true");
		DataBuffer borrowed = dbh.getBufferMgr().getBuffer(rootId);
		DBFieldIterator it;
		try {
			it = table.indexKeyIterator(0, address, address, true);
			assertEquals("no fallback may be counted before the first advance (DA155 lazy open)",
				fallbackBefore, NativeIndexFieldIterator.fallbackWarnings());
			try {
				it.hasNext();
				fail("first advance under a borrowed root must surface Locked buffer");
			}
			catch (IOException e) {
				assertTrue("failure must be the kernel Locked buffer: " + e.getMessage(),
					e.getMessage() != null && e.getMessage().contains("Locked buffer"));
			}
		}
		finally {
			dbh.getBufferMgr().releaseBuffer(borrowed);
		}
		assertEquals("the failed first advance must fall back exactly once",
			fallbackBefore + 1, NativeIndexFieldIterator.fallbackWarnings());
		System.setProperty(NativeIndexFieldIterator.ENABLED_PROPERTY, "false");
		it = table.indexKeyIterator(0, address, address, true);

		List<Long> out = new ArrayList<>();
		while (it.hasNext()) {
			out.add(((LongField) it.next()).getLongValue());
		}
		assertEquals(List.of(1000L, 1002L, 1004L), out);
		assertEquals("the fallback Java iterator must not count kernel rows", servedBefore,
			NativeIndexFieldIterator.servedRows());
	}

	@Test
	public void testIndexFieldConstructionFallsBackWhenRootPageBorrowed() throws IOException {
		Table table = newIndexedLongTable("borrowedIndexField", new long[] { 3, 1, 3, 2 });

		int rootId = primaryIndexRootBufferId(table);
		assertTrue("index backing table must have a root", rootId >= 0);
		long servedBefore = NativeIndexFieldIterator.servedRows();
		long fallbackBefore = NativeIndexFieldIterator.fallbackWarnings();

		System.setProperty(NativeIndexFieldIterator.ENABLED_PROPERTY, "true");
		DataBuffer borrowed = dbh.getBufferMgr().getBuffer(rootId);
		DBFieldIterator it;
		try {
			it = table.indexFieldIterator(0);
			assertEquals("no fallback may be counted before the first advance (DA155 lazy open)",
				fallbackBefore, NativeIndexFieldIterator.fallbackWarnings());
			try {
				it.hasNext();
				fail("first advance under a borrowed root must surface Locked buffer");
			}
			catch (IOException e) {
				assertTrue("failure must be the kernel Locked buffer: " + e.getMessage(),
					e.getMessage() != null && e.getMessage().contains("Locked buffer"));
			}
		}
		finally {
			dbh.getBufferMgr().releaseBuffer(borrowed);
		}
		assertEquals("the failed first advance must fall back exactly once",
			fallbackBefore + 1, NativeIndexFieldIterator.fallbackWarnings());
		System.setProperty(NativeIndexFieldIterator.ENABLED_PROPERTY, "false");
		it = table.indexFieldIterator(0);

		List<Long> out = new ArrayList<>();
		while (it.hasNext()) {
			out.add(((LongField) it.next()).getLongValue());
		}
		assertEquals(List.of(1L, 2L, 3L), out);
		assertEquals("the fallback Java iterator must not count kernel rows", servedBefore,
			NativeIndexFieldIterator.servedRows());
	}

	@Test
	public void testSingleValueKeyConstructionFallsBackWhenRootPageBorrowed() throws IOException {
		Table table = newIndexedLongTable("borrowedSingleValue",
			new long[] { 100L, 200L, 100L, 300L, 100L, 200L });
		LongField start = new LongField(100L);

		int rootId = primaryIndexRootBufferId(table);
		assertTrue("index backing table must have a root", rootId >= 0);
		long servedBefore = NativeIndexFieldIterator.servedRows();
		long fallbackBefore = NativeIndexFieldIterator.fallbackWarnings();

		System.setProperty(NativeIndexFieldIterator.ENABLED_PROPERTY, "true");
		DataBuffer borrowed = dbh.getBufferMgr().getBuffer(rootId);
		DBFieldIterator it;
		try {
			it = table.indexKeyIteratorBefore(0, start);
			assertEquals("no fallback may be counted before the first advance (DA155 lazy open)",
				fallbackBefore, NativeIndexFieldIterator.fallbackWarnings());
			try {
				it.hasNext();
				fail("first advance under a borrowed root must surface Locked buffer");
			}
			catch (IOException e) {
				assertTrue("failure must be the kernel Locked buffer: " + e.getMessage(),
					e.getMessage() != null && e.getMessage().contains("Locked buffer"));
			}
		}
		finally {
			dbh.getBufferMgr().releaseBuffer(borrowed);
		}
		assertEquals("the failed first advance must fall back exactly once",
			fallbackBefore + 1, NativeIndexFieldIterator.fallbackWarnings());
		System.setProperty(NativeIndexFieldIterator.ENABLED_PROPERTY, "false");
		it = table.indexKeyIteratorBefore(0, start);

		List<Long> out = new ArrayList<>();
		while (it.hasNext()) {
			out.add(((LongField) it.next()).getLongValue());
		}
		// A before stream starts at the value and walks up through every larger
		// indexed value too: 100 -> {1000,1002,1004}, 200 -> {1001,1005}, 300 -> {1003}.
		assertEquals(List.of(1000L, 1002L, 1004L, 1001L, 1005L, 1003L), out);
		assertEquals("the fallback Java iterator must not count kernel rows", servedBefore,
			NativeIndexFieldIterator.servedRows());
	}

	/* ==================== DA151 consume-time fallback ==================== */

	/**
	 * Scriptable {@link DBFieldIterator} stub standing in for the native
	 * iterator inside {@link NativeFallbackFieldIterator}: it replays a
	 * fixed prefix of real values, then fails every later call with the
	 * Locked-buffer message the kernel cursor open produces. A genuine
	 * consume-time failure cannot be staged on a real table through
	 * FieldIndexTable (the Java fallback needs the same root page a
	 * borrowed page would block) - the wrapper contract is therefore
	 * tested directly here; the borrowed-page tests above (whose first
	 * advance now lands on the same wrapper contract) plus the probe
	 * legs are the integration evidence.
	 */
	private static final class ScriptedFailingIterator implements DBFieldIterator {
		private final List<Field> script = new ArrayList<>();
		private final int failAt; // script index whose next()/previous() call throws
		private int pos;          // handed-out count
		private boolean hasNextPending;
		private boolean hasPrevPending;

		ScriptedFailingIterator(List<Field> script, int failAt) {
			this.script.addAll(script);
			this.failAt = failAt;
		}

		private IOException locked() {
			return new IOException(
				"gn_table_raw_iter_open failed: error -101: Locked buffer: 68");
		}

		@Override
		public boolean hasNext() throws IOException {
			if (pos >= failAt) {
				throw locked();
			}
			hasNextPending = pos < script.size();
			return hasNextPending;
		}

		@Override
		public boolean hasPrevious() throws IOException {
			if (pos >= failAt) {
				throw locked();
			}
			hasPrevPending = pos > 0;
			return hasPrevPending;
		}

		@Override
		public Field next() throws IOException {
			if (pos >= failAt) {
				throw locked();
			}
			if (!hasNextPending && !hasNext()) {
				return null;
			}
			hasNextPending = false;
			hasPrevPending = false;
			return script.get(pos++);
		}

		@Override
		public Field previous() throws IOException {
			if (pos >= failAt) {
				throw locked();
			}
			if (!hasPrevPending && !hasPrevious()) {
				return null;
			}
			hasNextPending = false;
			hasPrevPending = false;
			return script.get(--pos);
		}

		@Override
		public boolean delete() {
			return false;
		}
	}

	/**
	 * DA151: the native stream hands out two rows and then fails with
	 * Locked buffer (the probe's consume-time position() reopen). The
	 * wrapper must count exactly one fallback and silently replay the
	 * two handed-out rows onto the fresh Java iterator, so the caller
	 * sees the exact Java sequence - no repeats, no gaps.
	 */
	@Test
	public void testWrapperFallsBackMidStreamAndSkipsHandedOutRows() throws IOException {
		Table table = newIndexedLongTable("wrapMidStream", new long[] { 10, 20, 30, 40, 50 });
		List<Long> javaRows = rows(table);
		assertEquals(List.of(10L, 20L, 30L, 40L, 50L), javaRows);

		// The stub hands out the first two Java values, then dies.
		List<Field> script = new ArrayList<>();
		for (Long value : javaRows.subList(0, 2)) {
			script.add(new LongField(value));
		}

		long fallbackBefore = NativeIndexFieldIterator.fallbackWarnings();
		boolean[] factoryUsed = { false };
		DBFieldIterator wrapper = new NativeFallbackFieldIterator(
			new ScriptedFailingIterator(script, 2), () -> {
				factoryUsed[0] = true;
				// Same query the production factory builds for this shape.
				System.setProperty(NativeIndexFieldIterator.ENABLED_PROPERTY, "false");
				return table.indexFieldIterator(null, null, true, 0);
			});

		List<Long> out = new ArrayList<>();
		while (wrapper.hasNext()) {
			out.add(((LongField) wrapper.next()).getLongValue());
		}

		assertEquals("consume-time fallback must reproduce the exact Java sequence",
			javaRows, out);
		assertTrue("the Java factory must have been consulted", factoryUsed[0]);
		assertEquals("exactly one fallback must be counted", fallbackBefore + 1,
			NativeIndexFieldIterator.fallbackWarnings());
	}

	/**
	 * DA151 dominant case: the very first advance fails before any row
	 * was handed out (the lazy DA155 open found the root page taken).
	 * Nothing to replay -
	 * the wrapper retries the same call on the Java iterator.
	 */
	@Test
	public void testWrapperZeroRowsFailureFallsBack() throws IOException {
		Table table = newIndexedLongTable("wrapZeroRows", new long[] { 10, 20, 30, 40, 50 });
		List<Long> javaRows = rows(table);

		long fallbackBefore = NativeIndexFieldIterator.fallbackWarnings();
		boolean[] factoryUsed = { false };
		DBFieldIterator wrapper = new NativeFallbackFieldIterator(
			new ScriptedFailingIterator(new ArrayList<>(), 0), () -> {
				factoryUsed[0] = true;
				System.setProperty(NativeIndexFieldIterator.ENABLED_PROPERTY, "false");
				return table.indexFieldIterator(null, null, true, 0);
			});

		List<Long> out = new ArrayList<>();
		while (wrapper.hasNext()) {
			out.add(((LongField) wrapper.next()).getLongValue());
		}

		assertEquals("zero-row failure must still yield the exact Java sequence",
			javaRows, out);
		assertTrue("the Java factory must have been consulted", factoryUsed[0]);
		assertEquals("exactly one fallback must be counted", fallbackBefore + 1,
			NativeIndexFieldIterator.fallbackWarnings());
	}

	/**
	 * Index backing root via reflection (Table.secondaryIndexes is private).
	 */
	private int primaryIndexRootBufferId(Table table) throws IOException {
		try {
			java.lang.reflect.Field f = Table.class.getDeclaredField("secondaryIndexes");
			f.setAccessible(true);
			Object ht = f.get(table);
			Object idx = ht.getClass().getMethod("get", int.class).invoke(ht, 0);
			java.lang.reflect.Field itf = IndexTable.class.getDeclaredField("indexTable");
			itf.setAccessible(true);
			Table backing = (Table) itf.get(idx);
			return backing.getRootBufferId();
		}
		catch (ReflectiveOperationException e) {
			throw new IOException("cannot locate index backing root", e);
		}
	}


	/* ==================== variable-width index (0x34) ==================== */

	/**
	 * A variable-length indexed column is not a kernel scan in M1: the call must behave
	 * exactly like Java (which refuses such columns) and be counted as unsupported.
	 */
	@Test
	public void testVariableLengthIndexStaysOnJava() throws IOException {
		long txId = dbh.startTransaction();
		Table table = DBTestUtils.createLongKeyTable(dbh, "varlen", DBTestUtils.SINGLE_STRING, true,
			false);
		for (int i = 0; i < 5; i++) {
			DBRecord rec = table.getSchema().createRecord(1000L + i);
			rec.setString(0, "row-" + i);
			table.putRecord(rec);
		}
		dbh.endTransaction(txId, true);

		long unsupported = NativeIndexFieldIterator.unsupportedIterators();
		long servedBefore = NativeIndexFieldIterator.servedRows();
		System.setProperty(NativeIndexFieldIterator.ENABLED_PROPERTY, "true");
		try {
			table.indexFieldIterator(0).hasNext();
			fail("Java refuses variable-length index columns; the kernel path must not hide it");
		}
		catch (UnsupportedOperationException expected) {
			// the same failure the Java iterator produces
		}
		assertEquals(1, NativeIndexFieldIterator.unsupportedIterators() - unsupported);
		assertEquals("the kernel must not have served a variable-length row", servedBefore,
			NativeIndexFieldIterator.servedRows());
	}

	/**
	 * A fresh iterator that starts below its minimum row has nothing behind it: callers
	 * rely on {@code hasPrevious()} being false there, and on {@code previous()} handing
	 * out nothing. A range-advancing caller uses exactly that to tell "not started yet"
	 * from "walked past the first row".
	 *
	 * @throws IOException if the iterator fails
	 */
	@Test
	public void testFreshIteratorSitsBeforeItsFirstRow() throws IOException {
		Table table = newIndexedLongTable("before-first", 4, 2);
		System.setProperty(NativeIndexFieldIterator.ENABLED_PROPERTY, "true");
		DBFieldIterator it = table.indexFieldIterator(null, null, true, 0);
		assertFalse("a fresh forward iterator has nothing behind it", it.hasPrevious());
		assertNull("previous() must not hand out a row before the first one", it.previous());
		assertTrue("the first row is still ahead", it.hasNext());
		assertEquals(0L, ((LongField) it.next()).getLongValue());
	}

	/**
	 * The mirror case: an iterator that starts above its maximum row has nothing ahead
	 * of it, and the last row is still behind it.
	 *
	 * @throws IOException if the iterator fails
	 */
	@Test
	public void testFreshBackwardIteratorSitsAfterItsLastRow() throws IOException {
		Table table = newIndexedLongTable("after-last", 4, 2);
		System.setProperty(NativeIndexFieldIterator.ENABLED_PROPERTY, "true");
		DBFieldIterator it = table.indexFieldIterator(null, null, false, 0);
		assertFalse("a fresh backward iterator has nothing ahead of it", it.hasNext());
		assertNull("next() must not hand out a row after the last one", it.next());
		assertTrue("the last row is still behind", it.hasPrevious());
		assertEquals(1L, ((LongField) it.previous()).getLongValue());
	}

	/**
	 * The address index walks its key ranges by stepping each new range with
	 * {@code if (it.hasPrevious()) { it.previous(); }} and then reading upward. That
	 * idiom must not swallow the last row of the range it just entered.
	 *
	 * @throws IOException if the iterator fails
	 */
	@Test
	public void testRangeAdvanceIdiomKeepsEveryRow() throws IOException {
		Table table = newIndexedLongTable("range-advance", 6, 6);
		System.setProperty(NativeIndexFieldIterator.ENABLED_PROPERTY, "true");
		List<Long> out = new ArrayList<>();
		for (int range = 0; range < 3; range++) {
			DBFieldIterator it = table.indexFieldIterator(new LongField(range * 2L),
				new LongField(range * 2L + 1), true, 0);
			if (it.hasPrevious()) {
				it.previous();
			}
			while (it.hasNext()) {
				out.add(((LongField) it.next()).getLongValue());
			}
		}
		assertEquals(6, out.size());
		for (int i = 0; i < 6; i++) {
			assertEquals("row " + i, (long) i, (long) out.get(i));
		}
	}

	/* ==================== point queries (DA129) ==================== */

	/**
	 * A fixed-width point query must return every primary key carrying the
	 * value, in index order, from the kernel -- the scan iterator's
	 * one-row-per-value de-duplication cannot serve this shape.
	 */
	@Test
	public void testFindPrimaryKeysNativeMatchesJava() throws IOException {
		Table table = newIndexedLongTable("point", 120, 40); // values i%40, keys 1000+i

		List<Long> javaKeys = primaryKeys(table, new LongField(10));
		assertEquals(List.of(1010L, 1050L, 1090L), javaKeys);

		long pointBefore = NativeIndexFieldIterator.pointQueries();
		long fallbackBefore = NativeIndexFieldIterator.fallbackWarnings();
		List<Long> kernelKeys = primaryKeysWithKernel(table, new LongField(10));
		assertEquals(javaKeys, kernelKeys);
		assertEquals("the kernel must have answered the point query", pointBefore + 1,
			NativeIndexFieldIterator.pointQueries());
		assertEquals(fallbackBefore, NativeIndexFieldIterator.fallbackWarnings());
	}

	@Test
	public void testFindPrimaryKeysNativeNegativeValue() throws IOException {
		Table table = newIndexedLongTable("pointneg", new long[] { -7, -7, 3 });

		assertEquals(List.of(1000L, 1001L), primaryKeys(table, new LongField(-7)));
		assertEquals(List.of(1000L, 1001L),
			primaryKeysWithKernel(table, new LongField(-7)));
		assertEquals(List.of(1002L), primaryKeysWithKernel(table, new LongField(3)));
		assertEquals(List.of(), primaryKeysWithKernel(table, new LongField(99)));
	}

	/**
	 * DA130: a variable-length point query is served by the kernel too --
	 * exact-value rows only, never prefix neighbours -- and a value long
	 * enough to truncate in the stored key (64 chars) is settled by the
	 * primary-record recheck, exactly as on the Java path.
	 */
	@Test
	public void testFindPrimaryKeysVariableNativeMatchesJava() throws IOException {
		// A truncated index key is 64 chars plus the primary key, which the
		// shared 256-byte fixture buffers cannot hold (max key 54): this
		// test carries its own large-buffer handle.
		DBHandle bigDbh = new DBHandle(4096, CACHE_SIZE);
		try {
			long txId = bigDbh.startTransaction();
			Table table = DBTestUtils.createLongKeyTable(bigDbh, "varpoint",
				DBTestUtils.SINGLE_STRING, true, false);
			String[] values = { "row-0", "row-1", "row-2", "row-20", "row-2", "row-2x",
				"x".repeat(70), "x".repeat(69) + "y" };
			for (int i = 0; i < values.length; i++) {
				DBRecord rec = table.getSchema().createRecord(1000L + i);
				rec.setString(0, values[i]);
				table.putRecord(rec);
			}
			bigDbh.endTransaction(txId, true);

			// Prefix neighbours share text but not the value: only exact rows qualify.
			assertEquals(primaryKeys(table, new StringField("row-2")),
				primaryKeysWithKernel(table, new StringField("row-2")));
			assertEquals(List.of(1002L, 1004L),
				primaryKeysWithKernel(table, new StringField("row-2")));
			assertEquals(List.of(1003L),
				primaryKeysWithKernel(table, new StringField("row-20")));

			// Both long values truncate to the same stored 64-char key; the
			// recheck must keep exactly the row whose record really matches.
			long points = NativeIndexFieldIterator.pointQueries();
			assertEquals(List.of(1006L),
				primaryKeysWithKernel(table, new StringField("x".repeat(70))));
			assertEquals(List.of(1007L),
				primaryKeysWithKernel(table, new StringField("x".repeat(69) + "y")));
			assertEquals("both truncated queries were kernel-served", points + 2,
				NativeIndexFieldIterator.pointQueries());
		}
		finally {
			bigDbh.close();
		}
	}

	/**
	 * DA158: with the switch on by default the kernel row path must stay
	 * inert under a Java BufferMgr (no native handle): point queries fall
	 * back to the Java B-tree whole instead of failing the caller.
	 */
	@Test
	public void testFindPrimaryKeysFallsBackOnJavaBufferMgr() throws IOException {
		String savedNativeSwitch = System.getProperty(NATIVE_SWITCH);
		String savedManagedSwitch = System.getProperty(NATIVE_MANAGED_SWITCH);
		System.setProperty(NATIVE_SWITCH, "false");
		System.setProperty(NATIVE_MANAGED_SWITCH, "false");
		DBHandle javaDbh = null;
		try {
			javaDbh = new DBHandle(BUFFER_SIZE, CACHE_SIZE);
			assertEquals(0L, javaDbh.getBufferMgr().getNativeHandle());
			System.setProperty(NativeIndexFieldIterator.ENABLED_PROPERTY, "true");

			long txId = javaDbh.startTransaction();
			Table table = DBTestUtils.createLongKeyTable(javaDbh, "javapoint",
				DBTestUtils.SINGLE_LONG, true, false);
			long[] values = { 100L, 200L, 100L, 300L, 100L, 200L };
			for (int i = 0; i < values.length; i++) {
				DBRecord rec = table.getSchema().createRecord(1000L + i);
				rec.setLongValue(0, values[i]);
				table.putRecord(rec);
			}
			javaDbh.endTransaction(txId, true);

			assertEquals(List.of(1000L, 1002L, 1004L),
				primaryKeysWithKernel(table, new LongField(100L)));
			assertEquals(3, table.findRecords(new LongField(100L), 0).length);
		}
		finally {
			System.setProperty(NativeIndexFieldIterator.ENABLED_PROPERTY, "false");
			if (javaDbh != null) {
				javaDbh.close();
			}
			restore(NATIVE_SWITCH, savedNativeSwitch);
			restore(NATIVE_MANAGED_SWITCH, savedManagedSwitch);
		}
	}

	/**
	 * DA134: with the switch on, primary-table writes maintain the
	 * variable-length index in the kernel; point queries (also kernel)
	 * and the Java path must agree afterwards, including after a routed
	 * delete.
	 */
	@Test
	public void testNativeMaintenanceVariableIndexRoundtrip() throws IOException {
		long txId = dbh.startTransaction();
		Table table = DBTestUtils.createLongKeyTable(dbh, "maint", DBTestUtils.SINGLE_STRING,
			true, false);
		dbh.endTransaction(txId, true);

		System.setProperty(NativeIndexFieldIterator.ENABLED_PROPERTY, "true");
		long writes0 = NativeIndexFieldIterator.maintenanceWrites();
		txId = dbh.startTransaction();
		for (int i = 0; i < 5; i++) {
			DBRecord rec = table.getSchema().createRecord(1000L + i);
			rec.setString(0, "row-" + i);
			table.putRecord(rec);
		}
		dbh.endTransaction(txId, true);
		assertEquals("every index add went to the kernel", writes0 + 5,
			NativeIndexFieldIterator.maintenanceWrites());
		assertEquals(List.of(1002L), primaryKeysWithKernel(table, new StringField("row-2")));
		assertEquals(List.of(1002L), primaryKeys(table, new StringField("row-2")));

		// primaryKeys() above switched the property off; delete must route again.
		System.setProperty(NativeIndexFieldIterator.ENABLED_PROPERTY, "true");
		txId = dbh.startTransaction();
		table.deleteRecord(1002L);
		dbh.endTransaction(txId, true);
		assertEquals("the delete went to the kernel too (fallback=" +
			NativeIndexFieldIterator.fallbackWarnings() + ")", writes0 + 6,
			NativeIndexFieldIterator.maintenanceWrites());
		assertEquals(List.of(), primaryKeysWithKernel(table, new StringField("row-2")));
		assertEquals(List.of(), primaryKeys(table, new StringField("row-2")));
		assertEquals(List.of(1003L), primaryKeysWithKernel(table, new StringField("row-3")));
	}

	/**
	 * DA135: fixed-width (0x33) index maintenance routes to the kernel too --
	 * adds through the primary table land in the kernel index, point queries
	 * agree on both paths, and a routed delete removes exactly its entry.
	 */
	@Test
	public void testNativeMaintenanceFixedIndexRoundtrip() throws IOException {
		Table table = newIndexedLongTable("maintfixed", 120, 40); // values i%40, keys 1000+i

		List<Long> baseline = primaryKeys(table, new LongField(7)); // Java-maintained
		assertEquals(List.of(1007L, 1047L, 1087L), baseline);

		System.setProperty(NativeIndexFieldIterator.ENABLED_PROPERTY, "true");
		long writes0 = NativeIndexFieldIterator.maintenanceWrites();
		long txId = dbh.startTransaction();
		for (int i = 0; i < 5; i++) {
			DBRecord rec = table.getSchema().createRecord(2000L + i);
			rec.setLongValue(0, 7);
			table.putRecord(rec);
		}
		dbh.endTransaction(txId, true);
		assertEquals("every fixed-width add went to the kernel", writes0 + 5,
			NativeIndexFieldIterator.maintenanceWrites());

		// Index order is by primary key within the value: baseline then 2000s.
		List<Long> sorted = new ArrayList<>(baseline);
		sorted.addAll(List.of(2000L, 2001L, 2002L, 2003L, 2004L));
		assertEquals(sorted, primaryKeysWithKernel(table, new LongField(7)));

		System.setProperty(NativeIndexFieldIterator.ENABLED_PROPERTY, "true");
		txId = dbh.startTransaction();
		table.deleteRecord(2002L);
		dbh.endTransaction(txId, true);
		assertEquals("the delete went to the kernel too", writes0 + 6,
			NativeIndexFieldIterator.maintenanceWrites());
		List<Long> afterDelete = new ArrayList<>(sorted);
		afterDelete.remove(Long.valueOf(2002L));
		assertEquals(afterDelete, primaryKeysWithKernel(table, new LongField(7)));
		assertEquals(afterDelete, primaryKeys(table, new LongField(7)));
	}

	/**
	 * DA140: the Int+Long index shape (0x32, the Symbols locator-hash index)
	 * routes maintenance too, with signed-int ordering -- negative values
	 * must land on the kernel side of the descent, not bytewise above the
	 * positives.
	 */
	@Test
	public void testNativeMaintenanceIntIndexRoundtrip() throws IOException {
		long txId = dbh.startTransaction();
		Table table = DBTestUtils.createLongKeyTable(dbh, "maintint", DBTestUtils.SINGLE_INT,
			true, false);
		dbh.endTransaction(txId, true);

		System.setProperty(NativeIndexFieldIterator.ENABLED_PROPERTY, "true");
		long writes0 = NativeIndexFieldIterator.maintenanceWrites();
		txId = dbh.startTransaction();
		int[] values = { -5, 10, -5, 0, 10, -100 };
		for (int i = 0; i < values.length; i++) {
			DBRecord rec = table.getSchema().createRecord(5000L + i);
			rec.setIntValue(0, values[i]);
			table.putRecord(rec);
		}
		dbh.endTransaction(txId, true);
		assertEquals("every int-index add went to the kernel", writes0 + values.length,
			NativeIndexFieldIterator.maintenanceWrites());
		assertEquals(List.of(5000L, 5002L),
			primaryKeysWithKernel(table, new IntField(-5)));
		assertEquals(List.of(5000L, 5002L), primaryKeys(table, new IntField(-5)));
		assertEquals(List.of(5001L, 5004L),
			primaryKeysWithKernel(table, new IntField(10)));

		System.setProperty(NativeIndexFieldIterator.ENABLED_PROPERTY, "true");
		txId = dbh.startTransaction();
		table.deleteRecord(5000L);
		dbh.endTransaction(txId, true);
		assertEquals("the delete went to the kernel too", writes0 + values.length + 1,
			NativeIndexFieldIterator.maintenanceWrites());
		assertEquals(List.of(5002L), primaryKeysWithKernel(table, new IntField(-5)));
		assertEquals(List.of(5002L), primaryKeys(table, new IntField(-5)));
	}

	/**
	 * DA136 full-file interop: kernel-maintained indexes (fixed + variable)
	 * saved to a real .bf file are read back by the Java B-tree after
	 * reopen; the kernel then maintains more entries on the reopened file
	 * and Java reads those too. This is the Phase 3 exit gate for routing.
	 */
	@Test
	public void testKernelMaintainedIndexSurvivesSaveReopenBothDirections()
			throws Exception {
		File dir = createTempDirectory("maint-reopen");
		BufferFileManager mgr = DBTestUtils.getBufferFileManager(dir, "maintdb");
		DBHandle fileDbh = new DBHandle(4096, CACHE_SIZE);
		try {
			long txId = fileDbh.startTransaction();
			Table fixed = DBTestUtils.createLongKeyTable(fileDbh, "fixedidx",
				DBTestUtils.SINGLE_LONG, true, false);
			Table variable = DBTestUtils.createLongKeyTable(fileDbh, "varidx",
				DBTestUtils.SINGLE_STRING, true, false);
			fileDbh.endTransaction(txId, true);

			System.setProperty(NativeIndexFieldIterator.ENABLED_PROPERTY, "true");
			long writes0 = NativeIndexFieldIterator.maintenanceWrites();
			txId = fileDbh.startTransaction();
			for (int i = 0; i < 30; i++) {
				DBRecord frec = fixed.getSchema().createRecord(2000L + i);
				frec.setLongValue(0, i % 3);
				fixed.putRecord(frec);
				DBRecord vrec = variable.getSchema().createRecord(3000L + i);
				vrec.setString(0, "row-" + (i % 5));
				variable.putRecord(vrec);
			}
			fileDbh.endTransaction(txId, true);
			assertEquals("both indexes maintained by the kernel", writes0 + 60,
				NativeIndexFieldIterator.maintenanceWrites());

			BufferFile bf = new LocalManagedBufferFile(fileDbh.getBufferSize(), mgr, -1);
			fileDbh.saveAs(bf, true, null);
			fileDbh.close();
			fileDbh = null;

			// Direction 1: Java reads what the kernel maintained.
			BufferFile rbfile = new LocalManagedBufferFile(mgr, true, -1, -1);
			fileDbh = new DBHandle(rbfile);
			Table fixed2 = fileDbh.getTable("fixedidx");
			Table variable2 = fileDbh.getTable("varidx");
			List<Long> expectedFixed1 = new ArrayList<>();
			List<Long> expectedVar2 = new ArrayList<>();
			for (int i = 0; i < 30; i++) {
				if (i % 3 == 1) {
					expectedFixed1.add(2000L + i);
				}
				if (i % 5 == 2) {
					expectedVar2.add(3000L + i);
				}
			}
			assertEquals(expectedFixed1, primaryKeys(fixed2, new LongField(1)));
			assertEquals(expectedVar2, primaryKeys(variable2, new StringField("row-2")));

			// Direction 2: kernel maintains more on the reopened file, Java re-reads.
			System.setProperty(NativeIndexFieldIterator.ENABLED_PROPERTY, "true");
			long writes1 = NativeIndexFieldIterator.maintenanceWrites();
			txId = fileDbh.startTransaction();
			DBRecord extraFixed = fixed2.getSchema().createRecord(4000L);
			extraFixed.setLongValue(0, 1);
			fixed2.putRecord(extraFixed);
			DBRecord extraVar = variable2.getSchema().createRecord(4001L);
			extraVar.setString(0, "row-2");
			variable2.putRecord(extraVar);
			fixed2.deleteRecord(2001L);
			fileDbh.endTransaction(txId, true);
			assertEquals("kernel maintained the reopened file too", writes1 + 3,
				NativeIndexFieldIterator.maintenanceWrites());

			// Fresh manager + fresh db name per save (the
			// DBFixedKeyIndexedTableTest pattern): file numbering restarts
			// per manager, so reusing "maintdb" collides with the still-open
			// reopened file.
			mgr = DBTestUtils.getBufferFileManager(dir, "maintdb2");
			BufferFile bf2 = new LocalManagedBufferFile(fileDbh.getBufferSize(), mgr, -1);
			fileDbh.saveAs(bf2, true, null);
			fileDbh.close();
			fileDbh = null;

			BufferFile rbfile2 = new LocalManagedBufferFile(mgr, true, -1, -1);
			fileDbh = new DBHandle(rbfile2);
			Table fixed3 = fileDbh.getTable("fixedidx");
			Table variable3 = fileDbh.getTable("varidx");
			List<Long> finalFixed = new ArrayList<>(expectedFixed1);
			finalFixed.remove(Long.valueOf(2001L));
			finalFixed.add(4000L);
			java.util.Collections.sort(finalFixed);
			assertEquals(finalFixed, primaryKeys(fixed3, new LongField(1)));
			List<Long> finalVar = new ArrayList<>(expectedVar2);
			finalVar.add(4001L);
			assertEquals(finalVar, primaryKeys(variable3, new StringField("row-2")));
		}
		finally {
			if (fileDbh != null) {
				fileDbh.close();
			}
			FileUtilities.deleteDir(dir);
		}
	}

	/**
	 * DA140 write-side decisive experiment: the identical seeded op
	 * sequence (puts incl. duplicates, updates as delete+put, deletes)
	 * applied to two small-buffer databases -- one Java-maintained, one
	 * kernel-maintained -- must converge to identical index contents.
	 * Small buffers force leaf splits and interior growth in both.
	 */
	@Test
	public void testMaintenanceWriteSideConvergesWithJava() throws Exception {
		java.util.Random rnd = new java.util.Random(42);
		List<long[]> ops = new ArrayList<>(); // {pk, kind, value} kind 0=put 1=delete
		boolean[] live = new boolean[400];
		for (int step = 0; step < 600; step++) {
			int pk = rnd.nextInt(400);
			if (!live[pk]) {
				ops.add(new long[] { pk, 0, rnd.nextInt(9) });
				live[pk] = true;
			}
			else if (rnd.nextBoolean()) {
				ops.add(new long[] { pk, 1, 0 });
				live[pk] = false;
			}
			else {
				ops.add(new long[] { pk, 1, 0 });
				ops.add(new long[] { pk, 0, rnd.nextInt(9) });
			}
		}

		Map<String, List<Long>> javaState = runOps(ops, false);
		Map<String, List<Long>> kernelState = runOps(ops, true);
		assertEquals("kernel-maintained indexes must converge with Java",
			javaState, kernelState);
	}

	private Map<String, List<Long>> runOps(List<long[]> ops, boolean kernelOn)
			throws Exception {
		System.setProperty(NativeIndexFieldIterator.ENABLED_PROPERTY,
			Boolean.toString(kernelOn));
		DBHandle own = new DBHandle(1024, CACHE_SIZE);
		try {
			long txId = own.startTransaction();
			Table fixed = DBTestUtils.createLongKeyTable(own, "convfixed",
				DBTestUtils.SINGLE_LONG, true, false);
			Table variable = DBTestUtils.createLongKeyTable(own, "convvar",
				DBTestUtils.SINGLE_STRING, true, false);
			own.endTransaction(txId, true);

			txId = own.startTransaction();
			for (long[] op : ops) {
				long pk = 5000 + op[0];
				if (op[1] == 0) {
					DBRecord frec = fixed.getSchema().createRecord(pk);
					frec.setLongValue(0, op[2]);
					fixed.putRecord(frec);
					DBRecord vrec = variable.getSchema().createRecord(pk);
					vrec.setString(0, "v" + op[2]);
					variable.putRecord(vrec);
				}
				else {
					fixed.deleteRecord(pk);
					variable.deleteRecord(pk);
				}
			}
			own.endTransaction(txId, true);

			Map<String, List<Long>> state = new TreeMap<>();
			for (long v = 0; v < 9; v++) {
				state.put("fixed=" + v, primaryKeyValues(fixed.findRecords(new LongField(v), 0)));
				state.put("var=v" + v,
					primaryKeyValues(variable.findRecords(new StringField("v" + v), 0)));
			}
			// Full distinct-value scan through the index iterator (fixed only:
			// the Java iterator itself refuses variable-length columns).
			state.put("fixedScan", collect(fixed.indexFieldIterator(0)));
			return state;
		}
		finally {
			own.close();
		}
	}

	/**
	 * LS-3 T2 decisive experiment: the three missing read/write interleaving case.
	 * One JVM, one small-buffer DBHandle and one indexed table are used for a fixed-seed
	 * stream of put/delete/update operations. After every round the same committed state is
	 * read back twice by flipping {@code ghidra.db.nativeL2IndexRow.enabled} in-process:
	 * once through the Java index iterators and once through the kernel index row path.
	 * Both paths are compared with a pure-Java expectation model across a full distinct-value
	 * scan, a bounded scan, a reverse scan, point queries and record-level index iterators.
	 * <p>
	 * If every round agrees, mechanism A ("native index iteration drops rows after writes")
	 * is excluded: a row written and committed in this JVM is immediately visible through
	 * the kernel path, including after buffer splits driven by the 256-byte fixture buffers.
	 * The remaining ON/OFF full-analysis digest divergence is then attributable to mechanism
	 * B, higher-level analysis timing decisions, not a missing native index entry. Any real
	 * mismatch fails this test with the round, operation count and set differences.
	 */
	@Test
	public void testInterleavedWritesAndKernelJavaReadbackAgree() throws IOException {
		final int keyCount = 400;
		final int valueCount = 12;
		final int rounds = 40;
		final int opsPerRound = 50;
		final long seed = 20261212L;
		final String label = "seed=" + seed + ", rounds=" + rounds + ", opsPerRound=" +
			opsPerRound + ", operations=" + (rounds * opsPerRound) + ", valueCount=" +
			valueCount;

		long txId = dbh.startTransaction();
		Table table = DBTestUtils.createLongKeyTable(dbh, "interleave", DBTestUtils.SINGLE_LONG,
			true, false);
		dbh.endTransaction(txId, true);

		Map<Long, Long> expected = new TreeMap<>();
		java.util.Random rnd = new java.util.Random(seed);
		long writes = 0;
		long deletes = 0;
		long kernelServedRowsBefore = NativeIndexFieldIterator.servedRows();
		long kernelPointQueriesBefore = NativeIndexFieldIterator.pointQueries();
		long kernelFallbacksBefore = NativeIndexFieldIterator.fallbackWarnings();
		long kernelMaintenanceWritesBefore = NativeIndexFieldIterator.maintenanceWrites();
		for (int round = 0; round < rounds; round++) {
			// Keep index maintenance on the native writer for the whole stream: this is
			// the "write then read back" path mechanism A is about. Only the two read-backs
			// below flip the switch; switching the writer mid-table would mix two index
			// maintainers over one live B-tree and is not a supported usage.
			System.setProperty(NativeIndexFieldIterator.ENABLED_PROPERTY, "true");
			txId = dbh.startTransaction();
			for (int op = 0; op < opsPerRound; op++) {
				long pk = 5000 + rnd.nextInt(keyCount);
				if (rnd.nextInt(5) == 0) {
					table.deleteRecord(pk);
					expected.remove(pk);
					deletes++;
				}
				else {
					// A changed value is an index update (delete existing entry + put new one).
					long value = rnd.nextInt(valueCount);
					DBRecord rec = table.getSchema().createRecord(pk);
					rec.setLongValue(0, value);
					table.putRecord(rec);
					expected.put(pk, value);
					writes++;
				}
			}
			dbh.endTransaction(txId, true);

			Map<String, Object> javaView = readInterleaveView(table, false, valueCount);
			Map<String, Object> kernelView = readInterleaveView(table, true, valueCount);
			Map<String, Object> expectedView = expectedInterleaveView(expected, valueCount);
			int operationIndex = (round + 1) * opsPerRound;
			assertInterleaveView("full state", label, round, operationIndex, expectedView,
				javaView);
			assertInterleaveView("full state", label, round, operationIndex, expectedView,
				kernelView);
			assertInterleaveView("kernel vs Java", label, round, operationIndex, javaView,
				kernelView);
		}

		assertTrue("the stream must contain both writes and deletes: writes=" + writes +
			", deletes=" + deletes, writes > 0 && deletes > 0);
		assertTrue("the kernel must have maintained the even-round writes, maintenance delta=" +
			(NativeIndexFieldIterator.maintenanceWrites() - kernelMaintenanceWritesBefore),
			NativeIndexFieldIterator.maintenanceWrites() > kernelMaintenanceWritesBefore);
		assertTrue("the kernel row path must serve the scans, servedRows delta=" +
			(NativeIndexFieldIterator.servedRows() - kernelServedRowsBefore),
			NativeIndexFieldIterator.servedRows() > kernelServedRowsBefore);
		assertTrue("the kernel point path must serve findRecords, pointQueries delta=" +
			(NativeIndexFieldIterator.pointQueries() - kernelPointQueriesBefore),
			NativeIndexFieldIterator.pointQueries() > kernelPointQueriesBefore);
		assertEquals("a fixed-width Long index must not fall back, fallback delta=" +
			(NativeIndexFieldIterator.fallbackWarnings() - kernelFallbacksBefore),
			kernelFallbacksBefore, NativeIndexFieldIterator.fallbackWarnings());
	}

	/**
	 * Take one complete read-back snapshot with the requested row implementation.
	 */
	private Map<String, Object> readInterleaveView(Table table, boolean kernelOn,
			int valueCount) throws IOException {
		System.setProperty(NativeIndexFieldIterator.ENABLED_PROPERTY,
			Boolean.toString(kernelOn));
		Map<String, Object> view = new TreeMap<>();
		view.put("all", collect(table.indexFieldIterator(0)));
		view.put("range", collect(table.indexFieldIterator(new LongField(2),
			new LongField(8), true, 0)));
		view.put("reverse", collectPrevious(table.indexFieldIterator(new LongField(1),
			new LongField(10), false, 0)));
		for (long value = 0; value < valueCount; value++) {
			view.put("point=" + value,
				primaryKeyValues(table.findRecords(new LongField(value), 0)));
		}
		view.put("recordsAscending", collectPrimaryKeys(table, new LongField(2),
			new LongField(8), true));
		view.put("recordsDescending", collectPrimaryKeys(table, new LongField(1),
			new LongField(10), false));
		return view;
	}

	private static Map<String, Object> expectedInterleaveView(Map<Long, Long> state,
			int valueCount) {
		TreeMap<Long, List<Long>> valueToKeys = new TreeMap<>();
		for (Map.Entry<Long, Long> entry : state.entrySet()) {
			valueToKeys.computeIfAbsent(entry.getValue(), unused -> new ArrayList<>()).add(entry.getKey());
		}

		Map<String, Object> view = new TreeMap<>();
		List<Long> all = new ArrayList<>();
		for (Map.Entry<Long, List<Long>> entry : valueToKeys.entrySet()) {
			all.add(entry.getKey());
		}
		view.put("all", all);
		List<Long> range = new ArrayList<>();
		for (Map.Entry<Long, List<Long>> entry : valueToKeys.entrySet()) {
			if (entry.getKey() >= 2 && entry.getKey() <= 8) {
				range.add(entry.getKey());
			}
		}
		view.put("range", range);
		List<Long> reverse = new ArrayList<>();
		for (Map.Entry<Long, List<Long>> entry : valueToKeys.descendingMap().entrySet()) {
			if (entry.getKey() >= 1 && entry.getKey() <= 10) {
				reverse.add(entry.getKey());
			}
		}
		view.put("reverse", reverse);
		for (long value = 0; value < valueCount; value++) {
			view.put("point=" + value,
				valueToKeys.getOrDefault(value, java.util.Collections.emptyList()));
		}

		List<Long> recordsAscending = new ArrayList<>();
		for (Map.Entry<Long, List<Long>> entry : valueToKeys.entrySet()) {
			if (entry.getKey() >= 2 && entry.getKey() <= 8) {
				recordsAscending.addAll(entry.getValue());
			}
		}
		view.put("recordsAscending", recordsAscending);
		List<Long> recordsDescending = new ArrayList<>();
		for (Map.Entry<Long, List<Long>> entry : valueToKeys.descendingMap().entrySet()) {
			if (entry.getKey() >= 1 && entry.getKey() <= 10) {
				List<Long> keys = new ArrayList<>(entry.getValue());
				java.util.Collections.reverse(keys);
				recordsDescending.addAll(keys);
			}
		}
		view.put("recordsDescending", recordsDescending);
		return view;
	}

	private static void assertInterleaveView(String comparison, String label, int round,
			int operationIndex, Map<String, Object> expected, Map<String, Object> actual) {
		String where = "after " + operationIndex + " ops, round " + round + " (" + label + ")";
		assertEquals(where + ": " + comparison + " views: expected keys=" + expected.keySet() +
			", actual keys=" + actual.keySet(), expected.keySet(), actual.keySet());
		for (String name : expected.keySet()) {
			Object want = expected.get(name);
			Object got = actual.get(name);
			if (want instanceof List && got instanceof List) {
				List<?> wantList = (List<?>) want;
				List<?> gotList = (List<?>) got;
				assertEquals(where + ": " + comparison + ", surface " + name + ": expected=" +
					want + ", actual=" + got + ", missing=" + difference(wantList, gotList) +
					", extra=" + difference(gotList, wantList), want, got);
			}
			else {
				assertEquals(where + ": " + comparison + ", surface " + name, want, got);
			}
		}
	}

	private static java.util.Set<?> difference(List<?> a, List<?> b) {
		java.util.Set<Object> onlyInA = new java.util.HashSet<>(a);
		onlyInA.removeAll(b);
		return onlyInA;
	}

	/* ==================== helpers ==================== */

	/**
	 * Create a long-key table whose one column is indexed, and insert records whose index
	 * value repeats so that the duplicate collapsing is exercised.
	 *
	 * @param name table name
	 * @param recordCount number of records to insert
	 * @param distinctValues number of distinct index values to spread over the records
	 * @return the table, committed
	 * @throws IOException if the table cannot be created
	 */
	private Table newIndexedLongTable(String name, int recordCount, int distinctValues)
			throws IOException {
		long txId = dbh.startTransaction();
		Table table = DBTestUtils.createLongKeyTable(dbh, name, DBTestUtils.SINGLE_LONG, true,
			false);
		for (int i = 0; i < recordCount; i++) {
			DBRecord rec = table.getSchema().createRecord(1000L + i);
			rec.setLongValue(0, i % distinctValues);
			table.putRecord(rec);
		}
		dbh.endTransaction(txId, true);
		return table;
	}

	/**
	 * Create a long-key indexed table with exactly the given index values, one record each.
	 *
	 * @param name table name
	 * @param values index values to insert
	 * @return the table, committed
	 * @throws IOException if the table cannot be created
	 */
	private Table newIndexedLongTable(String name, long[] values) throws IOException {
		long txId = dbh.startTransaction();
		Table table = DBTestUtils.createLongKeyTable(dbh, name, DBTestUtils.SINGLE_LONG, true,
			false);
		for (int i = 0; i < values.length; i++) {
			DBRecord rec = table.getSchema().createRecord(1000L + i);
			rec.setLongValue(0, values[i]);
			table.putRecord(rec);
		}
		dbh.endTransaction(txId, true);
		return table;
	}

	private List<Long> primaryKeys(Table table, Field value) throws IOException {
		System.setProperty(NativeIndexFieldIterator.ENABLED_PROPERTY, "false");
		return primaryKeyValues(table.findRecords(value, 0));
	}

	private List<Long> primaryKeysWithKernel(Table table, Field value) throws IOException {
		System.setProperty(NativeIndexFieldIterator.ENABLED_PROPERTY, "true");
		return primaryKeyValues(table.findRecords(value, 0));
	}

	private static List<Long> primaryKeyValues(Field[] keys) {
		List<Long> out = new ArrayList<>(keys.length);
		for (Field key : keys) {
			out.add(((LongField) key).getLongValue());
		}
		return out;
	}

	private List<Long> rows(Table table) throws IOException {
		System.setProperty(NativeIndexFieldIterator.ENABLED_PROPERTY, "false");
		return collect(table.indexFieldIterator(0));
	}

	private List<Long> rowsWithKernel(Table table) throws IOException {
		System.setProperty(NativeIndexFieldIterator.ENABLED_PROPERTY, "true");
		return collect(table.indexFieldIterator(0));
	}

	private List<Long> rangeRows(Table table, Field min, Field max) throws IOException {
		System.setProperty(NativeIndexFieldIterator.ENABLED_PROPERTY, "false");
		return collect(table.indexFieldIterator(min, max, true, 0));
	}

	private List<Long> rangeRowsWithKernel(Table table, Field min, Field max) throws IOException {
		System.setProperty(NativeIndexFieldIterator.ENABLED_PROPERTY, "true");
		return collect(table.indexFieldIterator(min, max, true, 0));
	}

	private List<Long> previousRows(Table table, Field min, Field max) throws IOException {
		System.setProperty(NativeIndexFieldIterator.ENABLED_PROPERTY, "false");
		return collectPrevious(table.indexFieldIterator(min, max, false, 0));
	}

	private List<Long> previousRowsWithKernel(Table table, Field min, Field max)
			throws IOException {
		System.setProperty(NativeIndexFieldIterator.ENABLED_PROPERTY, "true");
		return collectPrevious(table.indexFieldIterator(min, max, false, 0));
	}

	/**
	 * Read the primary keys for one indexed value through the record-level index
	 * iterator, in the direction {@code atStart} selects.
	 *
	 * @param table indexed table
	 * @param start inclusive minimum indexed value
	 * @param end inclusive maximum indexed value
	 * @param atStart true to walk up from the minimum, false to walk down from the
	 *            maximum
	 * @return primary keys in visit order
	 * @throws IOException if the iterator fails
	 */
	private List<Long> primaryKeys(Table table, Field start, Field end, boolean atStart)
			throws IOException {
		System.setProperty(NativeIndexFieldIterator.ENABLED_PROPERTY, "false");
		return collectPrimaryKeys(table, start, end, atStart);
	}

	private List<Long> primaryKeysWithKernel(Table table, Field start, Field end,
			boolean atStart) throws IOException {
		System.setProperty(NativeIndexFieldIterator.ENABLED_PROPERTY, "true");
		return collectPrimaryKeys(table, start, end, atStart);
	}

	/**
	 * Drive {@code Table.indexIterator(col, start, end, atStart)} and record the
	 * primary key of every record it hands out. A forward stream is stepped with
	 * {@code next()} and a backward stream with {@code previous()}, exactly how
	 * {@code KeyToRecordIterator} is driven by callers.
	 *
	 * @param table indexed table
	 * @param start inclusive minimum indexed value
	 * @param end inclusive maximum indexed value
	 * @param atStart true to walk up, false to walk down
	 * @return primary keys in visit order
	 * @throws IOException if the iterator fails
	 */
	private static List<Long> collectPrimaryKeys(Table table, Field start, Field end,
			boolean atStart) throws IOException {
		RecordIterator it = table.indexIterator(0, start, end, atStart);
		List<Long> out = new ArrayList<>();
		if (atStart) {
			while (it.hasNext()) {
				DBRecord rec = it.next();
				assertNotNull(rec);
				out.add(rec.getKey());
			}
		}
		else {
			while (it.hasPrevious()) {
				DBRecord rec = it.previous();
				assertNotNull(rec);
				out.add(rec.getKey());
			}
		}
		return out;
	}

	/**
	 * Drive the iterator up, up, up, down, down, up, down and record every value it hands
	 * out. The same script runs on both implementations.
	 *
	 * @param table indexed table
	 * @param java true to keep the native path off
	 * @return the values in the order the script produced them
	 * @throws IOException if the iterator fails
	 */
	private List<Long> mixedRows(Table table, boolean java) throws IOException {
		System.setProperty(NativeIndexFieldIterator.ENABLED_PROPERTY, Boolean.toString(!java));
		DBFieldIterator it = table.indexFieldIterator(null, null, true, 0);
		List<Long> out = new ArrayList<>();
		step(it, out, true);
		step(it, out, true);
		step(it, out, true);
		step(it, out, false);
		step(it, out, false);
		step(it, out, true);
		step(it, out, false);
		return out;
	}

	private static void step(DBFieldIterator it, List<Long> out, boolean up) throws IOException {
		boolean present = up ? it.hasNext() : it.hasPrevious();
		assertTrue("scripted step must have a row", present);
		out.add(((LongField) (up ? it.next() : it.previous())).getLongValue());
	}

	/**
	 * Walk an index iterator downward. A backward iterator is stepped with
	 * {@code previous()}, which is how the address index drives it.
	 *
	 * @param iterator index field iterator
	 * @return indexed values in visit order
	 * @throws IOException if the iterator fails
	 */
	private static List<Long> collectPrevious(DBFieldIterator iterator) throws IOException {
		List<Long> out = new ArrayList<>();
		while (iterator.hasPrevious()) {
			out.add(((LongField) iterator.previous()).getLongValue());
		}
		return out;
	}
	/**
	 * The index iterator hands out the indexed value of each row, so the comparison is
	 * on those values in visit order.
	 *
	 * @param iterator index field iterator
	 * @return indexed values in visit order
	 * @throws IOException if the iterator fails
	 */
	private static List<Long> collect(DBFieldIterator iterator) throws IOException {
		List<Long> out = new ArrayList<>();
		while (iterator.hasNext()) {
			out.add(((LongField) iterator.next()).getLongValue());
		}
		return out;
	}
}

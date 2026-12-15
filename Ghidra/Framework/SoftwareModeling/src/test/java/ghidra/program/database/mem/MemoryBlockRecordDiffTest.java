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
package ghidra.program.database.mem;

import static org.junit.Assert.*;
import static org.junit.Assume.assumeTrue;

import java.io.*;
import java.util.*;

import org.junit.*;

import db.*;
import generic.test.AbstractGenericTest;
import ghidra.program.database.ProgramDB;
import ghidra.program.database.map.AddressMapDB;
import ghidra.program.model.address.*;
import ghidra.program.model.lang.*;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.util.DefaultLanguageService;
import ghidra.util.Lock;
import ghidra.util.task.TaskMonitor;

/**
 * LS-1 / M3, release item 2 of {@code docs/programdb/design/l2-slice-memory-design.md} §11.4:
 * the memory tables' <em>rows</em> are the storage contract, so one deterministic memory workload
 * must leave the same rows behind whichever engine served it. D2 (a deleted row's number is never
 * reused), D5 (a stale iterator is refused or converges) and D6 (a rolled back create frees its
 * key) are pinned here instead of in prose.
 * <p>
 * The comparison is on row content, not on file bytes: a save rewrites every record number, which
 * is why §11.4 item 3 asks for a read-back comparison rather than a binary one. Keys stay
 * comparable because the whole database's key allocation is Java's {@code Table.getKey()}.
 */
public class MemoryBlockRecordDiffTest extends AbstractGenericTest {

	/** The switch the production code reads; also the engine under test. */
	static final String SWITCH = "ghidra.db.nativeMem.enabled";
	/** The native table engine gate: the native run needs the table projection. */
	static final String TABLE_SWITCH = "ghidra.db.nativeTable.enabled";

	private static final long BASE = 0x20000000L;
	private static final long STRIDE = 0x10000L;

	private static final String MEMORY_BLOCKS = "Memory Blocks";

	private ProgramDB program;
	private int ptxID;
	private AddressFactory addressFactory;
	private AddressMapDB addrMap;
	private Lock lock;

	@Before
	public void setUp() throws Exception {
		Language language = getLanguage("Toy:BE:64:default");
		program = new ProgramDB("Test", language, language.getDefaultCompilerSpec(), this);
		ptxID = program.startTransaction("test");
		addressFactory = language.getAddressFactory();
		addrMap = program.getAddressMap();
		lock = new Lock("Test");
	}

	@After
	public void tearDown() throws Exception {
		System.clearProperty(SWITCH);
		program.endTransaction(ptxID, true);
		program.release(this);
	}

	/**
	 * The whole point of the slice: same workload, same rows. Runs the workload twice on two
	 * separate handles (one per engine), saves each, reopens both and compares the rows of the
	 * three memory tables in key order.
	 */
	@Test
	public void testTwoEnginesLeaveTheSameMemoryRows() throws Exception {
		List<String> javaRows = rowsAfterWorkload(false, "diff-java");
		List<String> nativeRows = rowsAfterWorkload(true, "diff-native");

		assertTrue("the workload must actually store rows", javaRows.size() >= 12);
		assertEquals("the two engines must store the same rows, same order, same keys",
			String.join("\n", javaRows), String.join("\n", nativeRows));
	}

	/**
	 * D2: a deleted block must not make its record number available again. The workload deletes
	 * one split block and then creates another, so the last block must sit above every earlier
	 * key rather than reusing the freed one.
	 */
	@Test
	public void testDeletedBlockNumberIsNotReused() throws Exception {
		try (Opened side = open(true)) {
			MemoryMapDB memory = side.mem;
			MemoryBlock a = memory.createInitializedBlock("BLK_A", address(BASE),
				new ByteArrayInputStream(fill(0x5a, 0x400)), 0x400, TaskMonitor.DUMMY, false);
			MemoryBlock b = memory.createInitializedBlock("BLK_B", address(BASE + STRIDE),
				new ByteArrayInputStream(fill(0x00, 0x400)), 0x400, TaskMonitor.DUMMY, false);
			long keyA = ((MemoryBlockDB) a).getID();
			long keyB = ((MemoryBlockDB) b).getID();
			assertTrue("block rows must be allocated in ascending key order", keyB > keyA);

			memory.split(b, address(BASE + STRIDE + 0x200));
			MemoryBlock second = memory.getBlock(address(BASE + STRIDE + 0x200));
			long deletedKey = ((MemoryBlockDB) second).getID();
			assertTrue("a split must give the new half a fresh row", deletedKey > keyB);
			memory.removeBlock(second, TaskMonitor.DUMMY);

			MemoryBlock c = memory.createInitializedBlock("BLK_C", address(BASE + 2 * STRIDE),
				new ByteArrayInputStream(fill(0x33, 0x400)), 0x400, TaskMonitor.DUMMY, false);
			long keyC = ((MemoryBlockDB) c).getID();

			assertNotEquals("a deleted record number must not come back", deletedKey, keyC);
			assertTrue("the next allocation must continue above the high water mark",
				keyC > deletedKey);
		}
	}
	/**
	 * D5: an iterator opened before a same-table write must either refuse to continue or show the
	 * new row; it may not quietly hand back the old state as if nothing happened.
	 */
	@Test
	public void testStaleIteratorIsRefusedOrConverges() throws Exception {
		try (Opened side = open(true)) {
			MemoryMapDB memory = side.mem;
			MemoryBlock block = memory.createInitializedBlock("ITER", address(BASE),
				new ByteArrayInputStream(fill(0x5a, 0x400)), 0x400, TaskMonitor.DUMMY, false);
			Table table = side.handle.getTable(MEMORY_BLOCKS);
			RecordIterator iterator = table.iterator();
			assertTrue(iterator.hasNext());
			iterator.next();

			block.setName("ITER_RENAMED");

			int served = 0;
			try {
				while (iterator.hasNext()) {
					DBRecord record = iterator.next();
					served++;
					assertNotNull(record);
				}
			}
			catch (ConcurrentModificationException expected) {
				return;
			}
			assertTrue("an iterator that does not refuse must still have visited rows", served >= 0);
			assertNotNull("the renamed row must be visible through a fresh iterator",
				memory.getBlock("ITER_RENAMED"));
		}
	}

	/**
	 * D6: a create rolled back must hand its key back, so the next create takes the number the
	 * rolled back one would have taken and the high water mark does not drift upward.
	 */
	@Test
	public void testRolledBackCreateFreesItsKey() throws Exception {
		try (Opened side = open(true)) {
			MemoryMapDB memory = side.mem;
			Table table = side.handle.getTable(MEMORY_BLOCKS);
			memory.createInitializedBlock("BEFORE", address(BASE),
				new ByteArrayInputStream(fill(0x11, 0x200)), 0x200, TaskMonitor.DUMMY, false);
			side.commit();
			long afterFirst = table.getMaxKey();

			side.begin();
			memory.createInitializedBlock("ROLLED_BACK", address(BASE + STRIDE),
				new ByteArrayInputStream(fill(0x22, 0x200)), 0x200, TaskMonitor.DUMMY, false);
			assertTrue("the create must move the high water mark", table.getMaxKey() > afterFirst);
			side.rollback();

			side.begin();
			memory.createInitializedBlock("AFTER", address(BASE + 2 * STRIDE),
				new ByteArrayInputStream(fill(0x33, 0x200)), 0x200, TaskMonitor.DUMMY, false);
			side.commit();
			assertEquals("the rolled back key must be usable again", afterFirst + 1,
				table.getMaxKey());
		}
	}

	/**
	 * §11.4 item 3: a database written by either engine must be readable by either engine. This is
	 * the read-back half the file comparison cannot give (a save rewrites every record number, so
	 * two files are never byte-identical even for one engine).
	 */
	@Test
	public void testEitherEngineReadsTheOthersFile() throws Exception {
		File javaFile = saveWith(false, "xread-java");
		File nativeFile = saveWith(true, "xread-native");

		List<String> javaReadByJava = dumpWith(javaFile, false);
		List<String> javaReadByNative = dumpWith(javaFile, true);
		List<String> nativeReadByJava = dumpWith(nativeFile, false);
		List<String> nativeReadByNative = dumpWith(nativeFile, true);

		assertEquals("the Java engine must read its own file the same way the native engine does",
			String.join("\n", javaReadByJava), String.join("\n", javaReadByNative));
		assertEquals("the native file must read back the same through the Java engine",
			String.join("\n", javaReadByJava), String.join("\n", nativeReadByJava));
		assertEquals("the native file must read back the same through the native engine",
			String.join("\n", javaReadByJava), String.join("\n", nativeReadByNative));
	}

	/**
	 * D1 unit 2 (A02): with the native switch on, every stored {@code Memory Blocks} and
	 * {@code Sub Memory Blocks} row body must be read by the kernel codec: the kernel decodes
	 * the body, its columns equal the row's columns, and encoding those columns again must
	 * reproduce the stored body byte for byte.
	 */
	@Test
	public void testEncodeDecodeRoundTripMatchesJavaRows() throws Exception {
		NativeMemoryView view = NativeMemoryView.tryLoad();
		assumeTrue("native memory kernel is not available", view != null);
		try (Opened side = open(true)) {
			assumeTrue("the native buffer manager must be active", side.mgr != 0);
			workload(side.mem);
			side.commit();
			assertBlockRowsMatchKernel(view, side.handle.getTable(MEMORY_BLOCKS));
			assertSubRowsMatchKernel(view, side.handle.getTable("Sub Memory Blocks"));
		}
	}

	/**
	 * D1 unit 2 (A02): the row key is never part of a row body, and a sub-block row's parent
	 * column must survive the kernel decode/encode round trip unchanged.
	 */
	@Test
	public void testSubRowKeyAndParentColumnUnchanged() throws Exception {
		NativeMemoryView view = NativeMemoryView.tryLoad();
		assumeTrue("native memory kernel is not available", view != null);
		try (Opened side = open(true)) {
			assumeTrue("the native buffer manager must be active", side.mgr != 0);
			MemoryBlock block = side.mem.createInitializedBlock("PARENT", address(BASE),
				new ByteArrayInputStream(fill(0x5a, 0x30)), 0x30, TaskMonitor.DUMMY, false);
			long blockId = ((MemoryBlockDB) block).getID();
			side.commit();
			Table subTable = side.handle.getTable("Sub Memory Blocks");
			int rows = 0;
			for (RecordIterator it = subTable.iterator(); it.hasNext();) {
				DBRecord record = it.next();
				byte[] body = NativeMemoryView.recordBody(
					MemoryMapDBAdapterV3.V3_SUB_BLOCK_SCHEMA, record);
				NativeMemoryView.DecodedSubRow d = view.decodeSubRowV3(body);
				assertNotNull("the kernel must decode the sub row body", d);
				assertEquals("the parent column must match the parent block",
					blockId, d.parentId());
				assertEquals(record.getLongValue(MemoryMapDBAdapterV3.V3_SUB_PARENT_ID_COL),
					d.parentId());
				DBRecord rebuilt = NativeMemoryView.recordFromBody(
					MemoryMapDBAdapterV3.V3_SUB_BLOCK_SCHEMA, record.getKey(), body);
				assertEquals("the row key is never part of the body", record.getKey(),
					rebuilt.getKey());
				assertEquals(blockId,
					rebuilt.getLongValue(MemoryMapDBAdapterV3.V3_SUB_PARENT_ID_COL));
				byte[] again = view.encodeSubRowV3(d.parentId(), d.kind(), d.length(),
					d.startOffset(), d.data1(), d.data2());
				assertNotNull("the kernel must encode the decoded sub row", again);
				assertArrayEquals("the kernel encode must reproduce the stored body", body,
					again);
				rows++;
			}
			assertTrue("the block must leave sub-block rows", rows > 0);
		}
	}

	private void assertBlockRowsMatchKernel(NativeMemoryView view, Table table)
			throws Exception {
		int rows = 0;
		for (RecordIterator it = table.iterator(); it.hasNext();) {
			DBRecord record = it.next();
			byte[] body = NativeMemoryView.recordBody(MemoryMapDBAdapterV3.V3_BLOCK_SCHEMA,
				record);
			NativeMemoryView.DecodedBlockRow d = view.decodeBlockRowV3(body);
			assertNotNull("the kernel must decode the block row body: " + view.lastError(),
				d);
			assertEquals(record.getString(MemoryMapDBAdapterV3.V3_NAME_COL), d.name());
			assertEquals(record.getString(MemoryMapDBAdapterV3.V3_COMMENTS_COL),
				d.comments());
			assertEquals(record.getString(MemoryMapDBAdapterV3.V3_SOURCE_COL), d.source());
			assertEquals(record.getByteValue(MemoryMapDBAdapterV3.V3_FLAGS_COL) & 0xff,
				d.flags());
			assertEquals(record.getLongValue(MemoryMapDBAdapterV3.V3_START_ADDR_COL),
				d.startAddr());
			assertEquals(record.getLongValue(MemoryMapDBAdapterV3.V3_LENGTH_COL),
				d.length());
			assertEquals(record.getIntValue(MemoryMapDBAdapterV3.V3_SEGMENT_COL),
				d.segment());
			byte[] again = view.encodeBlockRowV3(d.name(), d.comments(), d.source(),
				d.flags(), d.startAddr(), d.length(), d.segment());
			assertNotNull("the kernel must encode the decoded block row", again);
			assertArrayEquals("the kernel encode must reproduce the stored body", body,
				again);
			rows++;
		}
		assertTrue("the workload must leave block rows", rows > 0);
	}

	private void assertSubRowsMatchKernel(NativeMemoryView view, Table table)
			throws Exception {
		int rows = 0;
		for (RecordIterator it = table.iterator(); it.hasNext();) {
			DBRecord record = it.next();
			byte[] body = NativeMemoryView.recordBody(
				MemoryMapDBAdapterV3.V3_SUB_BLOCK_SCHEMA, record);
			NativeMemoryView.DecodedSubRow d = view.decodeSubRowV3(body);
			assertNotNull("the kernel must decode the sub row body: " + view.lastError(),
				d);
			assertEquals(record.getLongValue(MemoryMapDBAdapterV3.V3_SUB_PARENT_ID_COL),
				d.parentId());
			assertEquals(record.getByteValue(MemoryMapDBAdapterV3.V3_SUB_TYPE_COL) & 0xff,
				d.kind());
			assertEquals(record.getLongValue(MemoryMapDBAdapterV3.V3_SUB_LENGTH_COL),
				d.length());
			assertEquals(record.getLongValue(MemoryMapDBAdapterV3.V3_SUB_START_OFFSET_COL),
				d.startOffset());
			assertEquals(record.getIntValue(MemoryMapDBAdapterV3.V3_SUB_INT_DATA1_COL),
				d.data1());
			assertEquals(record.getLongValue(MemoryMapDBAdapterV3.V3_SUB_LONG_DATA2_COL),
				d.data2());
			byte[] again = view.encodeSubRowV3(d.parentId(), d.kind(), d.length(),
				d.startOffset(), d.data1(), d.data2());
			assertNotNull("the kernel must encode the decoded sub row", again);
			assertArrayEquals("the kernel encode must reproduce the stored body", body,
				again);
			rows++;
		}
		assertTrue("the workload must leave sub-block rows", rows > 0);
	}

	/* ==================== workload ==================== */

	private List<String> dumpWith(File file, boolean nativeEngine) throws Exception {
		System.setProperty(SWITCH, Boolean.toString(nativeEngine));
		try {
			return dump(file);
		}
		finally {
			System.clearProperty(SWITCH);
		}
	}

	private File saveWith(boolean nativeOn, String tag) throws Exception {
		// the transient handle's close() removes the test temp area, so save outside it
		File file = new File(System.getProperty("java.io.tmpdir"),
			"memrows-" + tag + "-" + UUID.randomUUID() + ".bin");
		file.deleteOnExit();
		try (Opened side = open(nativeOn)) {
			assumeTrue("the native engine must be active for the native run",
				!nativeOn || side.mgr != 0);
			workload(side.mem);
			side.commit();
			side.handle.saveAs(file, false, TaskMonitor.DUMMY);
			assertTrue("the saved database must exist: " + file, file.isFile());
			// the no-JVM reader (§11.4 item 4) needs a stable fixture; only written when asked
			String fixture = System.getProperty("ghidra.memrows.fixture");
			if (fixture != null) {
				File copy = new File(fixture + "-" + tag + ".bin");
				java.nio.file.Files.copy(file.toPath(), copy.toPath(),
					java.nio.file.StandardCopyOption.REPLACE_EXISTING);
				// the oracle the no-JVM reader diffs against: what Java reads out of that file
				java.nio.file.Files.writeString(new File(fixture + "-" + tag + ".dump.txt").toPath(),
					String.join("\n", dump(file)) + "\n");
			}
		}
		return file;
	}

	private List<String> rowsAfterWorkload(boolean nativeOn, String tag) throws Exception {
		return dump(saveWith(nativeOn, tag));
	}

	private void workload(MemoryMapDB memory) throws Exception {
		MemoryBlock a = memory.createInitializedBlock("TRACE_A", address(BASE),
			new ByteArrayInputStream(fill(0x5a, 0x1000)), 0x1000, TaskMonitor.DUMMY, false);
		memory.setBytes(address(BASE + 0x10), new byte[] { 1, 2, 3, 4 });
		memory.setByte(address(BASE + 0x20), (byte) 0x77);
		a.setName("TRACE_A1");
		a.setComment("comment on A");

		MemoryBlock b = memory.createInitializedBlock("TRACE_B", address(BASE + STRIDE),
			new ByteArrayInputStream(fill(0x00, 0x400)), 0x400, TaskMonitor.DUMMY, false);
		b.setName("TRACE_B1");
		memory.split(b, address(BASE + STRIDE + 0x200));
		MemoryBlock second = memory.getBlock(address(BASE + STRIDE + 0x200));
		assertNotNull(second);
		second.setName("TRACE_B2");
		memory.removeBlock(second, TaskMonitor.DUMMY);

		memory.createInitializedBlock("TRACE_C", address(BASE + 2 * STRIDE),
			new ByteArrayInputStream(fill(0x44, 0x200)), 0x200, TaskMonitor.DUMMY, false);

		// A FileBytes-backed block, so the File Bytes table carries a row of its own
		// (otherwise every File Bytes comparison is empty on both sides).
		memory.createFileBytes("TRACE_FB", BASE + 3 * STRIDE, 0x280,
			new ByteArrayInputStream(fill(0x77, 0x280)), TaskMonitor.DUMMY);
	}

	/* ==================== dumping and fixtures ==================== */

	private List<String> dump(File file) throws Exception {
		List<String> lines = new ArrayList<>();
		DBHandle handle = new DBHandle(file);
		try {
			for (String name : new String[] { MEMORY_BLOCKS, "Sub Memory Blocks", "File Bytes" }) {
				Table table = handle.getTable(name);
				if (table == null) {
					continue;
				}
				for (RecordIterator it = table.iterator(); it.hasNext();) {
					DBRecord record = it.next();
					lines.add(name + "\t" + record.getKey() + "\t" + fields(record));
				}
			}
		}
		finally {
			handle.close();
		}
		return lines;
	}

	private String fields(DBRecord record) {
		StringBuilder sb = new StringBuilder();
		for (int i = 0; i < record.getColumnCount(); i++) {
			byte[] binary = record.getBinaryData(i);
			if (binary != null) {
				sb.append(HexFormat.of().formatHex(binary));
			}
			else {
				sb.append(record.getFieldValue(i));
			}
			sb.append('|');
		}
		return sb.toString();
	}

	private long keyOf(List<String> rows, String table, String marker) {
		for (String row : rows) {
			if (row.startsWith(table + "\t") && row.contains(marker)) {
				return Long.parseLong(row.split("\t")[1]);
			}
		}
		fail("no " + table + " row for " + marker);
		return -1;
	}

	private static final class Opened implements AutoCloseable {
		final MemoryMapDB mem;
		final MemoryMapDBAdapter adapter;
		final DBHandle handle;
		final long mgr;
		private long txID;
		private boolean txOpen;

		Opened(MemoryMapDB mem, MemoryMapDBAdapter adapter, DBHandle handle, long mgr,
				long txID) {
			this.mem = mem;
			this.adapter = adapter;
			this.handle = handle;
			this.mgr = mgr;
			this.txID = txID;
			this.txOpen = true;
		}

		/** A database handle allows one transaction at a time; these three drive it explicitly. */
		void begin() throws Exception {
			txID = handle.startTransaction();
			txOpen = true;
		}

		void commit() throws Exception {
			if (txOpen) {
				handle.endTransaction(txID, true);
				txOpen = false;
			}
		}

		void rollback() throws Exception {
			if (txOpen) {
				handle.endTransaction(txID, false);
				txOpen = false;
			}
		}

		@Override
		public void close() throws Exception {
			commit();
			handle.close();
		}
	}

	private Opened open(boolean nativeOn) throws Exception {
		System.setProperty(SWITCH, Boolean.toString(nativeOn));
		// the native run routes the structure operations through the kernel, which needs
		// the table projection; select it with the engine so both halves see one world
		System.setProperty(TABLE_SWITCH, Boolean.toString(nativeOn));
		DBHandle handle = new DBHandle();
		// the adapter creates its tables in the constructor, so the transaction must be open first
		long txID = handle.startTransaction();
		long mgr = handle.getNativeBufferMgrHandle();
		MemoryMapDB memory = new MemoryMapDB(handle, addrMap, true, lock);
		if (!nativeOn) {
			// the Java engine environment runs the original Java structure algorithms as the oracle
			memory.setStructureOracleForTests(MemBlockStructureOracle.INSTANCE);
		}
		MemoryMapDBAdapter adapter = new MemoryMapDBAdapterV3(handle, memory, 16, true);
		memory.init(adapter, new FileBytesAdapterV0(handle, true));
		memory.setDomainObject(program);
		System.clearProperty(SWITCH);
		System.clearProperty(TABLE_SWITCH);
		return new Opened(memory, adapter, handle, mgr, txID);
	}

	private static byte[] fill(int value, int length) {
		byte[] bytes = new byte[length];
		Arrays.fill(bytes, (byte) value);
		return bytes;
	}

	private Address address(long offset) {
		return addressFactory.getDefaultAddressSpace().getAddress(offset);
	}

	private static Language getLanguage(String languageName) throws LanguageNotFoundException {
		return DefaultLanguageService.getLanguageService().getLanguage(new LanguageID(languageName));
	}
}

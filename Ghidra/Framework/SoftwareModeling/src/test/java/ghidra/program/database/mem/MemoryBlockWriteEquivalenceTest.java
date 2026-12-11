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

import java.io.ByteArrayInputStream;
import java.io.File;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import org.junit.*;

import db.DBBuffer;
import db.DBHandle;
import db.NativeMemoryView;
import generic.test.AbstractGenericTest;
import ghidra.program.database.ProgramDB;
import ghidra.program.database.map.AddressMapDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressFactory;
import ghidra.program.model.lang.*;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.util.DefaultLanguageService;
import ghidra.util.Lock;
import ghidra.util.task.TaskMonitor;

/**
 * The LS-1 M2 equivalence gate across engines: whatever one engine's file holds has to be
 * readable by the other. The measurement in {@code design/l2-slice-memory-design.md} §10.4 showed
 * the corpus never writes through the block-level API, so M2 carries no performance case; what it
 * still owes is this gate. Each test writes through the same scenario twice, once with {@code
 * ghidra.db.nativeMem.enabled} off and once with it on, saves each database to its own buffer file,
 * and then reads the <em>other</em> mode's file back and compares the bytes.
 * <p>
 * The {@code nativeOn} in these names is the <em>read</em> engine of the reopen, and also the
 * {@code nativeMem} switch state of the write run — but the write itself always goes through the
 * Java dispatch ({@link MemoryBlockDB#putBytes} and {@code putByte}, which have no native wiring;
 * the block-level write ABI {@code gn_mem_put_into} refuses {@code FileBytes} spans and has no
 * Java caller). So this gate proves cross-engine <em>file</em> equivalence — a program one engine
 * wrote can be read by the other byte for byte — and not block-level write-ABI equivalence. The
 * latter starts when the ABI is wired (T5); the Rust-side refusal test
 * {@code put_into_refuses_file_bytes_bytes} pins the ABI's side of that contract today.
 * <p>
 * The native legs need a real kernel: without {@link db.NativeMemoryView#tryLoad()} and a native
 * buffer manager they are skipped rather than passed on the Java read path, because a pure-Java
 * run would make the two legs indistinguishable and the gate vacuous. The skip is loud in the
 * JUnit XML ({@code skipped} count) — check it before trusting a green run. On a written
 * FileBytes segment the kernel cannot serve (its original chain no longer holds the truth), so
 * those read-backs stay in Java by design and are asserted via
 * {@link MemoryBlockDB#getFileBytesSkipped()}; a separate untouched leg asserts the reopen is
 * actually kernel-served.
 * <p>
 * The comparison is deliberately on the read-back bytes and not on the saved files: two runs of the
 * same mode already differ in a per-run id field inside the saved buffer file (measured while
 * writing this test), so a raw file comparison would either fail spuriously or need a growing list
 * of excluded offsets. What matters for the gate is that the program one engine wrote can be read
 * by the other, byte for byte.
 * <p>
 * The scenario writes across a FileBytes layer seam through {@link MemoryBlockDB#putBytes} (the loop
 * M2 would replace) and, in one test, splits the block afterwards, so the stored bytes cover the
 * write dispatch, the layered chain and the structural split.
 */
public class MemoryBlockWriteEquivalenceTest extends AbstractGenericTest {

	/** The switch the production code reads, kept here so one place changes if it moves. */
	static final String SWITCH = "ghidra.db.nativeMem.enabled";

	/** A file of two layers: the seam at {@link #LAYER_SIZE} is what the batch write crosses. */
	private static final int FILE_SIZE = 0x8000;

	/** Forces two FileBytes layers over {@link #FILE_SIZE}. */
	private static final int LAYER_SIZE = 0x4000;

	private static final long BASE = 0x20000000L;

	/** The block starts just below the seam, so its local offset 0x40 is the layer boundary. */
	private static final long SOURCE_OFFSET = LAYER_SIZE - 0x40;

	private static final int BLOCK_LEN = 0x100;

	/** The local block offset where the two layers meet. */
	private static final int SEAM_LOCAL = 0x40;

	private static final byte[] BATCH = batch();
	private static final byte TAIL = (byte) 0x77;

	private static String ambientSwitch;
	private static NativeMemoryView view;

	private ProgramDB program;
	private int ptxID;
	private AddressFactory addressFactory;
	private AddressMapDB addrMap;
	private Lock lock;

	@BeforeClass
	public static void loadNativeView() {
		view = NativeMemoryView.tryLoad();
		assumeTrue("native memory kernel is not available", view != null);
		ambientSwitch = System.getProperty(SWITCH);
	}

	@Before
	public void setUp() throws Exception {
		Language language = getLanguage("Toy:BE:64:default");
		program = new ProgramDB("Test", language, language.getDefaultCompilerSpec(), this);
		ptxID = program.startTransaction("test");
		addressFactory = language.getAddressFactory();
		addrMap = program.getAddressMap();
		lock = new Lock("Test");
		System.clearProperty(SWITCH);
		MemoryMapDB.resetMemFallbackWarnings();
		FileBytesAdapter.setMaxBufferSize(LAYER_SIZE);
		// The class-level load is not enough: the kernel handle lives on the buffer manager
		// of each handle this test opens, and each of those is a fresh DBHandle.  The native
		// legs below each assert their handle is non-zero before trusting a read served.
	}

	@After
	public void tearDown() throws Exception {
		if (ambientSwitch == null) {
			System.clearProperty(SWITCH);
		}
		else {
			System.setProperty(SWITCH, ambientSwitch);
		}
		FileBytesAdapter.setMaxBufferSize(FileBytesAdapter.MAX_BUF_SIZE);
		program.endTransaction(ptxID, true);
		program.release(this);
		MemoryMapDB.resetMemFallbackWarnings();
	}

	/**
	 * A write made on the Java path must be readable after the database is saved and reopened with
	 * the native engine on: the native read path must not answer from a pre-write image.
	 */
	// The kernel can only serve an untouched FileBytes segment (from its original chain);
	// once any byte of the file has been written the read stays in Java by design (see
	// MemoryBlockNativeReadTest.testFileBytesSpanIsNotServedOnceItHasBeenWritten).  So the
	// batch-written read-back below goes through Java and is asserted as the expected gap,
	// while the untouched leg proves the native reopen actually reaches the kernel.
	private File untouchedSaved;

	@Test
	public void testJavaWriteIsReadBackByTheNativeEngine() throws Exception {
		File saved = runScenario(false, false);
		long skippedBefore = MemoryBlockDB.getFileBytesSkipped();
		assertArrayEquals("the native-switched reopen must read back what the java path wrote",
			expectedBytes(), readBack(saved, true, BASE, BLOCK_LEN));
		assertTrue("a written file-bytes read stays in Java as the expected gap",
			MemoryBlockDB.getFileBytesSkipped() - skippedBefore > 0);
		assertEquals("the expected gap is not a fallback fault", 0L,
			MemoryMapDB.getMemFallbackWarnings());

		assertUntouchedReopenIsKernelServed();
	}

	private void assertUntouchedReopenIsKernelServed() throws Exception {
		if (untouchedSaved == null) {
			untouchedSaved = runScenario(false, false, false);
		}
		long servedBefore = MemoryBlockDB.getNativeServedReads();
		assertArrayEquals("the native engine must serve the untouched file bytes",
			untouchedBytes(), readBack(untouchedSaved, true, BASE, BLOCK_LEN));
		assertTrue("the untouched native reopen must serve reads through the kernel",
			MemoryBlockDB.getNativeServedReads() - servedBefore > 0);
		assertEquals("the untouched native reopen must not fall back", 0L,
			MemoryMapDB.getMemFallbackWarnings());
	}

	/**
	 * The inverse: a file produced while the native switch was on must be readable after reopening
	 * with the switch off, because a program written under the native engine has to stay a
	 * Java-readable program.  (The write still goes through the Java dispatch; see the class
	 * note on what {@code nativeOn} means here.)
	 */
	// DA135/T5 (RED step): in the native-on write leg below, a FileBytes write must NOT be
	// served by the kernel — the block-level write ABI (gn_mem_put_into) refuses FileBytes
	// spans (-12), so the write has to stay in the Java dispatch that targets the layered
	// chain. This mirrors the read-side served assertions and witnesses that the production
	// write path has not silently wired a kernel put (which would write the wrong layer).
	@Test
	public void testNativeOnWriteLegNeverServesFileBytesWritesThroughKernel() throws Exception {
		long servedBefore = MemoryBlockDB.getNativeServedReads();
		long servedBytesBefore = MemoryBlockDB.getNativeServedBytes();
		File saved = runScenario(true, false);
		assertNotNull("the native-on scenario must produce a save file", saved);
		assertEquals("a FileBytes write must not reach the kernel until the double-chain "
			+ "mirror lands (T5)", servedBefore, MemoryBlockDB.getNativeServedReads());
		assertEquals(servedBytesBefore, MemoryBlockDB.getNativeServedBytes());
		assertEquals(0L, MemoryMapDB.getMemFallbackWarnings());
	}

	// DA135/T5 (RED for the Buffer-leg wiring): a write that lands entirely inside a Buffer
	// span must be served by the kernel through gn_mem_put_into (its native write traffic
	// count rises), while a write that touches a FileBytes span must keep today's behavior
	// (the kernel refuses it with -12 and the Java dispatch writes the layered chain) and
	// must not touch the kernel at all. Both assertions read back the same block bytes, so
	// a wiring that double-writes or writes the wrong layer fails here rather than later.
	@Test
	public void testBufferSpanWriteIsKernelServedButFileBytesSpanWriteStaysInJava()
			throws Exception {
		Opened side = open(true);
		try {
			// open() clears the switch for its handle setup; the write legs below run with
			// it on, which is the state a native-on program is in when it writes.
			System.setProperty(SWITCH, "true");
			Fixture fixture = buildTwoKindBlock(side);
			byte[] beforeServed = new byte[1];
			// Buffer span is blocks offsets [FILE_SPAN, FILE_SPAN+BUFFER_SPAN) of local
			// 0..BLOCK_LEN; bytes inside it are the head of the DB buffer.
			byte[] bufferWrite = { (byte) 0xA1, (byte) 0xA2, (byte) 0xA3, (byte) 0xA4 };
			long readsBefore = MemoryBlockDB.getNativeServedReads();
			long bytesBefore = MemoryBlockDB.getNativeServedBytes();
			long writeTrafficBefore = MemoryBlockDB.getNativeServedWrites();
			int n = fixture.block.putBytes(address(BASE + TWO_KIND_OFF), bufferWrite);
			assertEquals("buffer write length", bufferWrite.length, n);
			assertTrue("a buffer-span write must be kernel-served (gn_mem_put_into)",
				MemoryBlockDB.getNativeServedWrites() - writeTrafficBefore > 0);
			// The write itself must not be masked by a read: the read traffic stays flat
			// unless the block is read back through the kernel, which putBytes never does.
			assertEquals("putBytes must not count as a served read",
				readsBefore, MemoryBlockDB.getNativeServedReads());
			assertEquals("putBytes must not count as served read bytes",
				bytesBefore, MemoryBlockDB.getNativeServedBytes());
			assertEquals("a kernel-served buffer write is not a fallback fault", 0L,
				MemoryMapDB.getMemFallbackWarnings());
			assertArrayEquals("the buffer bytes must read back through the same block",
				bufferWrite, readTwoKindRegion(fixture.block, TWO_KIND_OFF, bufferWrite.length));
			// FileBytes span: still Java. Kernel refusal means no new write traffic and the
			// layered chain answers the read-back.
			long readsBeforeFb = MemoryBlockDB.getNativeServedReads();
			long writesBeforeFb = MemoryBlockDB.getNativeServedWrites();
			byte[] fbWrite = { (byte) 0xB1, (byte) 0xB2 };
			assertEquals("file-bytes write length", fbWrite.length,
				fixture.block.putBytes(address(BASE), fbWrite));
			assertEquals("a file-bytes write must never reach the kernel",
				writesBeforeFb, MemoryBlockDB.getNativeServedWrites());
			assertEquals("a file-bytes write must not count as a served read",
				readsBeforeFb, MemoryBlockDB.getNativeServedReads());
			assertEquals(0L, MemoryMapDB.getMemFallbackWarnings());
			assertArrayEquals("the file-bytes bytes must read back through the layered chain",
				fbWrite, readTwoKindRegion(fixture.block, 0, fbWrite.length));
			// The buffer write just made reads back the same (never the wrong layer).
			assertArrayEquals("the buffer bytes must survive the file-bytes write", bufferWrite,
				readTwoKindRegion(fixture.block, TWO_KIND_OFF, bufferWrite.length));
		}
		finally {
			side.close();
		}
	}

	/** Local offset where the Buffer half of the two-kind fixture starts. */
	private static final int TWO_KIND_OFF = 8;

	/** Length of the FileBytes half and of the Buffer half of the two-kind fixture. */
	private static final int TWO_KIND_HALF = 8;

	/**
	 * Builds a block of the setup's first {@link #TWO_KIND_HALF} bytes as a FileBytes span cut
	 * from the file, followed by {@link #TWO_KIND_HALF} bytes of a plain buffer whose bytes are
	 * pre-filled, so a write confined to the buffer half may go through the kernel while a write
	 * to the file-bytes half may not.
	 */
	private Fixture buildTwoKindBlock(Opened target) throws Exception {
		byte[] original = new byte[FILE_SIZE];
		for (int i = 0; i < original.length; i++) {
			original[i] = (byte) (i & 0xff);
		}
		FileBytes file = target.mem.createFileBytes("two-kind-fb", 0, FILE_SIZE,
			new ByteArrayInputStream(original), TaskMonitor.DUMMY);
		DBBuffer buffer = target.handle.createBuffer(TWO_KIND_HALF);
		for (int i = 0; i < TWO_KIND_HALF; i++) {
			buffer.putByte(i, (byte) 0x77);
		}
		List<SubMemoryBlock> subs = new ArrayList<>();
		subs.add(new FileBytesSubMemoryBlock(target.adapter,
			target.adapter.createSubBlockRecord(0, 0, TWO_KIND_HALF,
				MemoryMapDBAdapter.SUB_TYPE_FILE_BYTES, (int) file.getId(), SOURCE_OFFSET)));
		subs.add(new BufferSubMemoryBlock(target.adapter,
			target.adapter.createSubBlockRecord(0, TWO_KIND_OFF, TWO_KIND_HALF,
				MemoryMapDBAdapter.SUB_TYPE_BUFFER, buffer.getId(), 0)));
		MemoryBlockDB block = target.adapter.createBlock("two-kind-blk", address(BASE),
			TWO_KIND_OFF + TWO_KIND_HALF, 0, subs);
		return new Fixture(file, block, original);
	}

	private static byte[] readTwoKindRegion(MemoryBlockDB block, long offset, int len)
			throws Exception {
		byte[] bytes = new byte[len];
		assertEquals("region read length", len, block.getBytes(offset, bytes, 0, len));
		return bytes;
	}

	@Test
	public void testNativeWriteIsReadBackByTheJavaEngine() throws Exception {
		File saved = runScenario(true, false);
		assertArrayEquals("the java engine must read back what the native-switched run wrote",
			expectedBytes(), readBack(saved, false, BASE, BLOCK_LEN));
	}

	/**
	 * The same writes followed by {@link MemoryMapDB#split}: both halves have to survive a trip
	 * through the other mode, so the structural records the split writes are covered too.
	 */
	@Test
	public void testSplitWriteIsReadBackByTheOtherModeBothWays() throws Exception {
		byte[] expected = expectedBytes();
		byte[] firstHalf = Arrays.copyOfRange(expected, 0, SEAM_LOCAL);
		byte[] secondHalf = Arrays.copyOfRange(expected, SEAM_LOCAL, BLOCK_LEN);

		File javaSaved = runScenario(false, true);
		long skippedBefore = MemoryBlockDB.getFileBytesSkipped();
		assertArrayEquals("the native engine must read back the first half", firstHalf,
			readBack(javaSaved, true, BASE, SEAM_LOCAL));
		assertArrayEquals("the native engine must read back the second half", secondHalf,
			readBack(javaSaved, true, BASE + SEAM_LOCAL, BLOCK_LEN - SEAM_LOCAL));
		assertTrue("written split halves stay in Java as the expected gap",
			MemoryBlockDB.getFileBytesSkipped() - skippedBefore > 0);
		assertEquals("the expected gap is not a fallback fault", 0L,
			MemoryMapDB.getMemFallbackWarnings());
		assertUntouchedReopenIsKernelServed();

		File nativeSaved = runScenario(true, true);
		assertArrayEquals("the java engine must read back the first half", firstHalf,
			readBack(nativeSaved, false, BASE, SEAM_LOCAL));
		assertArrayEquals("the java engine must read back the second half", secondHalf,
			readBack(nativeSaved, false, BASE + SEAM_LOCAL, BLOCK_LEN - SEAM_LOCAL));
	}

	/* ==================== scenario ==================== */

	private File runScenario(boolean nativeOn, boolean split) throws Exception {
		return runScenario(nativeOn, split, true);
	}

	private File runScenario(boolean nativeOn, boolean split, boolean writeBatch) throws Exception {
		Opened side = open(nativeOn);
		try {
			Fixture fixture = build(side);
			if (writeBatch) {
				// Local 0x3c..0x4b: the last four bytes of layer 0 and the first twelve of layer 1.
				assertEquals("batch write length", BATCH.length,
					fixture.block.putBytes(address(BASE + SEAM_LOCAL - 4), BATCH));
				fixture.block.putByte(address(BASE + BLOCK_LEN - 1), TAIL);
			}

			byte[] expected = writeBatch ? expectedBytes() : untouchedBytes();
			assertArrayEquals("the mode must answer its own writes", expected,
				readBlock(fixture.block));

			if (split) {
				Address seam = address(BASE + SEAM_LOCAL);
				side.mem.split(fixture.block, seam);
				MemoryBlock first = side.mem.getBlock(address(BASE));
				MemoryBlock second = side.mem.getBlock(seam);
				assertNotNull("the split must leave the first half", first);
				assertNotNull("the split must leave the second half", second);
				assertArrayEquals("the first half after the split",
					Arrays.copyOfRange(expected, 0, SEAM_LOCAL), readBlock((MemoryBlockDB) first));
				assertArrayEquals("the second half after the split",
					Arrays.copyOfRange(expected, SEAM_LOCAL, BLOCK_LEN),
					readBlock((MemoryBlockDB) second));
			}

			File dir = new File("build/m2-gate");
			assertTrue("the gate directory must exist or be creatable",
				dir.isDirectory() || dir.mkdirs());
			File saved = new File(dir, (nativeOn ? "native" : "java") + (split ? "-split" : "-write")
				+ ".gbf");
			if (saved.exists()) {
				assertTrue("the old save must be removed", saved.delete());
			}
			side.commit();
			side.handle.saveAs(saved, false, TaskMonitor.DUMMY);
			return saved;
		}
		finally {
			side.close();
		}
	}

	/**
	 * Reopens a saved database in the requested mode and reads one span back.
	 *
	 * @param file the saved buffer file
	 * @param nativeOn whether the reopen uses the native engine
	 * @param start the address the span starts at
	 * @param len the span length
	 * @return the bytes the reopened engine answers
	 * @throws Exception if the reopen or the read fails
	 */
	private byte[] readBack(File file, boolean nativeOn, long start, int len) throws Exception {
		if (nativeOn) {
			System.setProperty(SWITCH, "true");
		}
		else {
			System.clearProperty(SWITCH);
		}
		DBHandle handle = new DBHandle(file);
		try {
			// A native reopen that cannot reach a native buffer manager reads through Java and
			// passes the byte comparison while proving nothing; skip it instead.
			assumeTrue("native buffer manager is not active in this JVM",
				!nativeOn || handle.getNativeBufferMgrHandle() != 0);
			long txID = handle.startTransaction();
			MemoryMapDB memory = new MemoryMapDB(handle, addrMap, true, lock);
			MemoryMapDBAdapter adapter = new MemoryMapDBAdapterV3(handle, memory, 16, false);
			memory.init(adapter, new FileBytesAdapterV0(handle, false));
			memory.setDomainObject(program);
			MemoryBlock block = memory.getBlock(address(start));
			assertNotNull("the saved database must still have a block at " + Long.toHexString(start),
				block);
			byte[] bytes = new byte[len];
			assertEquals("reopened read length", len, block.getBytes(address(start), bytes));
			handle.endTransaction(txID, true);
			return bytes;
		}
		finally {
			System.clearProperty(SWITCH);
			handle.close();
		}
	}

	private static byte[] batch() {
		byte[] batch = new byte[16];
		for (int i = 0; i < batch.length; i++) {
			batch[i] = (byte) (0x30 + i);
		}
		return batch;
	}

	private static byte[] expectedBytes() {
		byte[] expected = untouchedBytes();
		System.arraycopy(BATCH, 0, expected, SEAM_LOCAL - 4, BATCH.length);
		expected[BLOCK_LEN - 1] = TAIL;
		return expected;
	}

	/** The block as created, before any batch write: the file's original bytes at the offset. */
	private static byte[] untouchedBytes() {
		byte[] expected = new byte[BLOCK_LEN];
		for (int i = 0; i < expected.length; i++) {
			expected[i] = (byte) ((SOURCE_OFFSET + i) & 0xff);
		}
		return expected;
	}

	private static byte[] readBlock(MemoryBlockDB block) throws Exception {
		byte[] bytes = new byte[(int) block.getSize()];
		assertEquals("block read length", bytes.length, block.getBytes(0, bytes, 0, bytes.length));
		return bytes;
	}

	/* ==================== fixtures ==================== */

	private static final class Opened {
		final MemoryMapDB mem;
		final MemoryMapDBAdapter adapter;
		final DBHandle handle;
		long txID;
		private boolean committed;

		Opened(MemoryMapDB mem, MemoryMapDBAdapter adapter, DBHandle handle, long txID) {
			this.mem = mem;
			this.adapter = adapter;
			this.handle = handle;
			this.txID = txID;
		}

		/**
		 * The change set has to reach the buffer manager before the file is saved: a handle refuses
		 * to save while a transaction is open.
		 */
		void commit() throws Exception {
			if (!committed) {
				handle.endTransaction(txID, true);
				committed = true;
			}
		}

		void close() throws Exception {
			commit();
			handle.close();
		}
	}

	private static final class Fixture {
		final FileBytes file;
		final MemoryBlockDB block;
		final byte[] original;

		Fixture(FileBytes file, MemoryBlockDB block, byte[] original) {
			this.file = file;
			this.block = block;
			this.original = original;
		}
	}

	private Opened open(boolean nativeOn) throws Exception {
		if (nativeOn) {
			System.setProperty(SWITCH, "true");
		}
		else {
			System.clearProperty(SWITCH);
		}
		DBHandle handle = new DBHandle();
		long txID = handle.startTransaction();
		// A nativeOn leg needs a native buffer manager on this handle; without one the reads
		// below would silently stay on the Java path and the gate would prove nothing.  The
		// class-level assumeTrue already proved the kernel loads; this is the per-handle leg.
		assumeTrue("native buffer manager is not active in this JVM",
			!nativeOn || handle.getNativeBufferMgrHandle() != 0);
		MemoryMapDB memory = new MemoryMapDB(handle, addrMap, true, lock);
		MemoryMapDBAdapter adapter = new MemoryMapDBAdapterV3(handle, memory, 16, true);
		memory.init(adapter, new FileBytesAdapterV0(handle, true));
		memory.setDomainObject(program);
		System.clearProperty(SWITCH);
		return new Opened(memory, adapter, handle, txID);
	}

	private Fixture build(Opened target) throws Exception {
		byte[] original = new byte[FILE_SIZE];
		for (int i = 0; i < original.length; i++) {
			original[i] = (byte) (i & 0xff);
		}
		FileBytes file = target.mem.createFileBytes("gate-fb", 0, FILE_SIZE,
			new ByteArrayInputStream(original), TaskMonitor.DUMMY);
		SubMemoryBlock sub = new FileBytesSubMemoryBlock(target.adapter,
			target.adapter.createSubBlockRecord(0, 0, BLOCK_LEN,
				MemoryMapDBAdapter.SUB_TYPE_FILE_BYTES, (int) file.getId(), (int) SOURCE_OFFSET));
		MemoryBlockDB block = target.adapter.createBlock("gate-blk", address(BASE), BLOCK_LEN, 0,
			Arrays.asList(sub));
		return new Fixture(file, block, original);
	}

	private Address address(long offset) {
		return addressFactory.getDefaultAddressSpace().getAddress(offset);
	}

	private static Language getLanguage(String languageName) throws LanguageNotFoundException {
		LanguageService languageService = DefaultLanguageService.getLanguageService();
		return languageService.getLanguage(new LanguageID(languageName));
	}
}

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
import java.util.Arrays;

import org.junit.*;

import db.DBHandle;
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
 * The LS-1 M2 equivalence gate: whatever the write path does in one mode has to be readable by the
 * other. The measurement in {@code design/l2-slice-memory-design.md} §10.4 showed the corpus never
 * writes through the block-level API, so M2 carries no performance case; what it still owes is this
 * gate. Each test writes through the same scenario twice, once with {@code
 * ghidra.db.nativeMem.enabled} off and once with it on, saves each database to its own buffer file,
 * and then reads the <em>other</em> mode's file back and compares the bytes.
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

	private ProgramDB program;
	private int ptxID;
	private AddressFactory addressFactory;
	private AddressMapDB addrMap;
	private Lock lock;

	@BeforeClass
	public static void rememberSwitch() {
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
	@Test
	public void testJavaWriteIsReadBackByTheNativeEngine() throws Exception {
		File saved = runScenario(false, false);
		assertArrayEquals("the native engine must read back what the java path wrote",
			expectedBytes(), readBack(saved, true, BASE, BLOCK_LEN));
	}

	/**
	 * The inverse: a write made with the native engine on must be readable after reopening with the
	 * switch off, because a program written by the native engine has to stay a Java-readable
	 * program.
	 */
	@Test
	public void testNativeWriteIsReadBackByTheJavaEngine() throws Exception {
		File saved = runScenario(true, false);
		assertArrayEquals("the java engine must read back what the native path wrote",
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
		assertArrayEquals("the native engine must read back the first half", firstHalf,
			readBack(javaSaved, true, BASE, SEAM_LOCAL));
		assertArrayEquals("the native engine must read back the second half", secondHalf,
			readBack(javaSaved, true, BASE + SEAM_LOCAL, BLOCK_LEN - SEAM_LOCAL));

		File nativeSaved = runScenario(true, true);
		assertArrayEquals("the java engine must read back the first half", firstHalf,
			readBack(nativeSaved, false, BASE, SEAM_LOCAL));
		assertArrayEquals("the java engine must read back the second half", secondHalf,
			readBack(nativeSaved, false, BASE + SEAM_LOCAL, BLOCK_LEN - SEAM_LOCAL));
	}

	/* ==================== scenario ==================== */

	private File runScenario(boolean nativeOn, boolean split) throws Exception {
		Opened side = open(nativeOn);
		try {
			Fixture fixture = build(side);
			// Local 0x3c..0x4b: the last four bytes of layer 0 and the first twelve of layer 1.
			assertEquals("batch write length", BATCH.length,
				fixture.block.putBytes(address(BASE + SEAM_LOCAL - 4), BATCH));
			fixture.block.putByte(address(BASE + BLOCK_LEN - 1), TAIL);

			byte[] expected = expectedBytes();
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
		byte[] expected = new byte[BLOCK_LEN];
		for (int i = 0; i < expected.length; i++) {
			expected[i] = (byte) ((SOURCE_OFFSET + i) & 0xff);
		}
		System.arraycopy(BATCH, 0, expected, SEAM_LOCAL - 4, BATCH.length);
		expected[BLOCK_LEN - 1] = TAIL;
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

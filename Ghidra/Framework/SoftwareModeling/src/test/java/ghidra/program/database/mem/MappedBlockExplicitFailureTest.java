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

import java.util.Arrays;
import java.util.List;

import org.junit.*;

import db.DBHandle;
import generic.test.AbstractGenericTest;
import ghidra.program.database.ProgramDB;
import ghidra.program.database.map.AddressMapDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressFactory;
import ghidra.program.model.lang.*;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.mem.MemoryBlockType;
import ghidra.program.util.DefaultLanguageService;
import ghidra.util.Lock;
import ghidra.util.task.TaskMonitor;

/**
 * T1 LS-1 U6 / A11 "now" step, re-baselined by C5d: mapped sub-block <em>creation</em> is still
 * refused on the product path, while mapped <em>reads and writes</em> are now served by the
 * kernel when the native memory switch is on (the mapped side state is pushed and the source
 * image attached on demand), and by the Java {@code SubMemoryBlock} walk when the switch is off.
 * <p>
 * A mapped block that was assembled directly through the adapter (the oracle fixture shape)
 * therefore serves both switches identically.  The explicit-failure coverage that remains is a
 * mapped block whose source address no block covers: the kernel has no terminal extent and the
 * read/write fails with the {@code gn_mem} -23 message — never a silent Java fallback.  The
 * creation guards keep the "no DB row written" side-effect check.
 */
public class MappedBlockExplicitFailureTest extends AbstractGenericTest {

	private static final long MAX_SUB_BLOCK_SIZE = 16;
	private static final String SWITCH = "ghidra.db.nativeMem.enabled";
	private static final String UNSUPPORTED =
		"T1: mapped sub-blocks are not supported in the product runtime (A11/U6)";
	private static final String READ_DENIED =
		"T1: mapped sub-block read is not served by the native memory runtime";
	private static final String WRITE_DENIED =
		"T1: mapped sub-block write is not served by the native memory runtime";
	private static final String MISSING_SOURCE =
		" (gn_mem code -13: mem: the kernel could not serve this read (manager closed, chain expired, or a chain read failed))";

	private static String ambientSwitch;

	private ProgramDB program;
	private DBHandle handle;
	private AddressFactory addressFactory;
	private AddressMapDB addrMap;
	private Lock lock;
	private MemoryMapDB mem;
	private MemoryMapDBAdapterV3 adapter;
	private long txID;
	private int ptxID;

	@BeforeClass
	public static void saveSwitch() {
		ambientSwitch = System.getProperty(SWITCH);
	}

	@AfterClass
	public static void restoreSwitch() {
		if (ambientSwitch == null) {
			System.clearProperty(SWITCH);
		}
		else {
			System.setProperty(SWITCH, ambientSwitch);
		}
	}

	@Before
	public void setUp() throws Exception {
		Language language = getLanguage("Toy:BE:64:default");
		CompilerSpec compilerSpec = language.getDefaultCompilerSpec();
		program = new ProgramDB("Test", language, compilerSpec, this);
		ptxID = program.startTransaction("test");
		addressFactory = language.getAddressFactory();
		addrMap = program.getAddressMap();
		lock = new Lock("Test");
	}

	@After
	public void tearDown() throws Exception {
		program.endTransaction(ptxID, true);
		if (handle != null) {
			handle.endTransaction(txID, true);
			handle.close();
		}
		program.release(this);
	}

	/**
	 * R1/R2 + the adapter backstop: every product creation entry point for mapped blocks fails
	 * with the fixed type/message before any block or sub-block record is written.
	 */
	@Test
	public void testMappedCreationFailsWithoutWritingRows() throws Exception {
		openMemory(false);
		Address source = addr(0x8000);
		MemoryBlockDB sourceBlock = (MemoryBlockDB) mem.createInitializedBlock("source", source, 16,
			(byte) 0x5a, TaskMonitor.DUMMY, false);
		assertNotNull(sourceBlock);
		assertEquals(1, adapter.getMemoryBlocks().size());

		for (boolean nativeOn : new boolean[] { false, true }) {
			openMemory(nativeOn);
			assertCreationDenied(() -> mem.createByteMappedBlock("byte.mapped." + nativeOn,
				addr(0x1000), source, 8, null, false));
			assertCreationDenied(() -> mem.createBitMappedBlock("bit.mapped." + nativeOn,
				addr(0x1000), source, 8, false));

			// The cloned-block path and the adapter's own entry point must not bypass the guard.
			// Clone the mapped template built directly through the adapter (its isMapped() is true).
			MemoryBlock template = createMappedBlock("clone.template." + nativeOn, addr(0x2000));
			int before = adapter.getMemoryBlocks().size();
			assertCreationDenied(() -> mem.createBlock(template, "clone." + nativeOn, addr(0x1000),
				8));
			assertCreationDenied(() -> adapter.createBlock(MemoryBlockType.BYTE_MAPPED,
				"adapter.byte." + nativeOn, addr(0x1000), 8, source, false, MemoryBlock.READ, 0));
			assertCreationDenied(() -> adapter.createBlock(MemoryBlockType.BIT_MAPPED,
				"adapter.bit." + nativeOn, addr(0x1000), 8, source, false, MemoryBlock.READ, 0));

			assertEquals("no mapped block may be persisted on the product path", before,
				adapter.getMemoryBlocks().size());
			assertEquals("the source block stays untouched", (byte) 0x5a,
				sourceBlock.getByte(0));
		}
	}

	/**
	 * R3 re-baselined by C5d: a mapped sub-block assembled directly through the adapter reads
	 * through the Java baseline with the native switch off and through the kernel with the
	 * switch on; both answer the source block's byte.
	 */
	@Test
	public void testMappedReadIsServedWithSwitchOffAndOn() throws Exception {
		for (boolean nativeOn : new boolean[] { false, true }) {
			openMemory(nativeOn);
			MemoryBlockDB mapped = createMappedBlock("mapped.read." + nativeOn, addr(0x1000));
			long readsBefore = MemoryBlockDB.getNativeServedReads();
			assertEquals("switch " + (nativeOn ? "on" : "off") + ": mapped byte", (byte) 0x44,
				mapped.getByte(0));
			byte[] actual = new byte[8];
			assertEquals(8, mapped.getBytes(0, actual, 0, 8));
			assertArrayEquals(filled(8, (byte) 0x44), actual);
			assertEquals((byte) 0x44, mapped.getByte(addr(0x1000)));
			actual = new byte[8];
			assertEquals(8, mapped.getBytes(addr(0x1000), actual, 0, 8));
			assertArrayEquals(filled(8, (byte) 0x44), actual);
			long served = MemoryBlockDB.getNativeServedReads() - readsBefore;
			if (nativeOn) {
				assertEquals("the mapped reads must be served by the kernel", 4, served);
			}
			else {
				assertEquals("switch off keeps the Java mapped baseline", 0, served);
			}
			assertEquals(0L, MemoryMapDB.getMemFallbackWarnings());
		}
	}

	/**
	 * R4 re-baselined by C5d: the mapped fixture writes through the Java baseline with the
	 * switch off and through the kernel with the switch on; both land in the source block.
	 */
	@Test
	public void testMappedWriteIsServedWithSwitchOffAndOn() throws Exception {
		for (boolean nativeOn : new boolean[] { false, true }) {
			openMemory(nativeOn);
			MemoryBlockDB mapped = createMappedBlock("mapped.write." + nativeOn, addr(0x1000));
			MemoryBlockDB source = mappedSource;
			byte[] before = readFully(source, 8);
			long writesBefore = MemoryBlockDB.getNativeServedWrites();
			mapped.putByte(addr(0x1000), (byte) 0x77);
			assertEquals("switch " + (nativeOn ? "on" : "off") + ": mapped byte", (byte) 0x77,
				mapped.getByte(0));
			mapped.putBytes(addr(0x1001), filled(2, (byte) 0x66), 0, 2);
			byte[] expected = before.clone();
			expected[0] = (byte) 0x77;
			expected[1] = (byte) 0x66;
			expected[2] = (byte) 0x66;
			assertArrayEquals("the mapped write lands in the source block", expected,
				readFully(source, 8));
			long served = MemoryBlockDB.getNativeServedWrites() - writesBefore;
			if (nativeOn) {
				assertEquals("the mapped writes must be served by the kernel", 2, served);
			}
			else {
				assertEquals("switch off keeps the Java mapped write baseline", 0, served);
			}
			assertEquals(0L, MemoryMapDB.getMemFallbackWarnings());
		}
	}

	/**
	 * C5d explicit failure: a mapped block whose source address no block covers has no terminal
	 * extent for the kernel; the read and the write fail deterministically with the gn_mem -13
	 * meaning, and neither counts as a served access.
	 */
	@Test
	public void testMappedBlockWithMissingSourceFailsExplicitly() throws Exception {
		openMemory(true);
		MemoryBlockDB mapped = createMappedBlockToSource("mapped.missing", addr(0x1000),
			addr(0x9100));
		long readsBefore = MemoryBlockDB.getNativeServedReads();
		long writesBefore = MemoryBlockDB.getNativeServedWrites();
		try {
			mapped.getByte(0);
			fail("a mapped block whose source is not in the map must fail explicitly");
		}
		catch (MemoryAccessException e) {
			assertEquals(READ_DENIED + MISSING_SOURCE, e.getMessage());
		}
		try {
			mapped.putByte(addr(0x1000), (byte) 0x77);
			fail("a mapped block whose source is not in the map must fail explicitly");
		}
		catch (MemoryAccessException e) {
			assertEquals(WRITE_DENIED + MISSING_SOURCE, e.getMessage());
		}
		assertEquals("the failure must not be a served read", readsBefore,
			MemoryBlockDB.getNativeServedReads());
		assertEquals("the failure must not be a served write", writesBefore,
			MemoryBlockDB.getNativeServedWrites());
	}

	/** A non-mapped block still writes through both paths; the guard must be mapped-only. */
	@Test
	public void testNormalBufferReadWriteStillWorks() throws Exception {
		for (boolean nativeOn : new boolean[] { false, true }) {
			openMemory(nativeOn);
			MemoryBlockDB block = (MemoryBlockDB) mem.createInitializedBlock("plain",
				addr(0x1000), 16, (byte) 0x11, TaskMonitor.DUMMY, false);
			byte[] actual = new byte[16];
			assertEquals(16, block.getBytes(0, actual, 0, actual.length));
			assertTrue(Arrays.equals(filled(16, (byte) 0x11), actual));
			block.putBytes(addr(0x1000), new byte[] { 0x22, 0x33 }, 0, 2);
			assertEquals((byte) 0x22, block.getByte(0));
			assertEquals((byte) 0x33, block.getByte(1));
		}
	}

	/* ==================== helpers ==================== */

	private void openMemory(boolean nativeOn) throws Exception {
		if (nativeOn) {
			System.setProperty(SWITCH, "true");
		}
		else {
			System.clearProperty(SWITCH);
		}
		DBHandle nextHandle = new DBHandle();
		txID = nextHandle.startTransaction();
		handle = nextHandle;
		mem = new MemoryMapDB(handle, addrMap, true, lock);
		adapter = new MemoryMapDBAdapterV3(handle, mem, MAX_SUB_BLOCK_SIZE, true);
		FileBytesAdapter fileBytesAdapter = new FileBytesAdapterV0(handle, true);
		mem.init(adapter, fileBytesAdapter);
		mem.setDomainObject(program);
	}

	/**
	 * Builds a byte-mapped block through the adapter, i.e. the same on-disk shape the Java oracle
	 * uses, resolving into an initialized source block at 0x9000.
	 */
	private MemoryBlockDB mappedSource;
	private MemoryBlockDB createMappedBlock(String name, Address start) throws Exception {
		mappedSource = (MemoryBlockDB) mem.createInitializedBlock(name + ".source",
			addr(0x9000), 8, (byte) 0x44, TaskMonitor.DUMMY, false);
		return createMappedBlockToSource(name, start, mappedSource.getStart());
	}

	/**
	 * Builds a byte-mapped block through the adapter whose mapped source starts at the given
	 * address; the caller decides whether a block exists there.
	 */
	private MemoryBlockDB createMappedBlockToSource(String name, Address start,
			Address sourceStart) throws Exception {
		long encoded = addrMap.getKey(sourceStart, true);
		List<SubMemoryBlock> subBlocks = Arrays.asList(new ByteMappedSubMemoryBlock(adapter,
			adapter.createSubBlockRecord(0, 0, 8, MemoryMapDBAdapter.SUB_TYPE_BYTE_MAPPED, 0,
				encoded)));
		MemoryBlockDB block = adapter.createBlock(name, start, 8, 0, subBlocks);
		return block;
	}

	private void assertCreationDenied(ThrowingRunnable action) throws Exception {
		try {
			action.run();
			fail("mapped block creation must be rejected on the product path");
		}
		catch (UnsupportedOperationException e) {
			assertEquals(UNSUPPORTED, e.getMessage());
		}
	}

	private byte[] readFully(MemoryBlockDB block, int size) throws Exception {
		byte[] bytes = new byte[size];
		assertEquals(size, block.getBytes(0, bytes, 0, size));
		return bytes;
	}

	private Address addr(long offset) {
		return addressFactory.getDefaultAddressSpace().getAddress(offset);
	}

	private static byte[] filled(int size, byte value) {
		byte[] bytes = new byte[size];
		Arrays.fill(bytes, value);
		return bytes;
	}

	private static Language getLanguage(String languageName) throws LanguageNotFoundException {
		LanguageService languageService = DefaultLanguageService.getLanguageService();
		return languageService.getLanguage(new LanguageID(languageName));
	}

	private interface ThrowingRunnable {
		void run() throws Exception;
	}
}

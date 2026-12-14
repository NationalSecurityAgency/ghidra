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
 * T1 LS-1 U6 / A11 "now" step: mapped sub-blocks are refused on the product path.
 * <p>
 * The Java {@code SubMemoryBlock} mapping semantics stay in the source tree as the oracle, but a
 * product caller must get a deterministic exception instead of silently reading through them.
 * These tests check the exception type/message and the "no DB row written / no source byte
 * changed" side-effect guards with the native memory switch off and on (the switch must not
 * bring mapped semantics back).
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
	 * R3: a mapped sub-block assembled directly through the adapter (the oracle fixture shape)
	 * cannot be read through the product {@code MemoryBlockDB} path, switch off or on.
	 */
	@Test
	public void testMappedReadFailsWithSwitchOffAndOn() throws Exception {
		for (boolean nativeOn : new boolean[] { false, true }) {
			openMemory(nativeOn);
			MemoryBlockDB mapped = createMappedBlock("mapped.read." + nativeOn, addr(0x1000));
			assertReadDenied(() -> mapped.getByte(0));
			assertReadDenied(() -> mapped.getBytes(0, new byte[8], 0, 8));
			// Address-based overloads must not route around the offset-based guards.
			assertReadDenied(() -> mapped.getByte(addr(0x1000)));
			assertReadDenied(() -> mapped.getBytes(addr(0x1000), new byte[8], 0, 8));
		}
	}

	/**
	 * R4: mapped writes fail without reaching the source block, so the oracle's re-entrant write
	 * semantics can never be invoked by a product caller.
	 */
	@Test
	public void testMappedWriteFailsWithoutChangingSource() throws Exception {
		for (boolean nativeOn : new boolean[] { false, true }) {
			openMemory(nativeOn);
			MemoryBlockDB source = (MemoryBlockDB) mem.createInitializedBlock("write.source",
				addr(0x8000), 8, (byte) 0x33, TaskMonitor.DUMMY, false);
			MemoryBlockDB mapped = createMappedBlock("mapped.write." + nativeOn, addr(0x1000));
			byte[] before = new byte[8];
			assertEquals(8, source.getBytes(0, before, 0, before.length));

			assertWriteDenied(() -> mapped.putByte(addr(0x1000), (byte) 0x77));
			assertWriteDenied(() -> mapped.putBytes(addr(0x1000), filled(8, (byte) 0x77), 0, 8));
			assertArrayEquals("a denied mapped write must not touch the source block", before,
				readFully(source, 8));
		}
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
	 * uses. The guard in {@link MemoryBlockDB} is what must reject the read/write, not the absence
	 * of a mapped row.
	 */
	private MemoryBlockDB mappedSource;
	private MemoryBlockDB createMappedBlock(String name, Address start) throws Exception {
		mappedSource = (MemoryBlockDB) mem.createInitializedBlock(name + ".source",
			addr(0x9000), 8, (byte) 0x44, TaskMonitor.DUMMY, false);
		long encoded = addrMap.getKey(mappedSource.getStart(), true);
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

	private void assertReadDenied(ThrowingRunnable action) throws Exception {
		try {
			action.run();
			fail("mapped block read must be rejected on the product path");
		}
		catch (MemoryAccessException e) {
			assertEquals(READ_DENIED, e.getMessage());
		}
	}

	private void assertWriteDenied(ThrowingRunnable action) throws Exception {
		try {
			action.run();
			fail("mapped block write must be rejected on the product path");
		}
		catch (MemoryAccessException e) {
			assertEquals(WRITE_DENIED, e.getMessage());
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

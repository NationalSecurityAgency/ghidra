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
import ghidra.program.database.map.AddressMap;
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
 * T1 LS-1 C8: mapped sub-block creation is the product path again. The adapter writes the block
 * row, the mapped sub-block row and the block's own address-map entries, exactly as upstream
 * does; the earlier A11/U6 refusal (and its test-only creation bit) is gone. Reads and writes of
 * a mapped span are served by the kernel with the native switch on and by the Java
 * {@code SubMemoryBlock} walk with it off.
 * <p>
 * What stays an explicit failure is a mapped block whose source address no block covers: the
 * kernel has no terminal extent and the read/write fails with the {@code gn_mem} code (-13 or
 * -23, depending on the leg) — never a silent Java fallback, and never counted as a served
 * access.
 */
public class MappedBlockExplicitFailureTest extends AbstractGenericTest {

	private static final long MAX_SUB_BLOCK_SIZE = 16;
	private static final String SWITCH = "ghidra.db.nativeMem.enabled";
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
	 * C8: with the switch off, both mapped creation entry points succeed, write the block and
	 * sub-block rows, and register the block's own range in the address map.
	 */
	@Test
	public void testMappedCreationSucceedsWithSwitchOff() throws Exception {
		openMemory(false);
		assertMappedCreationSucceeds("off");
	}

	/**
	 * C8: the same creation contract with the native switch on — mapped creation is not gated by
	 * the memory runtime at all.
	 */
	@Test
	public void testMappedCreationSucceedsWithSwitchOn() throws Exception {
		openMemory(true);
		assertMappedCreationSucceeds("on");
	}

	/**
	 * C8: the clone path ({@code Memory.createBlock(MemoryBlock, ...)}) and the adapter's own
	 * entry point create real mapped blocks; nothing is refused on the product path.
	 */
	@Test
	public void testMappedCloneAndAdapterCreationSucceed() throws Exception {
		openMemory(true);
		MemoryBlockDB source = createSourceBlock("clone.source");

		MemoryBlockDB byteMapped = (MemoryBlockDB) mem.createByteMappedBlock("clone.byte",
			addr(0x2000), source.getStart(), 8, null, false);
		assertNotNull(byteMapped);
		assertTrue(byteMapped.isMapped());
		assertEquals(MemoryBlockType.BYTE_MAPPED, byteMapped.getType());
		assertEquals("the new mapped block must be in the block list", byteMapped,
			mem.getBlock(addr(0x2000)));

		MemoryBlockDB clone = (MemoryBlockDB) mem.createBlock(byteMapped, "clone.copy",
			addr(0x3000), 8);
		assertNotNull(clone);
		assertTrue(clone.isMapped());
		assertEquals(MemoryBlockType.BYTE_MAPPED, clone.getType());
		assertEquals("the clone must resolve through the native address index", clone,
			mem.getBlock(addr(0x3000)));

		List<MemoryBlockDB> blocksBefore = List.copyOf(adapter.getMemoryBlocks());
		MemoryBlockDB adapterBit = adapter.createBlock(MemoryBlockType.BIT_MAPPED,
			"adapter.bit", addr(0x4000), 8, source.getStart(), false, MemoryBlock.READ, 0);
		assertNotNull(adapterBit);
		assertTrue(adapterBit.isMapped());
		assertEquals(MemoryBlockType.BIT_MAPPED, adapterBit.getType());
		assertEquals(blocksBefore.size() + 1, adapter.getMemoryBlocks().size());
		assertEquals(0L, MemoryMapDB.getMemFallbackWarnings());
	}

	/**
	 * C8+C7: a mapped read is served by the kernel. The retired switch no longer selects a Java
	 * baseline, so a cleared switch must also be served by the kernel.
	 */
	@Test
	public void testMappedReadIsServedByTheKernel() throws Exception {
		openMemory(false);
		MemoryBlockDB mapped = createMappedBlock("mapped.read.cleared", addr(0x1000));
		long readsBefore = MemoryBlockDB.getNativeServedReads();
		assertEquals("cleared switch: mapped byte", (byte) 0x44, mapped.getByte(0));
		byte[] actual = new byte[8];
		assertEquals(8, mapped.getBytes(0, actual, 0, 8));
		assertArrayEquals(filled(8, (byte) 0x44), actual);
		assertEquals((byte) 0x44, mapped.getByte(addr(0x1000)));
		actual = new byte[8];
		assertEquals(8, mapped.getBytes(addr(0x1000), actual, 0, 8));
		assertArrayEquals(filled(8, (byte) 0x44), actual);
		assertEquals("C7: the mapped reads must be served by the kernel even with the switch cleared",
			4, MemoryBlockDB.getNativeServedReads() - readsBefore);
		assertEquals(0L, MemoryMapDB.getMemFallbackWarnings());
	}

	/**
	 * C8+C7: a mapped write is served by the kernel and lands in the source block. The retired
	 * switch no longer selects a Java baseline, so a cleared switch must be served by the kernel.
	 */
	@Test
	public void testMappedWriteLandsInSourceThroughTheKernel() throws Exception {
		openMemory(false);
		MemoryBlockDB mapped = createMappedBlock("mapped.write.cleared", addr(0x1000));
		MemoryBlockDB source = mappedSource;
		byte[] before = readFully(source, 8);
		long writesBefore = MemoryBlockDB.getNativeServedWrites();
		mapped.putByte(addr(0x1000), (byte) 0x77);
		assertEquals("cleared switch: mapped byte", (byte) 0x77, mapped.getByte(0));
		mapped.putBytes(addr(0x1001), filled(2, (byte) 0x66), 0, 2);
		byte[] expected = before.clone();
		expected[0] = (byte) 0x77;
		expected[1] = (byte) 0x66;
		expected[2] = (byte) 0x66;
		assertArrayEquals("the mapped write lands in the source block", expected,
			readFully(source, 8));
		assertEquals("C7: the mapped writes must be served by the kernel even with the switch " +
			"cleared", 2, MemoryBlockDB.getNativeServedWrites() - writesBefore);
		assertEquals(0L, MemoryMapDB.getMemFallbackWarnings());
	}

	/**
	 * C8 explicit failure: a mapped block whose source address no block covers has no terminal
	 * extent for the kernel; the read fails deterministically with a {@code gn_mem} code meaning
	 * "not served" (-13 unavailable or -23 overflow) and is not counted as a served read.
	 */
	@Test
	public void testMappedBlockWithMissingSourceReadFailsExplicitly() throws Exception {
		openMemory(true);
		MemoryBlockDB mapped = createMappedBlockToSource("mapped.missing.read", addr(0x1000),
			addr(0x9100));
		long readsBefore = MemoryBlockDB.getNativeServedReads();
		long writesBefore = MemoryBlockDB.getNativeServedWrites();
		try {
			mapped.getByte(0);
			fail("a mapped block whose source is not in the map must fail explicitly");
		}
		catch (MemoryAccessException e) {
			assertMappedFailure(READ_DENIED, e.getMessage());
		}
		assertEquals("the failure must not be a served read", readsBefore,
			MemoryBlockDB.getNativeServedReads());
		assertEquals("the failure must not be a served write", writesBefore,
			MemoryBlockDB.getNativeServedWrites());
	}

	/**
	 * C8 explicit failure: the write leg of the same shape fails the same way (-13/-23, never a
	 * Java rewrite) and is not counted as a served write.
	 */
	@Test
	public void testMappedBlockWithMissingSourceWriteFailsExplicitly() throws Exception {
		openMemory(true);
		MemoryBlockDB mapped = createMappedBlockToSource("mapped.missing.write", addr(0x1000),
			addr(0x9100));
		long readsBefore = MemoryBlockDB.getNativeServedReads();
		long writesBefore = MemoryBlockDB.getNativeServedWrites();
		try {
			mapped.putByte(addr(0x1000), (byte) 0x77);
			fail("a mapped block whose source is not in the map must fail explicitly");
		}
		catch (MemoryAccessException e) {
			assertMappedFailure(WRITE_DENIED, e.getMessage());
		}
		try {
			mapped.putBytes(addr(0x1000), filled(2, (byte) 0x66), 0, 2);
			fail("a mapped block whose source is not in the map must fail explicitly");
		}
		catch (MemoryAccessException e) {
			assertMappedFailure(WRITE_DENIED, e.getMessage());
		}
		assertEquals("the failure must not be a served read", readsBefore,
			MemoryBlockDB.getNativeServedReads());
		assertEquals("the failure must not be a served write", writesBefore,
			MemoryBlockDB.getNativeServedWrites());
	}

	/**
	 * C8 acceptance: a mapped block created and written through the product path is readable
	 * again from the persisted rows after the map is reopened (a second memory map on the same
	 * handle reloads blocks, sub-blocks and mapped records from the tables).
	 */
	@Test
	public void testMappedBlockSurvivesReopenAndStaysReadable() throws Exception {
		openMemory(true);
		MemoryBlockDB mapped = createMappedBlock("mapped.reopen", addr(0x1000));
		mapped.putBytes(addr(0x1000), filled(4, (byte) 0x5b), 0, 4);
		assertArrayEquals("the write reaches the source", filled(4, (byte) 0x5b),
			readFully(mappedSource, 4));

		MemoryMapDB reopened = new MemoryMapDB(handle, addrMap, true, lock);
		MemoryMapDBAdapterV3 reopenedAdapter =
			new MemoryMapDBAdapterV3(handle, reopened, MAX_SUB_BLOCK_SIZE, false);
		reopened.init(reopenedAdapter, new FileBytesAdapterV0(handle, false));
		reopened.setDomainObject(program);

		MemoryBlock reopenedMapped = reopened.getBlock(addr(0x1000));
		assertNotNull("the mapped block must be reloaded from its rows", reopenedMapped);
		assertTrue(reopenedMapped.isMapped());
		byte[] actual = new byte[4];
		assertEquals(4, reopenedMapped.getBytes(addr(0x1000), actual, 0, 4));
		assertArrayEquals("the reopened map must read the written bytes", filled(4, (byte) 0x5b),
			actual);
		reopenedMapped.putBytes(addr(0x1000), new byte[] { 0x31, 0x32 }, 0, 2);
		assertArrayEquals("the reopened map must stay writable",
			new byte[] { 0x31, 0x32, 0x5b, 0x5b }, readFully(mappedSource, 4));
		assertEquals(0L, MemoryMapDB.getMemFallbackWarnings());
	}

	/** A non-mapped block still reads and writes through both paths. */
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

	/**
	 * Creation through both product entry points, with the row and address-map side effects the
	 * upstream adapter produces.
	 */
	private void assertMappedCreationSucceeds(String leg) throws Exception {
		MemoryBlockDB source = createSourceBlock("create.source." + leg);
		int blocksBefore = adapter.getMemoryBlocks().size();

		MemoryBlockDB byteMapped = (MemoryBlockDB) mem.createByteMappedBlock(
			"byte.mapped." + leg, addr(0x1000), source.getStart(), 8, null, false);
		assertNotNull(byteMapped);
		assertTrue(byteMapped.isMapped());
		assertEquals(MemoryBlockType.BYTE_MAPPED, byteMapped.getType());
		assertEquals(8, byteMapped.getSize());

		MemoryBlockDB bitMapped = (MemoryBlockDB) mem.createBitMappedBlock(
			"bit.mapped." + leg, addr(0x2000), source.getStart(), 8, false);
		assertNotNull(bitMapped);
		assertTrue(bitMapped.isMapped());
		assertEquals(MemoryBlockType.BIT_MAPPED, bitMapped.getType());

		assertEquals("both mapped blocks must be persisted", blocksBefore + 2,
			adapter.getMemoryBlocks().size());
		assertEquals("the byte-mapped block must be found", byteMapped, mem.getBlock(addr(0x1000)));
		assertEquals("the bit-mapped block must be found", bitMapped, mem.getBlock(addr(0x2000)));

		// C8: the created block's own range is registered in the address map (upstream
		// updateAddressMapForAllAddresses call, restored).
		for (Address start : new Address[] { addr(0x1000), addr(0x2000) }) {
			assertNotEquals("the mapped block start must have an address-map entry",
				AddressMap.INVALID_ADDRESS_KEY, addrMap.getKey(start, false));
			assertNotEquals("the mapped block end must have an address-map entry",
				AddressMap.INVALID_ADDRESS_KEY, addrMap.getKey(start.add(7), false));
		}

		assertEquals("the source block stays untouched", (byte) 0x44,
			source.getByte(0));
		assertEquals(0L, MemoryMapDB.getMemFallbackWarnings());
	}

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

	private MemoryBlockDB createSourceBlock(String name) throws Exception {
		return (MemoryBlockDB) mem.createInitializedBlock(name, addr(0x9000), 16, (byte) 0x44,
			TaskMonitor.DUMMY, false);
	}

	private MemoryBlockDB mappedSource;

	/**
	 * Builds a byte-mapped block through the product API, resolving into an initialized source
	 * block at 0x9000.
	 */
	private MemoryBlockDB createMappedBlock(String name, Address start) throws Exception {
		mappedSource = createSourceBlock(name + ".source");
		return (MemoryBlockDB) mem.createByteMappedBlock(name, start, mappedSource.getStart(), 8,
			null, false);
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
		return adapter.createBlock(name, start, 8, 0, subBlocks);
	}

	/**
	 * Asserts the explicit mapped failure wording and that the kernel named -13 (unavailable) or
	 * -23 (overflow), i.e. an explicit "not served" answer rather than a silent Java fallback.
	 */
	private static void assertMappedFailure(String prefix, String message) {
		assertNotNull(message);
		assertTrue("unexpected mapped failure: " + message, message.startsWith(prefix));
		assertTrue("the kernel must name a not-served code: " + message,
			message.contains("(gn_mem code -13:") || message.contains("(gn_mem code -23:"));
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
}

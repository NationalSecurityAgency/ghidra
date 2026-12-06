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
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.util.DefaultLanguageService;
import ghidra.util.Lock;
import ghidra.util.task.TaskMonitor;

/**
 * Tests {@link MemoryBlockDB} reads through the native resolver: the
 * {@code ghidra.db.nativeMem.enabled} switch, the sub-block image push, and the ways a read
 * falls back to the Java sub-block path.
 * <p>
 * The whole class needs the native kernel: without {@link NativeMemoryView#tryLoad()} and
 * without a native buffer manager every test is skipped rather than failed.
 */
public class MemoryBlockNativeReadTest extends AbstractGenericTest {

	/** The switch the production code reads, kept here so one place changes if it moves. */
	static final String SWITCH = "ghidra.db.nativeMem.enabled";

	private static final long MAX_SUB_BLOCK_SIZE = 16;

	private static NativeMemoryView view;

	private MemoryMapDB mem;
	private MemoryMapDBAdapter adapter;
	private long mgr;
	private long txID;
	private DBHandle handle;
	private AddressFactory addressFactory;
	private ProgramDB program;
	private int ptxID;

	@BeforeClass
	public static void loadNativeView() {
		view = NativeMemoryView.tryLoad();
		assumeTrue("native memory kernel is not available", view != null);
	}

	@Before
	public void setUp() throws Exception {
		Language language = getLanguage("Toy:BE:64:default");
		CompilerSpec compilerSpec = language.getDefaultCompilerSpec();
		program = new ProgramDB("Test", language, compilerSpec, this);
		ptxID = program.startTransaction("test");

		handle = new DBHandle();
		txID = handle.startTransaction();

		addressFactory = language.getAddressFactory();
		AddressMapDB addrMap = program.getAddressMap();
		Lock lock = new Lock("Test");
		mem = new MemoryMapDB(handle, addrMap, true, lock);
		adapter = new MemoryMapDBAdapterV3(handle, mem, MAX_SUB_BLOCK_SIZE, true);
		FileBytesAdapter fileBytesAdapter = new FileBytesAdapterV0(handle, true);

		mem.init(adapter, fileBytesAdapter);
		mem.setDomainObject(program);

		mgr = handle.getNativeBufferMgrHandle();
		assumeTrue("native buffer manager is not active in this JVM", mgr != 0);

		System.clearProperty(SWITCH);
		MemoryMapDB.resetMemFallbackWarnings();
	}

	@After
	public void tearDown() throws Exception {
		System.clearProperty(SWITCH);
		program.endTransaction(ptxID, true);
		handle.endTransaction(txID, true);
		handle.close();
		program.release(this);
	}

	/**
	 * A block read with the switch off (the default) must stay entirely on the Java path:
	 * no sub-block image is pushed, so the kernel does not even know the block id.
	 */
	@Test
	public void testSwitchOffKeepsReadsOnTheJavaPath() throws Exception {
		MemoryBlockDB block = createBufferBlock("off", addr(0x1000), 16, (byte) 0x11);

		byte[] actual = new byte[16];
		assertEquals(16, block.getBytes(0, actual, 0, actual.length));
		assertArrayEquals(filled(16, (byte) 0x11), actual);
		assertEquals((byte) 0x11, block.getByte(5));

		byte[] probe = new byte[16];
		assertTrue("no image may be pushed while the switch is off",
			view.getInto(mgr, blockId(block), 0, probe, 0, 16) < 0);
		assertEquals(0L, MemoryMapDB.getMemFallbackWarnings());
	}

	/**
	 * A buffer span is the only span kind the kernel can serve in M1, so reading it must
	 * return the bytes the Java path returns, without counting a fallback.
	 */
	@Test
	public void testBufferSpanIsServedNatively() throws Exception {
		MemoryBlockDB block = createBufferBlock("buffered", addr(0x1000), 16, (byte) 0x11);
		System.setProperty(SWITCH, "true");

		byte[] actual = new byte[16];
		assertEquals(16, block.getBytes(0, actual, 0, actual.length));
		assertArrayEquals(filled(16, (byte) 0x11), actual);
		assertEquals((byte) 0x11, block.getByte(9));

		byte[] kernel = new byte[16];
		assertEquals("the pushed image must be faithful", 16,
			view.getInto(mgr, blockId(block), 0, kernel, 0, 16));
		assertArrayEquals(actual, kernel);
		assertEquals(0L, MemoryMapDB.getMemFallbackWarnings());
	}

	/**
	 * A read that touches a {@code FileBytes} span is refused by the kernel with
	 * {@code -12} after counting the bytes it would have needed. That code is the expected
	 * gap, not a fault: the bytes come back from Java and no fallback warning is counted.
	 */
	@Test
	public void testFileBytesSpanIsCountedAndFallsBackQuietly() throws Exception {
		FileBytes fileBytes = mem.createFileBytes("joined.bytes", 0, 16,
			new ByteArrayInputStream(sequence(0x40, 16)), TaskMonitor.DUMMY);
		MemoryBlockDB fileBytesBlock = (MemoryBlockDB) mem.createInitializedBlock("joined.fileBytes",
			addr(0x2000), fileBytes, 0, 16, false);
		MemoryBlockDB bufferBlock = createBufferBlock("joined.buffer", addr(0x2010), 16, (byte) 0x5a);
		MemoryBlockDB joined = (MemoryBlockDB) mem.join(fileBytesBlock, bufferBlock);
		assertEquals(32, joined.getSize());

		byte[] baseline = new byte[32];
		assertEquals(32, joined.getBytes(0, baseline, 0, baseline.length)); // switch off: Java

		System.setProperty(SWITCH, "true");
		long hitsBefore = view.fileBytesHits(mgr);
		byte[] actual = new byte[32];
		assertEquals(32, joined.getBytes(0, actual, 0, actual.length));
		assertArrayEquals(baseline, actual);
		assertTrue("a FileBytes span must be counted, not hidden",
			view.fileBytesHits(mgr) > hitsBefore);
		assertEquals("an expected gap is not a fallback fault", 0L,
			MemoryMapDB.getMemFallbackWarnings());

		// a read entirely inside the buffer span must not be counted as a gap
		long hitsAfter = view.fileBytesHits(mgr);
		byte[] tail = new byte[16];
		assertEquals(16, joined.getBytes(16, tail, 0, tail.length));
		assertArrayEquals(Arrays.copyOfRange(baseline, 16, 32), tail);
		assertEquals(hitsAfter, view.fileBytesHits(mgr));
		assertEquals(0L, MemoryMapDB.getMemFallbackWarnings());
	}

	/**
	 * One block, three span kinds: {@code FileBytes} at 0..7, buffer at 8..15, uninitialized
	 * at 16..23. The kernel would serve an uninitialized span as zeros, which is not what
	 * Java does, so those reads must stay on the Java path even though the block also
	 * carries a {@code FileBytes} span.
	 */
	@Test
	public void testUninitializedSpanNeverReachesTheKernel() throws Exception {
		MemoryBlockDB mixed = createThreeKindBlock("threeKind", addr(0x3000));
		System.setProperty(SWITCH, "true");

		// buffer segment: served, and the FileBytes span is not touched
		long hitsBefore = view.fileBytesHits(mgr);
		assertEquals((byte) 0x77, mixed.getByte(8));
		assertEquals(hitsBefore, view.fileBytesHits(mgr));

		// FileBytes segment: the kernel counts the gap and Java answers
		assertEquals((byte) 0x40, mixed.getByte(0));
		assertTrue(view.fileBytesHits(mgr) > hitsBefore);

		// uninitialized segment: Java's exception, and the kernel is never asked
		long hitsAfterFileBytes = view.fileBytesHits(mgr);
		try {
			mixed.getByte(16);
			fail("reading an uninitialized span must throw");
		}
		catch (MemoryAccessException e) {
			// expected
		}
		assertEquals("an uninitialized read must not reach the kernel", hitsAfterFileBytes,
			view.fileBytesHits(mgr));

		// a read crossing all three spans still ends in Java's exception, never in zeros
		byte[] dst = new byte[24];
		Arrays.fill(dst, (byte) 0xCC);
		try {
			mixed.getBytes(0, dst, 0, dst.length);
			fail("crossing the uninitialized span must throw");
		}
		catch (MemoryAccessException e) {
			// expected
		}
		assertEquals(0L, MemoryMapDB.getMemFallbackWarnings());
	}

	/**
	 * A read whose block image was dropped underneath the Java layer is a fault: the kernel's
	 * refusal is counted, and Java re-reads the whole range, so no partial or zeroed bytes from
	 * the kernel can leak into the result.
	 * <p>
	 * A detached image reports {@code -2} ("block not attached") rather than
	 * {@code -13} ("chain unavailable"), which is the documented contract of
	 * {@code NativeMemoryView.detach}; {@code -13} has no reachable trigger from Java in this
	 * slice, so the test witnesses the fault branch through {@code -2}.
	 */
	@Test
	public void testDetachedImageFallsBackAndWarns() throws Exception {
		MemoryBlockDB block = createBufferBlock("dropped", addr(0x4000), 16, (byte) 0x33);
		System.setProperty(SWITCH, "true");

		byte[] baseline = new byte[16];
		assertEquals(16, block.getBytes(0, baseline, 0, baseline.length));
		assertTrue("the block must be attached by the first read",
			view.detach(mgr, blockId(block)));

		byte[] actual = new byte[16];
		Arrays.fill(actual, (byte) 0xCC);
		assertEquals(16, block.getBytes(0, actual, 0, actual.length));
		assertArrayEquals("the whole range must come back from Java", baseline, actual);
		assertEquals(NativeMemoryView.GN_MEM_ILLEGAL_ARG, view.lastErrorCode());
		assertEquals(1L, MemoryMapDB.getMemFallbackWarnings());
	}

	/**
	 * A structural change (here a join) changes the sub-block list, so the pushed image has
	 * to be reloaded. A stale image would clamp the read at the old block end and silently
	 * shorten it.
	 */
	@Test
	public void testJoinReloadsThePushedImage() throws Exception {
		MemoryBlockDB first = createBufferBlock("join.first", addr(0x5000), 16, (byte) 0x11);
		MemoryBlockDB second = createBufferBlock("join.second", addr(0x5010), 16, (byte) 0x22);
		System.setProperty(SWITCH, "true");

		byte[] head = new byte[16];
		assertEquals(16, first.getBytes(0, head, 0, head.length)); // pushes the one-span image

		MemoryBlockDB joined = (MemoryBlockDB) mem.join(first, second);
		assertEquals(32, joined.getSize());

		byte[] both = new byte[32];
		assertEquals("a stale image would return only the old 16 bytes", 32,
			joined.getBytes(0, both, 0, both.length));
		assertArrayEquals(filled(16, (byte) 0x11), Arrays.copyOfRange(both, 0, 16));
		assertArrayEquals(filled(16, (byte) 0x22), Arrays.copyOfRange(both, 16, 32));
		assertEquals(0L, MemoryMapDB.getMemFallbackWarnings());
	}

	/**
	 * Argument checking must not change with the switch on: the Java path's
	 * {@link IndexOutOfBoundsException} and its end-of-block clamp stay exactly as they
	 * were, and the clamp is not counted as a fallback.
	 */
	@Test
	public void testArgumentChecksAreUnchanged() throws Exception {
		MemoryBlockDB block = createBufferBlock("guarded", addr(0x6000), 16, (byte) 0x11);
		System.setProperty(SWITCH, "true");

		byte[] dst = new byte[8];
		try {
			block.getBytes(0, dst, 0, 9);
			fail("a length past the destination must throw");
		}
		catch (IndexOutOfBoundsException e) {
			// expected
		}
		try {
			block.getBytes(-1, dst, 0, dst.length);
			fail("a negative offset must throw");
		}
		catch (IndexOutOfBoundsException e) {
			// expected
		}
		try {
			block.getBytes(16, dst, 0, dst.length);
			fail("an offset at the block end must throw");
		}
		catch (IndexOutOfBoundsException e) {
			// expected
		}

		byte[] tail = new byte[8];
		assertEquals("a read that overruns the block is clamped, not rejected", 4,
			block.getBytes(12, tail, 0, tail.length));
		assertArrayEquals("only the bytes that fit in the block are written",
			Arrays.copyOfRange(filled(16, (byte) 0x11), 12, 16), Arrays.copyOf(tail, 4));
		assertEquals(0L, MemoryMapDB.getMemFallbackWarnings());
	}

	/* ==================== helpers ==================== */

	private Address addr(long offset) {
		return addressFactory.getDefaultAddressSpace().getAddress(offset);
	}

	private static Language getLanguage(String languageName) throws LanguageNotFoundException {
		LanguageService languageService = DefaultLanguageService.getLanguageService();
		return languageService.getLanguage(new LanguageID(languageName));
	}

	private int blockId(MemoryBlockDB block) {
		return (int) block.getID();
	}

	private MemoryBlockDB createBufferBlock(String name, Address start, int size, byte fill)
			throws Exception {
		return (MemoryBlockDB) mem.createInitializedBlock(name, start, size, fill,
			TaskMonitor.DUMMY, false);
	}

	/**
	 * Builds one block whose sub-block spans use three different kinds: {@code FileBytes} at
	 * 0..7, buffer at 8..15 and uninitialized at 16..23.
	 * <p>
	 * The public {@code Memory} API cannot produce this mix: {@code join} refuses blocks that
	 * differ in initialized-ness, and initialize/uninitialize replace every sub-block at
	 * once. The sub-block records are therefore created through the adapter, which is the
	 * same shape a reader finds in the sub-block table.
	 * @param name block name
	 * @param start block start address
	 * @return the new block
	 * @throws Exception if the records cannot be created
	 */
	private MemoryBlockDB createThreeKindBlock(String name, Address start) throws Exception {
		FileBytes fileBytes = mem.createFileBytes(name + ".bytes", 0, 8,
			new ByteArrayInputStream(sequence(0x40, 8)), TaskMonitor.DUMMY);
		DBBuffer buffer = handle.createBuffer(8);
		for (int i = 0; i < 8; i++) {
			buffer.putByte(i, (byte) 0x77);
		}

		List<SubMemoryBlock> subBlocks = new ArrayList<>();
		subBlocks.add(new FileBytesSubMemoryBlock(adapter, adapter.createSubBlockRecord(0, 0, 8,
			MemoryMapDBAdapter.SUB_TYPE_FILE_BYTES, (int) fileBytes.getId(), 0)));
		subBlocks.add(new BufferSubMemoryBlock(adapter, adapter.createSubBlockRecord(0, 8, 8,
			MemoryMapDBAdapter.SUB_TYPE_BUFFER, buffer.getId(), 0)));
		subBlocks.add(new UninitializedSubMemoryBlock(adapter, adapter.createSubBlockRecord(0, 16, 8,
			MemoryMapDBAdapter.SUB_TYPE_UNINITIALIZED, 0, 0)));

		return adapter.createBlock(name, start, 24, 0, subBlocks);
	}

	private static byte[] filled(int size, byte value) {
		byte[] bytes = new byte[size];
		Arrays.fill(bytes, value);
		return bytes;
	}

	private static byte[] sequence(int first, int size) {
		byte[] bytes = new byte[size];
		for (int i = 0; i < size; i++) {
			bytes[i] = (byte) (first + i);
		}
		return bytes;
	}
}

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
	private static final String TABLE_SWITCH = "ghidra.db.nativeTable.enabled";

	private static final long MAX_SUB_BLOCK_SIZE = 16;

	private static NativeMemoryView view;
	private static String ambientSwitch;
	private static String ambientTableSwitch;

	private MemoryMapDB mem;
	private MemoryMapDBAdapter adapter;
	private AddressMapDB addrMap;
	private Lock lock;
	private long mgr;
	private long txID;
	private DBHandle handle;
	private AddressFactory addressFactory;
	private ProgramDB program;
	private int ptxID;
	private File savedFile;

	@BeforeClass
	public static void loadNativeView() {
		view = NativeMemoryView.tryLoad();
		assumeTrue("native memory kernel is not available", view != null);
		ambientSwitch = System.getProperty(SWITCH);
		ambientTableSwitch = System.getProperty(TABLE_SWITCH);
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
		addrMap = program.getAddressMap();
		lock = new Lock("Test");

		mgr = handle.getNativeBufferMgrHandle();
		assumeTrue("native buffer manager is not active in this JVM", mgr != 0);

		System.clearProperty(SWITCH);
		MemoryMapDB.resetMemFallbackWarnings();
		MemoryMapDB.resetNativeCrossReads();
	}

	@After
	public void tearDown() throws Exception {
		if (ambientSwitch == null) {
			System.clearProperty(SWITCH);
		}
		else {
			System.setProperty(SWITCH, ambientSwitch);
		}
		if (ambientTableSwitch == null) {
			System.clearProperty(TABLE_SWITCH);
		}
		else {
			System.setProperty(TABLE_SWITCH, ambientTableSwitch);
		}
		program.endTransaction(ptxID, true);
		handle.endTransaction(txID, true);
		handle.close();
		if (savedFile != null) {
			savedFile.delete();
		}
		program.release(this);
	}

	/**
	 * A block read with the switch off (the default) must stay entirely on the Java path:
	 * no sub-block image is pushed, so the kernel does not even know the block id.
	 */
	@Test
	public void testSwitchOffKeepsReadsOnTheJavaPath() throws Exception {
		mem = openMemory(false);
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
		mem = openMemory(true);
		MemoryBlockDB block = createBufferBlock("buffered", addr(0x1000), 16, (byte) 0x11);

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
	 * A {@code FileBytes} span is served from the unmodified chain of the file it was cut from:
	 * the block window starts at {@code fileBytesOffset} inside the file, and the kernel reads
	 * that window out of the original chain. Every byte of such a read must come from the kernel,
	 * the bytes must be the file's bytes, and the read must be neither a gap nor a fault.
	 * <p>
	 * The file is deliberately larger than one database buffer, because that is what makes its
	 * storage layer an indexed chain whose data nodes are allocated one at a time: such a layer
	 * starts out with none allocated, and only then is the original chain still the truth. A
	 * window that does not start at the beginning of the file also proves that the block offset
	 * and the offset inside the chain are not the same number.
	 */
	@Test
	public void testFileBytesSpanIsServedFromTheOriginalChain() throws Exception {
		mem = openMemory(true);
		byte[] content = sequence(0x11, 0x10000);
		FileBytes fileBytes = mem.createFileBytes("served.bytes", 0, content.length,
			new ByteArrayInputStream(content), TaskMonitor.DUMMY);
		long fileOffset = 40000;
		int size = 20000;
		MemoryBlockDB block = (MemoryBlockDB) mem.createInitializedBlock("served.fileBytes",
			addr(0x2000), fileBytes, fileOffset, size, false);
		assertEquals(size, block.getSize());

		// the answer the java path would give, read straight out of the file bytes
		byte[] expected = new byte[size];
		assertEquals(size, fileBytes.getModifiedBytes(fileOffset, expected, 0, size));

		long hitsBefore = view.fileBytesHits(mgr);
		long skippedBefore = MemoryBlockDB.getFileBytesSkipped();
		byte[] actual = new byte[size];
		assertEquals(size, block.getBytes(0, actual, 0, size));
		assertArrayEquals("a served FileBytes read must answer the file's own bytes", expected,
			actual);
		assertEquals("every byte of a FileBytes span must come from the kernel", (long) size,
			view.fileBytesHits(mgr) - hitsBefore);
		assertEquals("a served FileBytes read is not a gap", 0L,
			MemoryBlockDB.getFileBytesSkipped() - skippedBefore);
		assertEquals("a served FileBytes read is not a fault", 0, block.getNativeFaultCode());
		assertEquals(0L, MemoryMapDB.getMemFallbackWarnings());

		// the image the kernel was handed has to be the faithful one
		byte[] kernel = new byte[size];
		assertEquals(size, view.getInto(mgr, blockId(block), 0, kernel, 0, size));
		assertArrayEquals(expected, kernel);

		// one byte out of the same window is served too, and counts as one byte
		hitsBefore = view.fileBytesHits(mgr);
		assertEquals("the last byte of the window must be served", expected[size - 1],
			block.getByte(size - 1));
		assertEquals(1L, view.fileBytesHits(mgr) - hitsBefore);
		assertEquals(0L, MemoryMapDB.getMemFallbackWarnings());
	}

	/**
	 * The first write to a file's bytes ends native reads of that whole file: from then on the
	 * layered chain holds the truth and the kernel, which only has the original chain, would
	 * answer stale bytes. The read must stay in Java, answer the modified bytes, and be counted
	 * as an expected gap instead of a fallback fault.
	 */
	@Test
	public void testFileBytesSpanIsNotServedOnceItHasBeenWritten() throws Exception {
		mem = openMemory(true);
		byte[] content = sequence(0x21, 0x10000);
		FileBytes fileBytes = mem.createFileBytes("written.bytes", 0, content.length,
			new ByteArrayInputStream(content), TaskMonitor.DUMMY);
		long fileOffset = 40000;
		int size = 20000;
		MemoryBlockDB block = (MemoryBlockDB) mem.createInitializedBlock("written.fileBytes",
			addr(0x4000), fileBytes, fileOffset, size, false);

		byte[] expected = new byte[size];
		assertEquals(size, fileBytes.getModifiedBytes(fileOffset, expected, 0, size));
		byte[] before = new byte[size];
		assertEquals("an untouched file must be served", size, block.getBytes(0, before, 0, size));
		assertArrayEquals(expected, before);

		fileBytes.putByte(fileOffset + 123, (byte) 0x77);
		expected[123] = (byte) 0x77;

		long hitsBefore = view.fileBytesHits(mgr);
		long skippedBefore = MemoryBlockDB.getFileBytesSkipped();
		byte[] after = new byte[size];
		assertEquals(size, block.getBytes(0, after, 0, size));
		assertArrayEquals("a written FileBytes span must answer the modified bytes", expected,
			after);
		assertEquals("a written FileBytes span must not reach the kernel", hitsBefore,
			view.fileBytesHits(mgr));
		assertEquals("a written FileBytes span is an expected gap, counted once", 1L,
			MemoryBlockDB.getFileBytesSkipped() - skippedBefore);
		assertEquals("an expected gap is not a fallback fault", 0L,
			MemoryMapDB.getMemFallbackWarnings());
		assertEquals("an expected gap is not a fault", 0, block.getNativeFaultCode());
	}

	/**
	 * A file whose whole content fits in one database buffer keeps that buffer allocated from the
	 * moment it is created, so its layered chain is never sparse and the file can never be served
	 * from the original chain: its reads stay in Java and are counted as expected gaps. The buffer
	 * span joined to it is still served, and it is that read that pushes the block's image.
	 */
	@Test
	public void testSmallFileBytesAreNeverServed() throws Exception {
		mem = openMemory(true);
		FileBytes fileBytes = mem.createFileBytes("joined.bytes", 0, 16,
			new ByteArrayInputStream(sequence(0x40, 16)), TaskMonitor.DUMMY);
		MemoryBlockDB fileBytesBlock = (MemoryBlockDB) mem.createInitializedBlock("joined.fileBytes",
			addr(0x2000), fileBytes, 0, 16, false);
		MemoryBlockDB bufferBlock = createBufferBlock("joined.buffer", addr(0x2010), 16, (byte) 0x5a);
		MemoryBlockDB joined = (MemoryBlockDB) mem.join(fileBytesBlock, bufferBlock);
		assertEquals(32, joined.getSize());

		byte[] expected = new byte[32];
		System.arraycopy(sequence(0x40, 16), 0, expected, 0, 16);
		System.arraycopy(filled(16, (byte) 0x5a), 0, expected, 16, 16);

		long hitsBefore = view.fileBytesHits(mgr);
		long skippedBefore = MemoryBlockDB.getFileBytesSkipped();
		byte[] actual = new byte[32];
		assertEquals(32, joined.getBytes(0, actual, 0, actual.length));
		assertArrayEquals("a FileBytes read must answer what the java path answers", expected,
			actual);
		assertEquals("a file that fits one buffer can never be served from its original chain",
			hitsBefore, view.fileBytesHits(mgr));
		assertEquals("that read is an expected gap, not a fault", 1L,
			MemoryBlockDB.getFileBytesSkipped() - skippedBefore);
		assertEquals(0L, MemoryMapDB.getMemFallbackWarnings());

		// the buffer half is still served, and the FileBytes half is still not
		long hitsAfterGap = view.fileBytesHits(mgr);
		byte[] tail = new byte[16];
		assertEquals(16, joined.getBytes(16, tail, 0, tail.length));
		assertArrayEquals(filled(16, (byte) 0x5a), tail);
		assertEquals("a served buffer read must not be counted", hitsAfterGap,
			view.fileBytesHits(mgr));
		assertEquals((byte) 0x40, joined.getByte(0));
		assertEquals("no FileBytes byte may reach the kernel", hitsAfterGap,
			view.fileBytesHits(mgr));
		assertEquals(0L, MemoryMapDB.getMemFallbackWarnings());

		// J-M3: the image pushed for the buffer read tiles the part beyond the buffer span
		// (here the FileBytes half) with an unrouted marker, so the initialized projection
		// carries only the buffer half: a forged FileBytes window would have leaked the
		// unroutable half into LS-2.
		List<NativeMemoryView.InitSegment> joinedSegments = new ArrayList<>();
		for (NativeMemoryView.InitSegment segment : view.initializedSegments(mgr)) {
			if (segment.blockId() == blockId(joined)) {
				joinedSegments.add(segment);
			}
		}
		assertEquals("only the routable buffer half may enter the projection", 1,
			joinedSegments.size());
		assertEquals(16L, joinedSegments.get(0).offHi() - joinedSegments.get(0).offLo());
	}

	/**
	 * One block, three span kinds: {@code FileBytes} at 0..7, buffer at 8..15, uninitialized
	 * at 16..23. The kernel would serve an uninitialized span as zeros, which is not what
	 * Java does, so those reads must stay on the Java path even though the block also
	 * carries a {@code FileBytes} span.
	 */
	@Test
	public void testUninitializedSpanNeverReachesTheKernel() throws Exception {
		mem = openMemory(true);
		MemoryBlockDB mixed = createThreeKindBlock("threeKind", addr(0x3000));

		// buffer segment: served, and the FileBytes span is not touched
		long hitsBefore = view.fileBytesHits(mgr);
		assertEquals((byte) 0x77, mixed.getByte(8));
		assertEquals(hitsBefore, view.fileBytesHits(mgr));

		// FileBytes segment: the gate keeps the read in Java, so nothing reaches the kernel
		assertEquals((byte) 0x40, mixed.getByte(0));
		assertEquals("a FileBytes read must not reach the kernel", hitsBefore,
			view.fileBytesHits(mgr));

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

		// J-M3: the image pushed for the buffer read tiles the FileBytes half with an
		// unrouted marker and the uninitialized span is never projected, so only the
		// buffer span's 8 bytes enter the initialized projection.
		List<NativeMemoryView.InitSegment> mixedSegments = new ArrayList<>();
		for (NativeMemoryView.InitSegment segment : view.initializedSegments(mgr)) {
			if (segment.blockId() == blockId(mixed)) {
				mixedSegments.add(segment);
			}
		}
		assertEquals("only the buffer span may enter the projection", 1, mixedSegments.size());
		assertEquals(8L, mixedSegments.get(0).offHi() - mixedSegments.get(0).offLo());
	}

	/**
	 * A read whose block image was dropped underneath the Java layer is a fault: the kernel's
	 * refusal is counted once and Java re-reads the whole range, so no partial or zeroed bytes
	 * from the kernel can leak into the result.
	 * <p>
	 * The fault is also latched: a block that cannot be served must not cost one doomed attach
	 * plus one warning on every read for the rest of its life. Only a structural change gives
	 * the block another chance.
	 * <p>
	 * A detached image reports {@code -2} ("block not attached") rather than
	 * {@code -13} ("chain unavailable"), which is the documented contract of
	 * {@code NativeMemoryView.detach}; {@code -13} has no reachable trigger from Java in this
	 * slice, so the test witnesses the fault branch through {@code -2}.
	 */
	@Test
	public void testDetachedImageLatchesAfterOneWarning() throws Exception {
		mem = openMemory(true);
		MemoryBlockDB block = createBufferBlock("dropped", addr(0x4000), 16, (byte) 0x33);

		byte[] baseline = new byte[16];
		assertEquals(16, block.getBytes(0, baseline, 0, baseline.length));
		assertTrue("the block must be attached by the first read",
			view.detach(mgr, blockId(block)));

		byte[] actual = new byte[16];
		Arrays.fill(actual, (byte) 0xCC);
		assertEquals(16, block.getBytes(0, actual, 0, actual.length));
		assertArrayEquals("the whole range must come back from Java", baseline, actual);
		// the kernel's own last-error slot cannot witness this: latching drops the image, and a
		// detach of a block the kernel no longer holds counts as a success, so the slot reads 0
		assertEquals("the fault code must be the kernel's refusal, not a short read",
			NativeMemoryView.GN_MEM_ILLEGAL_ARG, block.getNativeFaultCode());
		assertEquals("the first fault is counted", 1L, MemoryMapDB.getMemFallbackWarnings());

		for (int i = 0; i < 3; i++) {
			Arrays.fill(actual, (byte) 0xCC);
			assertEquals(16, block.getBytes(0, actual, 0, actual.length));
			assertArrayEquals(baseline, actual);
			assertEquals("a latched block must not be counted again", 1L,
				MemoryMapDB.getMemFallbackWarnings());
		}
		byte[] probe = new byte[16];
		assertTrue("a latched block must never push a new image",
			view.getInto(mgr, blockId(block), 0, probe, 0, 16) < 0);

		// a structural change clears the latch and allows exactly one more attempt; an initialized
		// block cannot be initialized again (DA187 D-5: explicit failure, no Java fallback), so
		// the block goes through the legal uninitialized -> initialized path
		block.uninitializeBlock();
		block.initializeBlock((byte) 0x66);
		byte[] refreshed = new byte[16];
		assertEquals(16, block.getBytes(0, refreshed, 0, refreshed.length));
		assertArrayEquals("the retry after the structural change must be served",
			filled(16, (byte) 0x66), refreshed);
		byte[] kernel = new byte[16];
		assertEquals("the latch must be clear again", 16,
			view.getInto(mgr, blockId(block), 0, kernel, 0, 16));
		assertArrayEquals(filled(16, (byte) 0x66), kernel);
		assertEquals("a successful retry is not a fault", 1L, MemoryMapDB.getMemFallbackWarnings());
	}

	/**
	 * A save-as replaces the native buffer manager behind the same {@link DBHandle}.  The
	 * memory map must report the live handle instead of a remembered one, and the block image
	 * must be pushed again under the new handle, so reads keep being served natively.
	 */
	@Test
	public void testSaveAsReattachesUnderTheLiveManager() throws Exception {
		mem = openMemory(true);
		MemoryBlockDB block = createBufferBlock("swapped", addr(0x7000), 16, (byte) 0x2b);

		byte[] baseline = new byte[16];
		assertEquals(16, block.getBytes(0, baseline, 0, baseline.length));
		assertEquals(0L, MemoryMapDB.getMemFallbackWarnings());

		mgr = handle.getNativeBufferMgrHandle();
		handle.endTransaction(txID, true);
		savedFile = File.createTempFile("nativeMemRead", ".gbf");
		assertTrue("save-as insists on a name that does not exist yet", savedFile.delete());
		handle.saveAs(savedFile, true, TaskMonitor.DUMMY);
		txID = handle.startTransaction();

		long newMgr = handle.getNativeBufferMgrHandle();
		assertTrue("a save-as must leave a working native buffer manager", newMgr != 0);
		assertNotEquals("a save-as must replace the native buffer manager", mgr, newMgr);
		assertEquals("the memory map must report the live handle, not the remembered one", newMgr,
			mem.getNativeBufferMgrHandle());

		byte[] actual = new byte[16];
		Arrays.fill(actual, (byte) 0xCC);
		assertEquals(16, block.getBytes(0, actual, 0, actual.length));
		assertArrayEquals(baseline, actual);
		byte[] kernel = new byte[16];
		assertEquals("the image must be pushed again under the new handle", 16,
			view.getInto(newMgr, blockId(block), 0, kernel, 0, 16));
		assertArrayEquals(baseline, kernel);
		assertEquals("a replaced buffer manager is not a fault", 0L,
			MemoryMapDB.getMemFallbackWarnings());
	}

	/**
	 * A structural change (here a join) changes the sub-block list, so the pushed image has
	 * to be reloaded. A stale image would clamp the read at the old block end and silently
	 * shorten it.
	 */
	@Test
	public void testJoinReloadsThePushedImage() throws Exception {
		mem = openMemory(true);
		MemoryBlockDB first = createBufferBlock("join.first", addr(0x5000), 16, (byte) 0x11);
		MemoryBlockDB second = createBufferBlock("join.second", addr(0x5010), 16, (byte) 0x22);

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
		mem = openMemory(true);
		MemoryBlockDB block = createBufferBlock("guarded", addr(0x6000), 16, (byte) 0x11);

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

	/* ==================== unit 4: cross-block read (U3) ==================== */

	/**
	 * A window that spans two adjacent initialized blocks is one kernel walk: the bytes and
	 * the count must be the Java loop's answer, and the read is counted as a native
	 * cross-block read (O2/O3).
	 */
	@Test
	public void testCrossBlockReadMatchesJavaLoop() throws Exception {
		mem = openMemory(true);
		createBufferBlock("first", addr(0x3000), 8, (byte) 0x11);
		createBufferBlock("second", addr(0x3008), 8, (byte) 0x22);

		byte[] actual = new byte[16];
		assertEquals("the whole window must be served by the kernel", 16,
			mem.getBytes(addr(0x3000), actual, 0, actual.length));
		byte[] expected = new byte[16];
		System.arraycopy(filled(8, (byte) 0x11), 0, expected, 0, 8);
		System.arraycopy(filled(8, (byte) 0x22), 0, expected, 8, 8);
		assertArrayEquals("both blocks' bytes must match the Java loop", expected, actual);
		assertEquals(1L, MemoryMapDB.getNativeCrossReads());
		assertEquals(0L, MemoryMapDB.getMemFallbackWarnings());
	}

	/**
	 * A read whose first byte is in a gap reports the same exception type and the same
	 * message text as the Java loop, from the kernel's no-bytes outcome (O2).
	 */
	@Test
	public void testNoBytesThrowsSameMemoryAccessException() throws Exception {
		mem = openMemory(true);
		createBufferBlock("later", addr(0x5000), 8, (byte) 0x11);

		byte[] dst = new byte[16];
		try {
			mem.getBytes(addr(0x4ff8), dst, 0, dst.length);
			fail("a read that starts in a gap must throw");
		}
		catch (MemoryAccessException e) {
			assertEquals("Unable to read bytes at " + addr(0x4ff8).toString(true),
				e.getMessage());
		}
		assertEquals(1L, MemoryMapDB.getNativeCrossReads());
		assertEquals(0L, MemoryMapDB.getMemFallbackWarnings());
	}

	/**
	 * C2c (DA187 D-5): a window that runs from an initialized block into a mapped block is
	 * split by the kernel at the mapped block's first byte (NOT_SERVED); the shell reports the
	 * mapped run as an explicit failure instead of resuming a second Java walk, until C5 serves
	 * mapped natively. The kernel probe still reports the prefix count and the stop address.
	 */
	@Test
	public void testNotServedFailsExplicitlyInsteadOfResumingJava() throws Exception {
		mem = openMemory(true);
		createBufferBlock("first", addr(0x3000), 8, (byte) 0x11);
		createBufferBlock("mapped.source", addr(0x4000), 8, (byte) 0x33);

		MemoryMapDB.setMappedOracleForTests(true);
		try {
			mem.createByteMappedBlock("mapped", addr(0x3008), addr(0x4000), 8, false);
		}
		finally {
			// product path from here on: the oracle flag only guards the fixture creation
			MemoryMapDB.setMappedOracleForTests(false);
		}

		try {
			// the shell read: the kernel serves the prefix, stops at the mapped block and
			// the shell fails explicitly instead of re-running the walk in Java.  It also
			// attaches the images the raw probe below needs.
			long before = MemoryMapDB.getNativeCrossReads();
			byte[] actual = new byte[16];
			Arrays.fill(actual, (byte) 0xCC);
			try {
				mem.getBytes(addr(0x3000), actual, 0, actual.length);
				fail("a mapped run must be an explicit failure, not a second Java walk");
			}
			catch (MemoryAccessException e) {
				assertEquals(
					"T1: mapped sub-block read is not served by the native memory runtime",
					e.getMessage());
			}
			assertEquals("exactly one kernel read is counted (no Java resume)", before + 1,
				MemoryMapDB.getNativeCrossReads());

			// the same window seen by the kernel alone: it serves the prefix and stops at the
			// mapped block, reporting where the walk stopped
			byte[] probe = new byte[16];
			NativeMemoryView.CrossReadResult result = view.getBytesAt(mgr,
				addr(0x3000).getAddressSpace().getSpaceID(), 0x3000, probe, 0, probe.length);
			assertNotNull("the kernel must answer the loop outcome", result);
			assertEquals(NativeMemoryView.GN_CROSS_READ_NOT_SERVED, result.status());
			assertEquals("only the initialized prefix is served by the kernel", 8,
				result.count());
			assertEquals("the mapped run is handed back at its own start", 0x3008L,
				result.endAddr());
			assertEquals(0L, MemoryMapDB.getMemFallbackWarnings());
		}
		finally {
			MemoryMapDB.setMappedOracleForTests(false);
		}
	}

	/**
	 * C2c (DA187 D-3): a window that reaches an Uninitialized span inside an initialized block
	 * throws the same {@code MemoryAccessException} as the Java oracle, from the kernel's
	 * status 4; the bytes before the span are the valid prefix, and the span is never zero-filled.
	 */
	@Test
	public void testMidBlockUninitializedThrowsSameAsOracle() throws Exception {
		mem = openMemory(true);
		createThreeKindBlock("threeKind", addr(0x3000));
		// the block came through the adapter, so nothing has re-pushed the address index yet
		mem.invalidateCache(true);
		MemoryBlockDB mixed = (MemoryBlockDB) mem.getBlock("threeKind");

		String oracleMessage = null;
		try {
			mixed.getBytes(16, new byte[8], 0, 8);
			fail("the Java oracle must throw on an uninitialized span");
		}
		catch (MemoryAccessException e) {
			oracleMessage = e.getMessage();
		}
		assertNotNull("the Java oracle has a fixed message", oracleMessage);

		// first shell read: attaches the images, hits the kernel and throws the oracle's
		// exception.  It is the only counted kernel read in this method.
		long before = MemoryMapDB.getNativeCrossReads();
		byte[] attempt = new byte[8];
		try {
			mem.getBytes(addr(0x3010), attempt, 0, attempt.length);
			fail("a read starting on an uninitialized span must throw");
		}
		catch (MemoryAccessException e) {
			assertEquals(oracleMessage, e.getMessage());
		}
		assertEquals(before + 1, MemoryMapDB.getNativeCrossReads());
		assertEquals(0L, MemoryMapDB.getMemFallbackWarnings());

		// a window that starts on the uninitialized span: status 4 with count 0
		byte[] prefix = new byte[8];
		NativeMemoryView.CrossReadResult startProbe = view.getBytesAt(mgr,
			addr(0x3000).getAddressSpace().getSpaceID(), 0x3010, prefix, 0, prefix.length);
		assertNotNull("the kernel must answer the loop outcome", startProbe);
		assertEquals(NativeMemoryView.GN_CROSS_READ_UNINITIALIZED, startProbe.status());
		assertEquals(0L, startProbe.count());
		assertEquals(0x3010L, startProbe.endAddr());

		// a window that crosses an initialized buffer prefix into the uninitialized span:
		// the kernel reports the prefix count and the stop address, the shell throws the
		// oracle's exception
		byte[] crossing = new byte[16];
		Arrays.fill(crossing, (byte) 0xCC);
		NativeMemoryView.CrossReadResult crossProbe = view.getBytesAt(mgr,
			addr(0x3000).getAddressSpace().getSpaceID(), 0x3008, crossing, 0,
			crossing.length);
		assertNotNull(crossProbe);
		assertEquals(NativeMemoryView.GN_CROSS_READ_UNINITIALIZED, crossProbe.status());
		assertEquals("the initialized prefix is the served count", 8L, crossProbe.count());
		assertEquals("the walk stopped at the first uninitialized byte", 0x3010L,
			crossProbe.endAddr());
		assertEquals("the prefix bytes are the buffer's own", 0x77, crossing[0] & 0xFF);

		try {
			mem.getBytes(addr(0x3008), new byte[16], 0, 16);
			fail("a window crossing into an uninitialized span must throw");
		}
		catch (MemoryAccessException e) {
			assertEquals(oracleMessage, e.getMessage());
		}
		assertEquals(0L, MemoryMapDB.getMemFallbackWarnings());
	}

	/* ==================== helpers ==================== */

	/**
	 * Opens a fresh memory map over the fixture handle with the native switch in the given
	 * state.  The switch is sampled when the memory map is created, so it has to be set here
	 * rather than after the map exists.
	 * @param nativeOn true to enable native block reads for the new memory map
	 * @return the new memory map
	 * @throws Exception if the map cannot be opened
	 */
	private MemoryMapDB openMemory(boolean nativeOn) throws Exception {
		if (nativeOn) {
			System.setProperty(SWITCH, "true");
			// The native structure operations run on the native table projection, so
			// an environment with native reads on also needs that engine on.
			System.setProperty(TABLE_SWITCH, "true");
		}
		else {
			System.clearProperty(SWITCH);
			System.clearProperty(TABLE_SWITCH);
		}
		MemoryMapDB memory = new MemoryMapDB(handle, addrMap, true, lock);
		adapter = new MemoryMapDBAdapterV3(handle, memory, MAX_SUB_BLOCK_SIZE, true);
		FileBytesAdapter fileBytesAdapter = new FileBytesAdapterV0(handle, true);
		memory.init(adapter, fileBytesAdapter);
		memory.setDomainObject(program);
		return memory;
	}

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

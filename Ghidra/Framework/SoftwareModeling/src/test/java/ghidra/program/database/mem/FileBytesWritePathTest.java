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
import java.util.Arrays;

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
 * Pins the M1c write semantics of {@link FileBytes} against the Java oracle: a write goes into the
 * layered chain only, it is visible through the memory block and through the modified-byte API on
 * both the Java and native read paths, and the first write makes every span cut from that file stop
 * being served from the original chain.
 * <p>
 * No write FFI is added here: {@code FileBytes.putByte/putBytes} already reach the native kernel
 * through the C1 {@code ChainedBuffer} backend when the manager is native. What this class pins is
 * the consequence of those writes on M1b's routing gate and on the bytes a caller sees afterwards.
 * Each test builds the same file twice, once with {@code ghidra.db.nativeMem.enabled} off (oracle)
 * and once with it on (candidate), in two maps with two separate handles so their counters do not
 * mix, and compares the modified bytes, original bytes, the kernel's file-bytes hit counter and the
 * expected-gap counter.
 */
public class FileBytesWritePathTest extends AbstractGenericTest {

	/** The switch the production code reads, kept here so one place changes if it moves. */
	static final String SWITCH = "ghidra.db.nativeMem.enabled";

	/**
	 * A file larger than one database buffer: its storage layers stay sparse until written, which
	 * is the only shape M1b serves from the original chain.
	 */
	private static final int FILE_SIZE = 0x8000;

	/** Forces two FileBytes layers over {@link #FILE_SIZE}, so cross-layer writes are real. */
	private static final int LAYER_SIZE = 0x4000;

	private static final long BASE = 0x20000000L;
	private static final long BLOCK_STRIDE = 0x10000L;
	private static final long SOURCE_OFFSET = 0x8000L;

	private static NativeMemoryView view;
	private static String ambientSwitch;

	private ProgramDB program;
	private int ptxID;
	private AddressFactory addressFactory;
	private AddressMapDB addrMap;
	private Lock lock;
	private Opened javaSide;
	private Opened nativeSide;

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
		javaSide = open(false);
		nativeSide = open(true);
		assumeTrue("native buffer manager is not active in this JVM",
			javaSide.mgr != 0 && nativeSide.mgr != 0);
	}

	@After
	public void tearDown() throws Exception {
		if (ambientSwitch == null) {
			System.clearProperty(SWITCH);
		}
		else {
			System.setProperty(SWITCH, ambientSwitch);
		}
		if (javaSide != null) {
			javaSide.close();
		}
		if (nativeSide != null) {
			nativeSide.close();
		}
		FileBytesAdapter.setMaxBufferSize(FileBytesAdapter.MAX_BUF_SIZE);
		program.endTransaction(ptxID, true);
		program.release(this);
		MemoryMapDB.resetMemFallbackWarnings();
	}

	/**
	 * One byte written into an untouched layer: the modified byte must change, the original byte
	 * must not, and a block span cut from the same file must stop being served by the kernel while
	 * still answering what the Java path answers.
	 */
	@Test
	public void testSingleByteWriteKeepsTheOriginalAndRefusesFurtherNativeService()
			throws Exception {
		long slot = BASE;
		int fileOffset = 1234;
		byte written = (byte) 0x5a;
		Fixture javaFix = build(javaSide, slot, fileOffset, 64, "sw-j");
		Fixture nativeFix = build(nativeSide, slot, fileOffset, 64, "sw-n");
		buildBlock(javaSide, javaFix, slot, fileOffset, 64, "sw-j");
		buildBlock(nativeSide, nativeFix, slot, fileOffset, 64, "sw-n");

		// Before the write, the native map serves the span from the untouched original chain. The
		// block's local offset 0 names file offset 1234, so the first four block bytes are the four
		// original file bytes starting there.
		long hitsBefore = view.fileBytesHits(nativeSide.mgr);
		byte[] before = new byte[4];
		assertEquals("native gate must serve the untouched span", 4,
			nativeFix.block.getBytes(0, before, 0, 4));
		assertEquals("the kernel must count the four served bytes", hitsBefore + 4,
			view.fileBytesHits(nativeSide.mgr));
		assertArrayEquals("the served bytes must be the file's original bytes",
			Arrays.copyOfRange(javaFix.original, fileOffset, fileOffset + 4), before);

		javaFix.file.putByte(fileOffset + 2, written);
		nativeFix.file.putByte(fileOffset + 2, written);

		assertEquals("modified byte on the java path", written,
			javaFix.file.getModifiedByte(fileOffset + 2));
		assertEquals("modified byte on the native path", written,
			nativeFix.file.getModifiedByte(fileOffset + 2));
		assertEquals("the original byte must survive the write", javaFix.original[fileOffset + 2],
			javaFix.file.getOriginalByte(fileOffset + 2));
		assertEquals("the native path must keep the same original byte", javaFix.original[fileOffset + 2],
			nativeFix.file.getOriginalByte(fileOffset + 2));
		assertTrue("the written layer must no longer be sparse",
			!nativeFix.file.isShadowSparse((int) ((fileOffset + 2) / nativeFix.file.getLayerSize())));

		long skipsBefore = MemoryBlockDB.getFileBytesSkipped();
		byte[] afterJava = new byte[4];
		byte[] afterNative = new byte[4];
		assertEquals("java read after the write", 4,
			javaFix.block.getBytes(0, afterJava, 0, 4));
		assertEquals("native read after the write", 4,
			nativeFix.block.getBytes(0, afterNative, 0, 4));
		assertArrayEquals("both paths must answer the same bytes", afterJava, afterNative);
		byte[] expected = Arrays.copyOfRange(javaFix.original, fileOffset, fileOffset + 4);
		expected[2] = written;
		assertArrayEquals("the answer must include the write", expected, afterNative);
		assertEquals("the kernel must not serve any further byte of the written file", hitsBefore + 4,
			view.fileBytesHits(nativeSide.mgr));
		assertEquals("the gated read must be counted as one expected gap", skipsBefore + 1,
			MemoryBlockDB.getFileBytesSkipped());
		assertEquals("a gated read is not a fault", 0L, MemoryMapDB.getMemFallbackWarnings());
	}

	/**
	 * One batch write that crosses a layer boundary: FileBytes splits it into per-layer
	 * {@code DBBuffer.put} calls, each of which reaches the C1 native chain on the candidate side.
	 * The modified bytes must agree with the oracle across the seam, the original bytes must be
	 * unchanged on both sides of it, and the block route must fall back in Java.
	 */
	@Test
	public void testCrossLayerWriteAgreesWithTheJavaPath() throws Exception {
		long slot = BASE + BLOCK_STRIDE;
		Fixture javaFix = build(javaSide, slot, 0, 64, "cw-j");
		Fixture nativeFix = build(nativeSide, slot, 0, 64, "cw-n");
		buildBlock(javaSide, javaFix, slot, 0, 64, "cw-j");
		buildBlock(nativeSide, nativeFix, slot, 0, 64, "cw-n");
		long layerSize = javaFix.file.getLayerSize();
		assertEquals("the fixture must really span two layers", 2, javaFix.file.getLayerCount());

		int writeOffset = (int) layerSize - 5;
		int writeLen = 10;
		byte[] written = new byte[writeLen];
		for (int i = 0; i < writeLen; i++) {
			written[i] = (byte) (0xa0 + i);
		}
		assertEquals("java batch write length", writeLen,
			javaFix.file.putBytes(writeOffset, written));
		assertEquals("native batch write length", writeLen,
			nativeFix.file.putBytes(writeOffset, written));

		byte[] javaModified = new byte[16];
		byte[] nativeModified = new byte[16];
		assertEquals("java modified read", 16,
			javaFix.file.getModifiedBytes(writeOffset - 3, javaModified));
		assertEquals("native modified read", 16,
			nativeFix.file.getModifiedBytes(writeOffset - 3, nativeModified));
		assertArrayEquals("the cross-layer write must agree with the oracle", javaModified,
			nativeModified);

		byte[] expected = Arrays.copyOfRange(javaFix.original, writeOffset - 3, writeOffset + 13);
		System.arraycopy(written, 0, expected, 3, writeLen);
		assertArrayEquals("the answer must be original bytes with only the window replaced", expected,
			nativeModified);

		byte[] javaOriginal = new byte[16];
		byte[] nativeOriginal = new byte[16];
		assertEquals("java original read", 16,
			javaFix.file.getOriginalBytes(writeOffset - 3, javaOriginal));
		assertEquals("native original read", 16,
			nativeFix.file.getOriginalBytes(writeOffset - 3, nativeOriginal));
		assertArrayEquals("the original chain must be unchanged", javaOriginal, nativeOriginal);
		assertArrayEquals("the original chain must still hold the input bytes",
			Arrays.copyOfRange(javaFix.original, writeOffset - 3, writeOffset + 13), nativeOriginal);

		// The gate refuses a span of a file with any written layer, even one outside the window.
		long skipsBefore = MemoryBlockDB.getFileBytesSkipped();
		byte[] blockJava = new byte[8];
		byte[] blockNative = new byte[8];
		assertEquals("java block read after the write", 8,
			javaFix.block.getBytes(4, blockJava, 0, 8));
		assertEquals("native block read after the write", 8,
			nativeFix.block.getBytes(4, blockNative, 0, 8));
		assertArrayEquals("the block must answer the written bytes", blockJava, blockNative);
		assertEquals("the read must be counted as one expected gap", skipsBefore + 1,
			MemoryBlockDB.getFileBytesSkipped());
	}

	/**
	 * A write through the memory block's public {@code putBytes} reaches the same layered chain and
	 * is immediately visible through the M1b read paths. The original chain stays intact, and once
	 * the file has been written a kernel image can no longer answer for the block: dropping one has
	 * no effect on what the caller sees.
	 */
	@Test
	public void testWriteThenReadThroughTheBlockKeepsTheOriginalChain() throws Exception {
		long slot = BASE + 2 * BLOCK_STRIDE;
		Fixture javaFix = build(javaSide, slot, 0, 256, "wr-j");
		Fixture nativeFix = build(nativeSide, slot, 0, 256, "wr-n");
		buildBlock(javaSide, javaFix, slot, 0, 256, "wr-j");
		buildBlock(nativeSide, nativeFix, slot, 0, 256, "wr-n");

		int writeOffset = 200;
		byte[] written = new byte[32];
		for (int i = 0; i < written.length; i++) {
			written[i] = (byte) (0x70 + i);
		}
		assertEquals("java block write", written.length,
			javaFix.block.putBytes(javaFix.blockAddr.add(writeOffset), written));
		assertEquals("native block write", written.length,
			nativeFix.block.putBytes(nativeFix.blockAddr.add(writeOffset), written));

		byte[] javaRead = new byte[32];
		byte[] nativeRead = new byte[32];
		assertEquals("java block read", 32,
			javaFix.block.getBytes(writeOffset, javaRead, 0, 32));
		assertEquals("native block read", 32,
			nativeFix.block.getBytes(writeOffset, nativeRead, 0, 32));
		assertArrayEquals("the native read must see the write", javaRead, nativeRead);
		assertArrayEquals("the block must answer the bytes just written", written, nativeRead);

		byte[] original = new byte[32];
		assertEquals("original bytes through the java path", 32,
			javaFix.file.getOriginalBytes(writeOffset, original));
		assertArrayEquals("the original chain must be unchanged",
			Arrays.copyOfRange(javaFix.original, writeOffset, writeOffset + 32), original);
		byte[] nativeOriginal = new byte[32];
		assertEquals("original bytes through the native path", 32,
			nativeFix.file.getOriginalBytes(writeOffset, nativeOriginal));
		assertArrayEquals("the native path must see the same original chain", original, nativeOriginal);

		// After a write the kernel no longer holds this block's image, so a detach is a no-op.
		view.detach(nativeSide.mgr, (int) nativeFix.block.getID());
		byte[] afterDetach = new byte[32];
		assertEquals("the native block must still answer", 32,
			nativeFix.block.getBytes(writeOffset, afterDetach, 0, 32));
		assertArrayEquals("detaching an unused image must not change the answer", nativeRead,
			afterDetach);
		assertEquals("a no-op detach is not a fault", 0L, MemoryMapDB.getMemFallbackWarnings());
	}

	/**
	 * The layered chain record of a FileBytes block must follow every image attach and reload:
	 * the kernel drops it with the image, and the shell pushes it again from the file's existing
	 * chains. A reload must not change what the block answers.
	 */
	@Test
	public void testLayeredChainRecordSurvivesReload() throws Exception {
		long slot = BASE + 3 * BLOCK_STRIDE;
		Fixture javaFix = build(javaSide, slot, 0, 64, "lr-j");
		Fixture nativeFix = build(nativeSide, slot, 0, 64, "lr-n");
		buildBlock(javaSide, javaFix, slot, 0, 64, "lr-j");
		buildBlock(nativeSide, nativeFix, slot, 0, 64, "lr-n");
		int blockId = (int) nativeFix.block.getID();

		assertTrue("the fixture must really span two layers", nativeFix.file.getLayerCount() > 1);
		for (int layer = 0; layer < nativeFix.file.getLayerCount(); layer++) {
			assertTrue("a layered chain must be distinct from its original",
				nativeFix.file.getOriginalChainId(layer) != nativeFix.file.getLayeredChainId(layer));
			assertTrue("every layer must have a positive size",
				nativeFix.file.getLayerLength(layer) > 0);
		}

		byte[] first = new byte[8];
		assertEquals("native read to push the image", 8,
			nativeFix.block.getBytes(0, first, 0, 8));
		assertEquals("the image push must also record the file's layered chains", 1,
			view.hasFileBytesChains(nativeSide.mgr, blockId));
		assertArrayEquals("the served bytes must be the file's original bytes",
			Arrays.copyOfRange(javaFix.original, 0, 8), first);

		// refreshMemory re-reads the block rows and marks its image stale, so the next read
		// reloads the image (gn_mem_reload) and the kernel's chain record is dropped with it.
		nativeSide.adapter.refreshMemory();
		byte[] afterReload = new byte[8];
		assertEquals("native read after the image was marked stale", 8,
			nativeFix.block.getBytes(0, afterReload, 0, 8));
		assertEquals("the reload must be followed by a fresh chain record", 1,
			view.hasFileBytesChains(nativeSide.mgr, blockId));
		assertArrayEquals("a reload must not change what the block answers", first, afterReload);
	}

	/**
	 * The kernel is the one that validates a chain record: an array whose layers do not ascend
	 * is refused with -2 and leaves the accepted record in place. An empty array clears the
	 * record (count == 0).
	 */
	@Test
	public void testSetChainsRefusesBadLayerOrder() throws Exception {
		long slot = BASE + 4 * BLOCK_STRIDE;
		Fixture nativeFix = build(nativeSide, slot, 0, 64, "bo-n");
		buildBlock(nativeSide, nativeFix, slot, 0, 64, "bo-n");
		int blockId = (int) nativeFix.block.getID();

		byte[] before = new byte[16];
		assertEquals("native read to push the image", 16,
			nativeFix.block.getBytes(0, before, 0, 16));
		assertEquals("the image push must record the layered chains", 1,
			view.hasFileBytesChains(nativeSide.mgr, blockId));

		NativeMemoryView.FileBytesChain layerOne = new NativeMemoryView.FileBytesChain(1,
			nativeFix.file.getOriginalChainId(1), nativeFix.file.getLayeredChainId(1),
			nativeFix.file.getLayerLength(1));
		NativeMemoryView.FileBytesChain layerZero = new NativeMemoryView.FileBytesChain(0,
			nativeFix.file.getOriginalChainId(0), nativeFix.file.getLayeredChainId(0),
			nativeFix.file.getLayerLength(0));
		assertFalse("a layer array that does not ascend must be refused",
			view.setFileBytesChains(nativeSide.mgr, blockId,
				new NativeMemoryView.FileBytesChain[] { layerOne, layerZero }));
		assertEquals("the kernel's refusal is -2", NativeMemoryView.GN_MEM_ILLEGAL_ARG,
			view.lastErrorCode());
		assertEquals("a refusal must keep the accepted record", 1,
			view.hasFileBytesChains(nativeSide.mgr, blockId));

		byte[] after = new byte[16];
		assertEquals("native read after the refusal", 16,
			nativeFix.block.getBytes(0, after, 0, 16));
		assertArrayEquals("a refused record push must not change the served bytes", before,
			after);

		assertTrue("an empty array clears the record", view.setFileBytesChains(nativeSide.mgr,
			blockId, new NativeMemoryView.FileBytesChain[0]));
		assertEquals("the cleared block carries no record", 0,
			view.hasFileBytesChains(nativeSide.mgr, blockId));
	}

	/**
	 * A layered write must be answered by the block exactly as the Java path answers, the
	 * original chain must keep the file's original bytes, and the chain record must stay in
	 * place across the write (only a reload or detach drops it).
	 */
	@Test
	public void testOriginalChainReadsUnchanged() throws Exception {
		long slot = BASE + 5 * BLOCK_STRIDE;
		Fixture javaFix = build(javaSide, slot, 0, 512, "or-j");
		Fixture nativeFix = build(nativeSide, slot, 0, 512, "or-n");
		buildBlock(javaSide, javaFix, slot, 0, 512, "or-j");
		buildBlock(nativeSide, nativeFix, slot, 0, 512, "or-n");
		int blockId = (int) nativeFix.block.getID();

		byte[] before = new byte[16];
		assertEquals("native read to push the image", 16,
			nativeFix.block.getBytes(0, before, 0, 16));
		assertEquals("the image push must record the layered chains", 1,
			view.hasFileBytesChains(nativeSide.mgr, blockId));

		int writeOffset = 100;
		byte[] written = new byte[24];
		for (int i = 0; i < written.length; i++) {
			written[i] = (byte) (0xc0 + i);
		}
		assertEquals("java block write", written.length,
			javaFix.block.putBytes(javaFix.blockAddr.add(writeOffset), written));
		assertEquals("native block write", written.length,
			nativeFix.block.putBytes(nativeFix.blockAddr.add(writeOffset), written));
		assertEquals("the layered chain record must stay after the write", 1,
			view.hasFileBytesChains(nativeSide.mgr, blockId));

		int window = 48;
		int start = writeOffset - 8;
		byte[] javaRead = new byte[window];
		byte[] nativeRead = new byte[window];
		assertEquals("java block read", window, javaFix.block.getBytes(start, javaRead, 0, window));
		assertEquals("native block read", window,
			nativeFix.block.getBytes(start, nativeRead, 0, window));
		assertArrayEquals("the read after a layered write must agree with the java path",
			javaRead, nativeRead);
		byte[] expected = Arrays.copyOfRange(javaFix.original, start, start + window);
		System.arraycopy(written, 0, expected, 8, written.length);
		assertArrayEquals("the read must be the original bytes with the written window replaced",
			expected, nativeRead);

		byte[] javaOriginal = new byte[window];
		byte[] nativeOriginal = new byte[window];
		assertEquals("java original read", window, javaFix.file.getOriginalBytes(start, javaOriginal));
		assertEquals("native original read", window,
			nativeFix.file.getOriginalBytes(start, nativeOriginal));
		assertArrayEquals("the original chain must stay unchanged by the layered write",
			Arrays.copyOfRange(javaFix.original, start, start + window), nativeOriginal);
		assertArrayEquals("both sides must see the same original chain", javaOriginal,
			nativeOriginal);
	}

	/* ==================== fixtures ==================== */

	private static final class Opened {
		final MemoryMapDB mem;
		final MemoryMapDBAdapter adapter;
		final DBHandle handle;
		final long mgr;
		final long txID;

		Opened(MemoryMapDB mem, MemoryMapDBAdapter adapter, DBHandle handle, long mgr, long txID) {
			this.mem = mem;
			this.adapter = adapter;
			this.handle = handle;
			this.mgr = mgr;
			this.txID = txID;
		}

		void close() throws Exception {
			handle.endTransaction(txID, true);
			handle.close();
		}
	}

	private static final class Fixture {
		final FileBytes file;
		MemoryBlockDB block;
		Address blockAddr;
		final byte[] original;

		Fixture(FileBytes file, MemoryBlockDB block, Address blockAddr, byte[] original) {
			this.file = file;
			this.block = block;
			this.blockAddr = blockAddr;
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
		long mgr = handle.getNativeBufferMgrHandle();
		MemoryMapDB memory = new MemoryMapDB(handle, addrMap, true, lock);
		MemoryMapDBAdapter adapter =
			new MemoryMapDBAdapterV3(handle, memory, 16, true);
		memory.init(adapter, new FileBytesAdapterV0(handle, true));
		memory.setDomainObject(program);
		System.clearProperty(SWITCH);
		return new Opened(memory, adapter, handle, mgr, txID);
	}

	private Fixture build(Opened side, long slot, int fileOffset, int len, String tag)
			throws Exception {
		byte[] original = new byte[FILE_SIZE];
		for (int i = 0; i < original.length; i++) {
			original[i] = (byte) i;
		}
		FileBytes file = side.mem.createFileBytes(tag + "-fb", 0, FILE_SIZE,
			new ByteArrayInputStream(original), TaskMonitor.DUMMY);
		return new Fixture(file, null, null, original);
	}

	private MemoryBlockDB buildBlock(Opened side, Fixture fixture, long slot, int fileOffset,
			int len, String tag) throws Exception {
		DBBuffer buffer = side.handle.createBuffer(len);
		buffer.put(0, Arrays.copyOfRange(fixture.original, fileOffset, fileOffset + len));
		Address start = address(slot);
		SubMemoryBlock sub = new FileBytesSubMemoryBlock(side.adapter,
			side.adapter.createSubBlockRecord(0, 0, len, MemoryMapDBAdapter.SUB_TYPE_FILE_BYTES,
				(int) fixture.file.getId(), fileOffset));
		MemoryBlockDB block = side.adapter.createBlock(tag + "-blk", start, len, 0,
			Arrays.asList(sub));
		fixture.block = block;
		fixture.blockAddr = start;
		return block;
	}

	private Address address(long offset) {
		return addressFactory.getDefaultAddressSpace().getAddress(offset);
	}

	private static Language getLanguage(String languageName) throws LanguageNotFoundException {
		LanguageService languageService = DefaultLanguageService.getLanguageService();
		return languageService.getLanguage(new LanguageID(languageName));
	}
}

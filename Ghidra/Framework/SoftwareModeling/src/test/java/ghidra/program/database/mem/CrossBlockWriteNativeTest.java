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
import ghidra.framework.model.DomainObjectChangeRecord;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressFactory;
import ghidra.program.model.lang.*;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.util.DefaultLanguageService;
import ghidra.program.util.ProgramChangeRecord;
import ghidra.program.util.ProgramEvent;
import ghidra.util.Lock;
import ghidra.util.task.TaskMonitor;

/**
 * T1 LS-1 C2e shell wiring: {@link MemoryMapDB#setBytes} takes one kernel cross-block write
 * instead of a Java two-pass loop, and the Java runtime no longer rewrites a write from Java
 * when the single-block kernel write refuses it. Each test opens the same fixture twice, once
 * with the switch off (the Java oracle) and once with it on, and compares the bytes and the
 * observable failures.
 * <p>
 * The whole class needs a loaded kernel and a native buffer manager; without them the tests
 * skip rather than silently pass on the Java path. Native events are drained from the kernel
 * queue by the shell's dispatcher and checked as program change records.
 */
public class CrossBlockWriteNativeTest extends AbstractGenericTest {

	private static final String SWITCH = "ghidra.db.nativeMem.enabled";
	private static final String TABLE_SWITCH = "ghidra.db.nativeTable.enabled";
	private static final int MAX_SUB_BLOCK_SIZE = 16;
	private static final int LAYER_SIZE = 0x4000;
	private static final String MAPPED_DENIED =
		"T1: mapped sub-block write is not served by the native memory runtime";
	private static final String UNINITIALIZED_DENIED = "Attempted to write to an uninitialized block";

	private static NativeMemoryView view;
	private static String ambientSwitch;
	private static String ambientTableSwitch;

	private final List<Env> opened = new ArrayList<>();
	private Env env;

	private static final class RecordingProgram extends ProgramDB {
		final List<DomainObjectChangeRecord> events = new ArrayList<>();

		RecordingProgram(String name, Language language, CompilerSpec compilerSpec, Object consumer)
				throws java.io.IOException {
			super(name, language, compilerSpec, consumer);
		}

		@Override
		public void fireEvent(DomainObjectChangeRecord ev) {
			if (events != null) { // super constructors run before field initializers
				events.add(ev);
			}
			super.fireEvent(ev);
		}
	}

	private static final class Env {
		RecordingProgram program;
		DBHandle handle;
		int ptxID;
		long txID;
		MemoryMapDB mem;
		MemoryMapDBAdapter adapter;
		AddressFactory addressFactory;
		Object owner;
		long mgr;

		Address addr(long offset) {
			return addressFactory.getDefaultAddressSpace().getAddress(offset);
		}

		List<DomainObjectChangeRecord> events(ProgramEvent type) {
			List<DomainObjectChangeRecord> out = new ArrayList<>();
			for (DomainObjectChangeRecord r : program.events) {
				if (r.getEventType() == type) {
					out.add(r);
				}
			}
			return out;
		}

		void clearEvents() {
			program.events.clear();
		}

		void close() throws Exception {
			program.endTransaction(ptxID, true);
			handle.endTransaction(txID, true);
			handle.close();
			program.release(owner);
		}
	}

	@BeforeClass
	public static void loadNativeView() {
		view = NativeMemoryView.tryLoad();
		assumeTrue("native memory kernel is not available", view != null);
		ambientSwitch = System.getProperty(SWITCH);
		ambientTableSwitch = System.getProperty(TABLE_SWITCH);
	}

	@Before
	public void setUp() {
		MemoryMapDB.resetNativeCrossWrites();
		MemoryMapDB.resetMemFallbackWarnings();
		FileBytesAdapter.setMaxBufferSize(LAYER_SIZE);
	}

	@After
	public void tearDown() throws Exception {
		for (Env e : opened) {
			e.close();
		}
		opened.clear();
		env = null;
		MemoryMapDB.setMappedOracleForTests(false);
		FileBytesAdapter.setMaxBufferSize(FileBytesAdapter.MAX_BUF_SIZE);
		restoreProperty(SWITCH, ambientSwitch);
		restoreProperty(TABLE_SWITCH, ambientTableSwitch);
	}

	private static void restoreProperty(String name, String value) {
		if (value == null) {
			System.clearProperty(name);
		}
		else {
			System.setProperty(name, value);
		}
	}

	/**
	 * W1: one downcall writes a prefix in the first block and the tail in the next, with one
	 * kernel BYTES_CHANGED event per block. The union of the decoded event ranges is exactly
	 * the written window, with no whole-range fireBytesChanged duplication.
	 */
	@Test
	public void testCrossBlockWriteAcrossBlockTail() throws Exception {
		Env nativeEnv = open(true);
		Env javaEnv = open(false);
		createBufferBlock(nativeEnv, "w1.first", 0x3000, 8, (byte) 0x11);
		createBufferBlock(nativeEnv, "w1.second", 0x3008, 8, (byte) 0x22);
		createBufferBlock(javaEnv, "w1.first", 0x3000, 8, (byte) 0x11);
		createBufferBlock(javaEnv, "w1.second", 0x3008, 8, (byte) 0x22);
		long servedBefore = MemoryBlockDB.getNativeServedWrites();

		byte[] data = { 10, 11, 12, 13, 14, 15 };
		nativeEnv.mem.setBytes(nativeEnv.addr(0x3006), data);
		javaEnv.mem.setBytes(javaEnv.addr(0x3006), data);

		assertArrayEquals("both engines must store the same cross-block bytes",
			readRange(javaEnv, 0x3000, 16), readRange(nativeEnv, 0x3000, 16));
		assertArrayEquals("the first block keeps its untouched prefix",
			new byte[] { 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 10, 11 },
			Arrays.copyOfRange(readRange(nativeEnv, 0x3000, 16), 0, 8));
		assertArrayEquals("the second block receives the tail",
			new byte[] { 12, 13, 14, 15, 0x22, 0x22, 0x22, 0x22 },
			Arrays.copyOfRange(readRange(nativeEnv, 0x3000, 16), 8, 16));
		assertEquals(1L, MemoryMapDB.getNativeCrossWrites());
		assertEquals("the cross-block fast path does not use the single-block write probe",
			servedBefore, MemoryBlockDB.getNativeServedWrites());

		List<DomainObjectChangeRecord> changed =
			nativeEnv.events(ProgramEvent.MEMORY_BYTES_CHANGED);
		assertEquals("exactly one event per touched kernel block", 2, changed.size());
		ProgramChangeRecord r0 = (ProgramChangeRecord) changed.get(0);
		ProgramChangeRecord r1 = (ProgramChangeRecord) changed.get(1);
		assertEquals(0x3006L, r0.getStart().getOffset());
		assertEquals(0x3007L, r0.getEnd().getOffset());
		assertEquals(0x3008L, r1.getStart().getOffset());
		assertEquals(0x300bL, r1.getEnd().getOffset());
		assertEquals(0L, view.eventCount(nativeEnv.mgr, new int[1], false));
		assertEquals(0L, MemoryMapDB.getMemFallbackWarnings());
	}

	/**
	 * W2: a FileBytes window spanning a storage-layer seam into a Buffer block must store the
	 * same bytes as the Java oracle, leave the file's original chain untouched, and write the
	 * new bytes into the layered chain behind the file.
	 */
	@Test
	public void testCrossBlockWriteLayerBoundary() throws Exception {
		env = open(true);
		byte[] content = sequence(0x11, LAYER_SIZE * 2);
		FileBytes fb = env.mem.createFileBytes("layered.bytes", 0, content.length,
			new ByteArrayInputStream(content), TaskMonitor.DUMMY);
		assertEquals("the fixture needs at least two storage layers", 2, fb.getLayerCount());
		int seam = (int) fb.getLayerSize();
		MemoryBlockDB fbBlock = (MemoryBlockDB) env.mem.createInitializedBlock("layered.block",
			env.addr(0x2000), fb, seam - 4, 8, false);
		MemoryBlockDB tail =
			createBufferBlock(env, "layered.tail", 0x2008, 8, (byte) 0x22);
		assertNotNull(fbBlock);
		assertNotNull(tail);

		byte[] written = { 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68 };
		byte[] before = new byte[8];
		fb.getOriginalBytes(seam - 4, before, 0, 8);
		env.mem.setBytes(env.addr(0x2000), written);

		byte[] original = new byte[8];
		fb.getOriginalBytes(seam - 4, original, 0, 8);
		assertArrayEquals("the original chain must remain the original bytes", before, original);
		byte[] layered = new byte[8];
		assertEquals(8, fb.getModifiedBytes(seam - 4, layered, 0, 8));
		assertArrayEquals("the layered chain must carry the written bytes", written, layered);
		byte[] blockBytes = new byte[8];
		assertEquals(8, fbBlock.getBytes(0, blockBytes, 0, 8));
		assertArrayEquals(written, blockBytes);
		assertEquals(1L, MemoryMapDB.getNativeCrossWrites());
		assertEquals(0L, MemoryMapDB.getMemFallbackWarnings());
	}

	/**
	 * W3: single-block writes at every interesting FileBytes offset must reach the kernel's
	 * single-block store and agree with the FileBytes Java API byte for byte.
	 */
	@Test
	public void testFileBytesWriteAtMaxBufferOffsets() throws Exception {
		env = open(true);
		byte[] content = sequence(0x31, LAYER_SIZE + 16);
		FileBytes fb = env.mem.createFileBytes("offsets.bytes", 0, content.length,
			new ByteArrayInputStream(content), TaskMonitor.DUMMY);
		int size = 8;
		MemoryBlockDB fbBlock = (MemoryBlockDB) env.mem.createInitializedBlock("offsets.block",
			env.addr(0x3000), fb, 0, size, false);
		assertNotNull(fbBlock);

		byte[] expected = Arrays.copyOfRange(content, 0, size);
		int[] starts = { 0, 1, size - 1 };
		int[] lengths = { 1, 4, size };
		for (int start : starts) {
			for (int len : lengths) {
				if (start + len > size) {
					continue;
				}
				byte[] patch = sequence(0x80 + start * 4 + len, len);
				System.arraycopy(patch, 0, expected, start, len);
				long servedBefore = MemoryBlockDB.getNativeServedWrites();
				fbBlock.putBytes(env.addr(0x3000 + start), patch, 0, patch.length);
				assertEquals("the single-block write must reach the kernel", servedBefore + 1,
					MemoryBlockDB.getNativeServedWrites());

				byte[] actual = new byte[size];
				assertEquals(size, fbBlock.getBytes(0, actual, 0, size));
				assertArrayEquals("block bytes must match the accumulated writes", expected,
					actual);
				byte[] modified = new byte[size];
				assertEquals(size, fb.getModifiedBytes(0, modified, 0, size));
				assertArrayEquals("FileBytes modified bytes must match the block", expected,
					modified);
				byte[] original = new byte[size];
				assertEquals(size, fb.getOriginalBytes(0, original, 0, size));
				assertArrayEquals("the original chain must stay untouched",
					Arrays.copyOfRange(content, 0, size), original);
			}
		}
		assertEquals(0L, MemoryMapDB.getMemFallbackWarnings());
	}

	/**
	 * W4: a write that crosses from a Buffer span into an Uninitialized span fails with the
	 * oracle's message. The kernel stores the initialized prefix before reporting the stop,
	 * which is the registered C2e deviation: the shell throws after draining the kernel event.
	 */
	@Test
	public void testWriteToBlockInteriorUninitializedRejected() throws Exception {
		env = open(true);
		MemoryBlockDB mixed = createBufferThenUninitialized("mixed.uninit", env.addr(0x4000));
		env.mem.invalidateCache(true); // adapter-created block: refresh the address index
		byte[] written = { 0x51, 0x52, 0x53, 0x54 };
		try {
			env.mem.setBytes(env.addr(0x4006), written);
			fail("a write crossing into an uninitialized span must throw");
		}
		catch (MemoryAccessException e) {
			assertEquals(UNINITIALIZED_DENIED, e.getMessage());
		}
		byte[] after = new byte[8];
		assertEquals(8, mixed.getBytes(0, after, 0, 8));
		assertArrayEquals("the initialized prefix is stored by the kernel",
			new byte[] { 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x51, 0x52 }, after);
		assertEquals(1L, MemoryMapDB.getNativeCrossWrites());
		List<DomainObjectChangeRecord> changed = env.events(ProgramEvent.MEMORY_BYTES_CHANGED);
		assertEquals(1, changed.size());
		ProgramChangeRecord r0 = (ProgramChangeRecord) changed.get(0);
		assertEquals(0x4006L, r0.getStart().getOffset());
		assertEquals(0x4007L, r0.getEnd().getOffset());
		assertEquals(0L, MemoryMapDB.getMemFallbackWarnings());
	}

	/**
	 * W5: a mapped first block refuses the whole write; a mapped later block still lets the
	 * kernel store the earlier block's bytes (single-pass prefix) before the shell throws.
	 */
	@Test
	public void testWriteToMappedBlockFailsExplicitly() throws Exception {
		env = open(true);
		MemoryBlockDB first = createBufferBlock(env, "mapped.first", 0x5000, 4, (byte) 0x11);
		MemoryBlockDB source = createBufferBlock(env, "mapped.source", 0x9000, 4, (byte) 0x44);
		MemoryBlock mapped;
		MemoryMapDB.setMappedOracleForTests(true);
		try {
			mapped = env.mem.createByteMappedBlock("mapped.later", env.addr(0x5004),
				source.getStart(), 4, null, false);
		}
		finally {
			MemoryMapDB.setMappedOracleForTests(false);
		}
		assertNotNull(first);
		assertNotNull(mapped);

		byte[] written = { 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78 };
		try {
			env.mem.setBytes(env.addr(0x5000), written);
			fail("a write reaching a mapped block must throw");
		}
		catch (MemoryAccessException e) {
			assertEquals(MAPPED_DENIED, e.getMessage());
		}
		assertArrayEquals("the kernel stops after the initialized prefix",
			Arrays.copyOf(written, 4), readFully(first, 4));
		assertEquals(1L, MemoryMapDB.getNativeCrossWrites());
		List<DomainObjectChangeRecord> changed = env.events(ProgramEvent.MEMORY_BYTES_CHANGED);
		assertEquals(1, changed.size());
		ProgramChangeRecord r0 = (ProgramChangeRecord) changed.get(0);
		assertEquals(0x5000L, r0.getStart().getOffset());
		assertEquals(0x5003L, r0.getEnd().getOffset());

		// a first block that is itself mapped refuses the whole request with no byte written
		byte[] sourceBefore = readFully(source, 4);
		try {
			env.mem.setBytes(env.addr(0x5004), new byte[] { 0x66, 0x66, 0x66, 0x66 });
			fail("a mapped first block must refuse the whole write");
		}
		catch (MemoryAccessException e) {
			assertEquals(MAPPED_DENIED, e.getMessage());
		}
		assertArrayEquals("a mapped head write must store zero bytes", sourceBefore,
			readFully(source, 4));
		assertEquals("the mapped-head refusal happens before the downcall", 1L,
			MemoryMapDB.getNativeCrossWrites());
		assertEquals("the refusal must not queue an event", 1,
			env.events(ProgramEvent.MEMORY_BYTES_CHANGED).size());
		assertEquals(0L, MemoryMapDB.getMemFallbackWarnings());
	}

	/**
	 * W6: a write starting in a gap reports the kernel's NO_BYTES outcome with the oracle's
	 * message, counts one cross write and never counts a fallback.
	 */
	@Test
	public void testWriteAtMissingBlockThrowsNoBytes() throws Exception {
		env = open(true);
		createBufferBlock(env, "later", 0x6000, 8, (byte) 0x11);
		Address gap = env.addr(0x5ffc);
		try {
			env.mem.setBytes(gap, new byte[8]);
			fail("a write starting in a gap must throw");
		}
		catch (MemoryAccessException e) {
			assertEquals("Address " + gap.toString(true) + " does not exist in memory",
				e.getMessage());
		}
		assertEquals(1L, MemoryMapDB.getNativeCrossWrites());
		assertEquals(0, env.events(ProgramEvent.MEMORY_BYTES_CHANGED).size());
		assertEquals(0L, MemoryMapDB.getMemFallbackWarnings());
	}

	/**
	 * W7: the switch-off Java two-pass loop is byte-identical to the native fast path and uses
	 * no native counters at all.
	 */
	@Test
	public void testSwitchOffWriteIsUnchanged() throws Exception {
		Env nativeEnv = open(true);
		Env javaEnv = open(false);
		createBufferBlock(nativeEnv, "w7.first", 0x7000, 8, (byte) 0x11);
		createBufferBlock(nativeEnv, "w7.second", 0x7008, 8, (byte) 0x22);
		createBufferBlock(javaEnv, "w7.first", 0x7000, 8, (byte) 0x11);
		createBufferBlock(javaEnv, "w7.second", 0x7008, 8, (byte) 0x22);
		byte[] data = { 10, 11, 12, 13, 14, 15 };
		nativeEnv.mem.setBytes(nativeEnv.addr(0x7006), data);
		assertEquals(1L, MemoryMapDB.getNativeCrossWrites());
		javaEnv.mem.setBytes(javaEnv.addr(0x7006), data);
		assertEquals("the oracle must not touch the native counter", 1L,
			MemoryMapDB.getNativeCrossWrites());
		assertArrayEquals(readRange(nativeEnv, 0x7000, 8), readRange(javaEnv, 0x7000, 8));
		assertArrayEquals(readRange(nativeEnv, 0x7008, 8), readRange(javaEnv, 0x7008, 8));
		assertEquals(0L, MemoryMapDB.getMemFallbackWarnings());
	}

	/**
	 * W8: a 1:1 byte-mapped block can be split, and a write through its source address is
	 * served by the kernel; the mapped address itself still refuses a write.
	 */
	@Test
	public void testByteMappedSplitThenWriteThroughSource() throws Exception {
		env = open(true);
		MemoryBlockDB source = createBufferBlock(env, "split.mapped.source", 0x9000, 8,
			(byte) 0x44);
		MemoryMapDB.setMappedOracleForTests(true);
		MemoryBlock mapped;
		try {
			mapped = env.mem.createByteMappedBlock("split.mapped", env.addr(0x8000),
				source.getStart(), 8, null, false);
			env.mem.split(mapped, env.addr(0x8004));
		}
		finally {
			MemoryMapDB.setMappedOracleForTests(false);
		}
		MemoryBlock first = env.mem.getBlock(env.addr(0x8000));
		MemoryBlock second = env.mem.getBlock(env.addr(0x8004));
		assertNotNull("the split must keep the original name on the first half", first);
		assertNotNull(second);
		assertTrue(first.isMapped());
		assertTrue(second.isMapped());

		byte[] sourceBefore = readFully(source, 8);
		byte[] written = { (byte) 0x81, (byte) 0x82, (byte) 0x83, (byte) 0x84 };
		env.mem.setBytes(env.addr(0x9000), written);
		byte[] sourceAfter = readFully(source, 8);
		assertArrayEquals("the source bytes must be stored natively", written,
			Arrays.copyOf(sourceAfter, 4));
		assertArrayEquals(Arrays.copyOfRange(sourceBefore, 4, 8),
			Arrays.copyOfRange(sourceAfter, 4, 8));
		assertEquals(1L, MemoryMapDB.getNativeCrossWrites());

		try {
			env.mem.setBytes(env.addr(0x8000), new byte[] { (byte) 0xee, (byte) 0xee,
				(byte) 0xee, (byte) 0xee });
			fail("a mapped write must still be refused after the split");
		}
		catch (MemoryAccessException e) {
			assertEquals(MAPPED_DENIED, e.getMessage());
		}
		assertArrayEquals("a mapped write must store nothing", sourceAfter, readFully(source, 8));
		assertEquals(1L, MemoryMapDB.getNativeCrossWrites());
		assertEquals(0L, MemoryMapDB.getMemFallbackWarnings());
	}

	/* ==================== helpers ==================== */

	private Env open(boolean nativeOn) throws Exception {
		System.setProperty(SWITCH, Boolean.toString(nativeOn));
		System.setProperty(TABLE_SWITCH, Boolean.toString(nativeOn));
		Language language = getLanguage("Toy:BE:64:default");
		CompilerSpec compilerSpec = language.getDefaultCompilerSpec();
		Env e = new Env();
		e.owner = this;
		e.program = new RecordingProgram(nativeOn ? "Native" : "Oracle", language, compilerSpec,
			this);
		e.ptxID = e.program.startTransaction("test");
		e.addressFactory = language.getAddressFactory();

		e.handle = new DBHandle();
		assumeTrue("native buffer manager is not active in this JVM",
			e.handle.getNativeBufferMgrHandle() != 0);
		e.mgr = e.handle.getNativeBufferMgrHandle();
		e.txID = e.handle.startTransaction();

		e.mem = new MemoryMapDB(e.handle, e.program.getAddressMap(), true, new Lock("Test"));
		if (!nativeOn) {
			e.mem.setStructureOracleForTests(MemBlockStructureOracle.INSTANCE);
		}
		e.adapter = new MemoryMapDBAdapterV3(e.handle, e.mem, MAX_SUB_BLOCK_SIZE, true);
		e.mem.init(e.adapter, new FileBytesAdapterV0(e.handle, true));
		e.mem.setDomainObject(e.program);
		opened.add(e);
		return e;
	}

	private MemoryBlockDB createBufferBlock(Env e, String name, long startOffset, int size,
			byte fill) throws Exception {
		return (MemoryBlockDB) e.mem.createInitializedBlock(name, e.addr(startOffset), size,
			fill, TaskMonitor.DUMMY, false);
	}

	/**
	 * A block whose first eight bytes are buffer-backed and whose next four are uninitialized.
	 * The public API cannot produce this shape; the adapter records are the same shape a
	 * reader finds in the sub-block table (see MemoryBlockNativeReadTest's three-kind block).
	 */
	private MemoryBlockDB createBufferThenUninitialized(String name, Address start)
			throws Exception {
		DBBuffer buffer = env.handle.createBuffer(8);
		for (int i = 0; i < 8; i++) {
			buffer.putByte(i, (byte) 0x55);
		}
		List<SubMemoryBlock> subs = new ArrayList<>();
		subs.add(new BufferSubMemoryBlock(env.adapter, env.adapter.createSubBlockRecord(0, 0, 8,
			MemoryMapDBAdapter.SUB_TYPE_BUFFER, buffer.getId(), 0)));
		subs.add(new UninitializedSubMemoryBlock(env.adapter,
			env.adapter.createSubBlockRecord(0, 8, 4,
				MemoryMapDBAdapter.SUB_TYPE_UNINITIALIZED, 0, 0)));
		return env.adapter.createBlock(name, start, 12, 0, subs);
	}

	private static byte[] readRange(Env e, long offset, int len) throws Exception {
		byte[] bytes = new byte[len];
		assertEquals("read of " + len + " bytes at " + Long.toHexString(offset), len,
			e.mem.getBytes(e.addr(offset), bytes));
		return bytes;
	}

	private static byte[] readFully(MemoryBlockDB block, int size) throws Exception {
		byte[] bytes = new byte[size];
		assertEquals(size, block.getBytes(0, bytes, 0, size));
		return bytes;
	}

	private static byte[] sequence(int first, int size) {
		byte[] bytes = new byte[size];
		for (int i = 0; i < size; i++) {
			bytes[i] = (byte) (first + i);
		}
		return bytes;
	}

	private static Language getLanguage(String languageName) throws LanguageNotFoundException {
		return DefaultLanguageService.getLanguageService().getLanguage(new LanguageID(languageName));
	}
}

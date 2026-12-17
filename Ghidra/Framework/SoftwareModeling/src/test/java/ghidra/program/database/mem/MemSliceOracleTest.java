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

import java.io.ByteArrayInputStream;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import org.junit.*;

import db.DBBuffer;
import db.DBHandle;
import generic.test.AbstractGenericTest;
import ghidra.program.database.ProgramDB;
import ghidra.program.database.map.AddressMapDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressFactory;
import ghidra.program.model.lang.*;
import ghidra.program.util.DefaultLanguageService;
import ghidra.util.Lock;
import ghidra.util.task.TaskMonitor;

/**
 * Tests {@link MemSliceOracle}, the memory slice export that the headless
 * {@code MemSliceExport.java} script drives: the per-block digest, the sub-block boundary
 * samples, and the promise that the export is the same text no matter which read path
 * (native or Java) served the bytes.
 */
public class MemSliceOracleTest extends AbstractGenericTest {

	/** The switch the production code reads, kept here so one place changes if it moves. */
	static final String SWITCH = "ghidra.db.nativeMem.enabled";

	/**
	 * The buffer manager switch: without it the handle is 0 and no memory read can route to the
	 * kernel, however the switch above is set.
	 */
	static final String BUFFER_MGR_SWITCH = "ghidra.db.nativeBufferMgr.enabled";

	private static final long MAX_SUB_BLOCK_SIZE = 16;

	private static String ambientSwitch;
	private static String ambientBufferMgrSwitch;

	private MemoryMapDB mem;
	private MemoryMapDBAdapter adapter;
	private AddressMapDB addrMap;
	private AddressFactory addressFactory;
	private Lock lock;
	private long txID;
	private DBHandle handle;
	private ProgramDB program;
	private int ptxID;

	@Before
	public void setUp() throws Exception {
		Language language = getLanguage("Toy:BE:64:default");
		CompilerSpec compilerSpec = language.getDefaultCompilerSpec();
		program = new ProgramDB("Test", language, compilerSpec, this);
		ptxID = program.startTransaction("test");

		// A memory read can only route to the kernel when the handle is not 0, and the handle
		// comes from the buffer manager: set the switch before the handle exists, so the test
		// does not depend on which init script the build was started with.
		ambientBufferMgrSwitch = System.getProperty(BUFFER_MGR_SWITCH);
		System.setProperty(BUFFER_MGR_SWITCH, "true");
		handle = new DBHandle();
		txID = handle.startTransaction();

		addressFactory = language.getAddressFactory();
		addrMap = program.getAddressMap();
		lock = new Lock("Test");

		ambientSwitch = System.getProperty(SWITCH);
		System.clearProperty(SWITCH);
		MemoryMapDB.resetMemFallbackWarnings();
	}

	@After
	public void tearDown() throws Exception {
		if (ambientSwitch == null) {
			System.clearProperty(SWITCH);
		}
		else {
			System.setProperty(SWITCH, ambientSwitch);
		}
		if (ambientBufferMgrSwitch == null) {
			System.clearProperty(BUFFER_MGR_SWITCH);
		}
		else {
			System.setProperty(BUFFER_MGR_SWITCH, ambientBufferMgrSwitch);
		}
		program.endTransaction(ptxID, true);
		handle.endTransaction(txID, true);
		handle.close();
		program.release(this);
	}

	/**
	 * The block digest has to be the sha256 of every byte of the block, read through the
	 * block's byte-array read so the same call serves both read paths.
	 */
	@Test
	public void testBlockDigestCoversEveryByteOfTheBlock() throws Exception {
		mem = openMemory(false);
		MemoryBlockDB block = createBufferBlock("off", addr(0x1000), 16, (byte) 0x11);

		MemSliceOracle.Result result = MemSliceOracle.export(mem);
		String json = result.getJson();

		assertEquals(1, result.getBlockCount());
		assertEquals(16L, result.getTotalBytes());
		assertEquals(0, result.getUnreadableBlocks());
		assertTrue("C7: native is the only runtime, so the export always records the native path",
			result.isNativeSwitchOn());

		assertTrue(json.startsWith("{\"schema\":\"" + MemSliceOracle.SCHEMA + "\""));
		assertTrue(json.contains("\"blockId\":" + (int) block.getID()));
		assertTrue(json.contains("\"name\":\"off\""));
		assertTrue(json.contains("\"start\":\"" + addr(0x1000) + "\""));
		assertTrue(json.contains("\"length\":16"));
		assertTrue(json.contains("\"initialized\":true"));
		assertTrue(json.contains("\"readable\":true"));
		assertTrue(json.contains("\"subType\":" + MemoryMapDBAdapter.SUB_TYPE_BUFFER));
		assertTrue("whole block digest must be the sha256 of all 16 bytes",
			json.contains("\"sha256\":\"" + sha256(filled(16, (byte) 0x11)) + "\""));
	}

	/**
	 * {@code Memory} cannot read uninitialized bytes, so an uninitialized block cannot have a
	 * digest.  It must still appear in the export, with its geometry and a null digest, so a
	 * diff between two runs sees it.
	 */
	@Test
	public void testUninitializedBlockIsRecordedWithoutDigest() throws Exception {
		mem = openMemory(false);
		mem.createUninitializedBlock("bss", addr(0x2000), 8, false);

		MemSliceOracle.Result result = MemSliceOracle.export(mem);
		String json = result.getJson();

		assertEquals(1, result.getBlockCount());
		assertEquals("an uninitialized block is not readable", 1, result.getUnreadableBlocks());
		assertEquals("its length still counts toward the block geometry", 8L,
			result.getTotalBytes());
		assertTrue(json.contains("\"name\":\"bss\""));
		assertTrue(json.contains("\"initialized\":false"));
		assertTrue(json.contains("\"readable\":false"));
		assertTrue(json.contains("\"subType\":" + MemoryMapDBAdapter.SUB_TYPE_UNINITIALIZED));
		assertTrue(json.contains("\"sha256\":null"));
	}

	/**
	 * A block can be stitched from sub-block spans of different kinds.  Each span boundary
	 * is where a reader changes source, so the export samples the first and last bytes of
	 * every span on top of the whole-block digest.
	 */
	@Test
	public void testSubBlockBoundariesAreSampled() throws Exception {
		mem = openMemory(false);
		createThreeKindBlock("mixed", addr(0x3000));

		MemSliceOracle.Result result = MemSliceOracle.export(mem);
		String json = result.getJson();

		assertTrue("file bytes span", json.contains("\"subType\":" +
			MemoryMapDBAdapter.SUB_TYPE_FILE_BYTES));
		assertTrue("buffer span", json.contains("\"subType\":" +
			MemoryMapDBAdapter.SUB_TYPE_BUFFER));
		assertTrue("uninitialized span", json.contains("\"subType\":" +
			MemoryMapDBAdapter.SUB_TYPE_UNINITIALIZED));

		assertTrue("file bytes span starts at block offset 0", json.contains("\"offset\":0"));
		assertTrue("buffer span starts at block offset 8", json.contains("\"offset\":8"));
		assertTrue("uninitialized span starts at block offset 16", json.contains("\"offset\":16"));

		assertTrue("first bytes of the file bytes span", json.contains(
			"\"sha256\":\"" + sha256(sequence(0x40, MemSliceOracle.SUB_BLOCK_EDGE_BYTES)) + "\""));
		assertTrue("first bytes of the buffer span", json.contains("\"sha256\":\"" +
			sha256(filled(MemSliceOracle.SUB_BLOCK_EDGE_BYTES, (byte) 0x77)) + "\""));

		assertEquals("the block as a whole crosses the uninitialized span", 1,
			result.getUnreadableBlocks());
	}

	/**
	 * Two exports of the same program have to be byte-identical, otherwise a diff between two
	 * runs cannot mean anything.  The native switch must not show up in the text either: it
	 * changes how a byte is read, never which byte is read.
	 */
	@Test
	public void testExportIsStableAndIgnoresTheNativeSwitch() throws Exception {
		// Routing can only be checked when the kernel is there at all.  This is the one
		// environment condition the test cannot create for itself: a JVM without the DLL
		// (no -I docs/programdb/tools/native-managed.init.gradle) skips, like
		// db.NativeMemoryViewTest does, instead of pretending that nothing was served.
		Assume.assumeTrue("the kernel DLL is not available in this JVM, so the native read "
			+ "path cannot be checked; run with -I docs/programdb/tools/"
			+ "native-managed.init.gradle", db.NativeMemoryView.tryLoad() != null);
		mem = openMemory(true);
		createBufferBlock("on", addr(0x4000), 40, (byte) 0x22);

		MemSliceOracle.Result first = MemSliceOracle.export(mem);
		MemSliceOracle.Result second = MemSliceOracle.export(mem);

		assertTrue(first.isNativeSwitchOn());
		assertEquals("repeated export of one program must not drift", first.getJson(),
			second.getJson());
		assertFalse("the switch is not part of the exported bytes",
			first.getJson().contains("nativeMem"));
		assertEquals("buffer reads are served natively, so nothing may fall back", 0L,
			first.getFallbackWarnings());
		assertTrue("a switch-on export that serves no native read proves nothing, served=" +
			first.getNativeServedReads(), first.getNativeServedReads() > 0);
		// T-M2: the gate is equality, not "some bytes were served": every byte the export
		// read must have come through the kernel, and no read may have been left in Java.
		assertEquals("every exported byte must come through the kernel, not just some",
			first.getBytesRead(), first.getNativeServedBytes());
		assertEquals("no exported read may silently stay in Java for a file-bytes span", 0L,
			first.getFileBytesSkipped());
		assertTrue(first.getJson().contains("\"sha256\":\"" +
			sha256(filled(40, (byte) 0x22)) + "\""));
	}

	/**
	 * C7: a cleared switch no longer means a Java export. The export still runs through the
	 * kernel, every exported byte is served by it, and the digest stays the same, which is what
	 * makes two runs comparable byte for byte.
	 */
	@Test
	public void testClearedSwitchStillExportsThroughTheKernel() throws Exception {
		mem = openMemory(false);
		createBufferBlock("off", addr(0x5000), 40, (byte) 0x33);

		MemSliceOracle.Result result = MemSliceOracle.export(mem);

		assertTrue("C7: the export always records the native runtime", result.isNativeSwitchOn());
		assertTrue("the kernel must serve the export even with the switch cleared, served=" +
			result.getNativeServedReads(), result.getNativeServedReads() > 0);
		assertEquals("every exported byte must come through the kernel",
			result.getBytesRead(), result.getNativeServedBytes());
		assertEquals("no exported read may silently stay in Java for a file-bytes span", 0L,
			result.getFileBytesSkipped());
		assertEquals("a kernel-served export cannot fall back", 0L, result.getFallbackWarnings());
		assertTrue("the same bytes must still be digested",
			result.getJson().contains("\"sha256\":\"" + sha256(filled(40, (byte) 0x33)) + "\""));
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
		}
		else {
			System.clearProperty(SWITCH);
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

	private static String sha256(byte[] bytes) throws Exception {
		MessageDigest digest = MessageDigest.getInstance("SHA-256");
		byte[] hash = digest.digest(bytes);
		StringBuilder buf = new StringBuilder(hash.length * 2);
		for (byte b : hash) {
			buf.append("%02x".formatted(b & 0xff));
		}
		return buf.toString();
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

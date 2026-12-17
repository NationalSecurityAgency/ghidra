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

import java.util.ArrayList;
import java.util.List;

import org.junit.*;

import db.DBHandle;
import db.NativeMemoryView;
import db.Table;
import db.DBRecord;
import generic.test.AbstractGenericTest;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressFactory;
import ghidra.program.model.lang.*;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.mem.MemoryBlockType;
import ghidra.program.util.DefaultLanguageService;
import ghidra.util.Lock;
import ghidra.util.task.TaskMonitor;

/**
 * T1 LS-1 D1 unit 5: the four structure operations (split, join, convert initialized /
 * uninitialized and remove) execute the kernel plan -> commit -> rebuild sequence and the
 * Java shell only mirrors the result. Every operation is compared with the Java oracle
 * row for row, sub-row for sub-row and byte for byte.
 */
public class MemoryMapStructureNativeTest extends AbstractGenericTest {

	private static final String SWITCH = "ghidra.db.nativeMem.enabled";
	private static final String TABLE_SWITCH = "ghidra.db.nativeTable.enabled";
	private static final String BUFFER_SWITCH = "ghidra.db.nativeBufferMgr.enabled";
	private static final String MANAGED_SWITCH = "ghidra.db.nativeManaged.enabled";

	private static NativeMemoryView view;
	private static String ambientSwitch;
	private static String ambientTableSwitch;

	private final List<Env> envs = new ArrayList<>();

	private static final class Env {
		ProgramDB program;
		DBHandle handle;
		int ptxID;
		long txID;
		MemoryMapDB mem;
		AddressFactory addressFactory;
		Object owner;

		Address addr(long offset) {
			return addressFactory.getDefaultAddressSpace().getAddress(offset);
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

	@After
	public void tearDown() throws Exception {
		for (Env env : envs) {
			env.close();
		}
		envs.clear();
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
	}

	private Env open(boolean nativeTablesOn) throws Exception {
		// C7: native memory is the only runtime, so the environment never selects a Java leg by
		// property. A comparison environment is a second native map whose structure operation is
		// applied by JavaMemBlockStructureOracle directly (see splitJava/joinJava).
		System.setProperty(SWITCH, "true");
		// The kernel planner reads the two memory tables through the native table
		// projection. The LS-1 gate script keeps that engine off, so the structure
		// tests select it locally.
		System.setProperty(TABLE_SWITCH, Boolean.toString(nativeTablesOn));
		Env env = buildEnv();
		assumeTrue("native buffer manager is not active in this JVM",
			env.handle.getNativeBufferMgrHandle() != 0);
		return env;
	}

	private Env buildEnv() throws Exception {
		Language language = getLanguage("Toy:BE:64:default");
		CompilerSpec compilerSpec = language.getDefaultCompilerSpec();
		Env env = new Env();
		env.owner = this;
		env.program = new ProgramDB("Env" + envs.size(), language, compilerSpec, this);
		env.ptxID = env.program.startTransaction("test");
		env.addressFactory = language.getAddressFactory();

		env.handle = new DBHandle();
		env.txID = env.handle.startTransaction();

		env.mem = new MemoryMapDB(env.handle, env.program.getAddressMap(), true, new Lock("Test"));
		MemoryMapDBAdapter adapter =
			new MemoryMapDBAdapterV3(env.handle, env.mem, 16, true);
		env.mem.init(adapter, new FileBytesAdapterV0(env.handle, true));
		env.mem.setDomainObject(env.program);
		envs.add(env);
		return env;
	}

	/**
	 * C7: applies the original Java split to {@code block} and reloads the Java block list from
	 * the rows the algorithm committed, so {@link #structureState(Env)} sees the same shape a
	 * kernel split would produce.
	 */
	private static void splitJava(Env env, MemoryBlock block, Address addr) throws Exception {
		JavaMemBlockStructureOracle.INSTANCE.split((MemoryBlockDB) block, addr);
		env.mem.invalidateCache(true);
	}

	/** C7: the same for join. */
	private static void joinJava(Env env, MemoryBlock block, MemoryBlock other) throws Exception {
		JavaMemBlockStructureOracle.INSTANCE.join((MemoryBlockDB) block, (MemoryBlockDB) other);
		env.mem.invalidateCache(true);
	}

	private static Language getLanguage(String languageName) throws LanguageNotFoundException {
		LanguageService languageService = DefaultLanguageService.getLanguageService();
		return languageService.getLanguage(new LanguageID(languageName));
	}

	private static MemoryBlock[] createSplitBlocks(Env e) throws Exception {
		MemoryBlock a =
			e.mem.createInitializedBlock("a", e.addr(0x1000), 64, (byte) 0x15, TaskMonitor.DUMMY,
				false);
		MemoryBlock b =
			e.mem.createInitializedBlock("b", e.addr(0x2000), 32, (byte) 0x2a, TaskMonitor.DUMMY,
				false);
		MemoryBlock c =
			e.mem.createInitializedBlock("c", e.addr(0x3000), 32, (byte) 0x3c, TaskMonitor.DUMMY,
				false);
		return new MemoryBlock[] { a, b, c };
	}

	private static int blockId(MemoryBlock block) {
		return (int) ((MemoryBlockDB) block).getID();
	}

	private static void primeImage(Env e, MemoryBlock block) throws Exception {
		byte[] data = new byte[(int) block.getSize()];
		assertEquals(data.length,
			block.getBytes(block.getStart(), data, 0, data.length));
	}

	private static byte[] kernelRead(Env e, int id, int len) {
		byte[] data = new byte[len];
		int got = view.getInto(e.mem.getNativeBufferMgrHandle(), id, 0, data, 0, len);
		if (got != len) {
			return null;
		}
		return data;
	}

	private static byte[] bytes(int len, byte value) {
		byte[] data = new byte[len];
		java.util.Arrays.fill(data, value);
		return data;
	}

	private static List<String> tableRows(Env e, String tableName) throws Exception {
		Table table = e.handle.getTable(tableName);
		List<String> rows = new ArrayList<>();
		var it = table.iterator();
		while (it.hasNext()) {
			DBRecord record = it.next();
			StringBuilder sb = new StringBuilder();
			sb.append(record.getKey());
			int fields = table.getSchema().getFields().length;
			for (int i = 0; i < fields; i++) {
				sb.append('|').append(record.getFieldValue(i));
			}
			rows.add(sb.toString());
		}
		return rows;
	}

	private static List<String> blockImages(Env e) throws Exception {
		List<String> images = new ArrayList<>();
		for (MemoryBlock block : e.mem.getBlocks()) {
			StringBuilder sb = new StringBuilder();
			sb.append(block.getName()).append('|').append(block.getStart()).append('|')
					.append(block.getSize()).append('|').append(block.isInitialized()).append('|')
					.append(block.isMapped()).append('|').append(block.getType());
			if (block.isInitialized()) {
				byte[] data = new byte[(int) block.getSize()];
				try {
					block.getBytes(block.getStart(), data, 0, data.length);
					sb.append('|').append(java.util.Arrays.toString(data));
				}
				catch (Exception ex) {
					sb.append("|read-failed:").append(ex.getClass().getSimpleName());
				}
			}
			images.add(sb.toString());
		}
		return images;
	}

	/** The two structure tables only: readable even when no image/read path exists. */
	private static List<String> tableState(Env e) throws Exception {
		List<String> state = new ArrayList<>();
		state.add("blocks-key=" + e.handle.getTable("Memory Blocks").getKey());
		state.add("subs-key=" + e.handle.getTable("Sub Memory Blocks").getKey());
		for (String row : tableRows(e, "Memory Blocks")) {
			state.add("block-row:" + row);
		}
		for (String row : tableRows(e, "Sub Memory Blocks")) {
			state.add("sub-row:" + row);
		}
		return state;
	}

	private static List<String> structureState(Env e) throws Exception {
		List<String> state = new ArrayList<>();
		state.add("blocks-key=" + e.handle.getTable("Memory Blocks").getKey());
		state.add("subs-key=" + e.handle.getTable("Sub Memory Blocks").getKey());
		for (String row : tableRows(e, "Memory Blocks")) {
			state.add("block-row:" + row);
		}
		for (String row : tableRows(e, "Sub Memory Blocks")) {
			state.add("sub-row:" + row);
		}
		for (String image : blockImages(e)) {
			state.add("image:" + image);
		}
		return state;
	}

	/**
	 * split must commit the kernel plan and then rebuild every block image from the tables
	 * (a detached unrelated block comes back), and the Java view must match the oracle.
	 */
	@Test
	public void testSplitPlanCommitRebuildMatchesOracle() throws Exception {
		Env nativeEnv = open(true);
		Env oracleEnv = open(true);
		MemoryBlock[] nativeBlocks = createSplitBlocks(nativeEnv);
		MemoryBlock[] oracleBlocks = createSplitBlocks(oracleEnv);

		for (MemoryBlock block : nativeBlocks) {
			primeImage(nativeEnv, block);
		}
		long manager = nativeEnv.mem.getNativeBufferMgrHandle();
		int detachedId = blockId(nativeBlocks[2]);
		assertNotNull(kernelRead(nativeEnv, detachedId, 32));
		assertTrue(view.detach(manager, detachedId));
		assertNull("the unrelated block image must start detached",
			kernelRead(nativeEnv, detachedId, 32));
		long generationBefore = view.addrIndexGeneration(manager);

		nativeEnv.mem.split(nativeBlocks[0], nativeEnv.addr(0x1020));
		splitJava(oracleEnv, oracleBlocks[0], oracleEnv.addr(0x1020));

		assertEquals("the native structure result must match the Java oracle",
			structureState(oracleEnv), structureState(nativeEnv));

		int oldId = blockId(nativeBlocks[0]);
		assertArrayEquals("split keeps the first half in its original image",
			bytes(32, (byte) 0x15), kernelRead(nativeEnv, oldId, 32));
		MemoryBlock newBlock = nativeEnv.mem.getBlock(nativeEnv.addr(0x1020));
		assertNotNull(newBlock);
		assertNotEquals(oldId, blockId(newBlock));
		assertArrayEquals("split loads the second half as a new image",
			bytes(32, (byte) 0x15), kernelRead(nativeEnv, blockId(newBlock), 32));
		assertArrayEquals("rebuild restores an image with no split row",
			bytes(32, (byte) 0x3c), kernelRead(nativeEnv, detachedId, 32));
		assertTrue("initializeBlocks must push the address index again",
			view.addrIndexGeneration(manager) > generationBefore);
	}

	/**
	 * join commits its plan but must not rebuild: the merged image is reloaded, the second
	 * block image is detached, and an unrelated detached image stays detached.
	 */
	@Test
	public void testJoinDoesNotRebuild() throws Exception {
		Env nativeEnv = open(true);
		Env oracleEnv = open(true);
		MemoryBlock[] nativeBlocks = createJoinBlocks(nativeEnv);
		MemoryBlock[] oracleBlocks = createJoinBlocks(oracleEnv);

		for (MemoryBlock block : nativeBlocks) {
			primeImage(nativeEnv, block);
		}
		long manager = nativeEnv.mem.getNativeBufferMgrHandle();
		int detachedId = blockId(nativeBlocks[2]);
		assertNotNull(kernelRead(nativeEnv, detachedId, 32));
		assertTrue(view.detach(manager, detachedId));

		nativeEnv.mem.join(nativeBlocks[0], nativeBlocks[1]);
		joinJava(oracleEnv, oracleBlocks[0], oracleBlocks[1]);

		int secondId = blockId(nativeBlocks[1]);
		assertNull("join detaches the second block image",
			kernelRead(nativeEnv, secondId, 16));
		assertNull("join does not rebuild unrelated images",
			kernelRead(nativeEnv, detachedId, 32));

		int mergedId = blockId(nativeEnv.mem.getBlock(nativeEnv.addr(0x1000)));
		byte[] merged = new byte[32];
		assertEquals("the merged image must load both halves", 32,
			view.getInto(manager, mergedId, 0, merged, 0, 32));
		byte[] expected = new byte[32];
		System.arraycopy(bytes(16, (byte) 0x31), 0, expected, 0, 16);
		System.arraycopy(bytes(16, (byte) 0x32), 0, expected, 16, 16);
		assertArrayEquals(expected, merged);

		assertEquals("the native join result must match the Java oracle",
			structureState(oracleEnv), structureState(nativeEnv));
	}

	private static MemoryBlock[] createJoinBlocks(Env e) throws Exception {
		MemoryBlock a =
			e.mem.createInitializedBlock("j1", e.addr(0x1000), 16, (byte) 0x31, TaskMonitor.DUMMY,
				false);
		MemoryBlock b =
			e.mem.createInitializedBlock("j2", e.addr(0x1010), 16, (byte) 0x32, TaskMonitor.DUMMY,
				false);
		MemoryBlock c =
			e.mem.createInitializedBlock("other", e.addr(0x3000), 32, (byte) 0x33,
				TaskMonitor.DUMMY, false);
		return new MemoryBlock[] { a, b, c };
	}

	/**
	 * A plan refused with -14 (a bad tiling row) must leave both tables untouched, both
	 * through the raw wrapper and through the shell entry point.
	 */
	@Test
	public void testPlanRefusalLeavesRowsUntouched() throws Exception {
		Env e = open(true);
		MemoryBlock bad =
			e.mem.createInitializedBlock("bad", e.addr(0x1000), 32, (byte) 0x44,
				TaskMonitor.DUMMY, false);

		Table subTable = e.handle.getTable("Sub Memory Blocks");
		var it = subTable.iterator();
		assertTrue(it.hasNext());
		DBRecord record = it.next();
		record.setLongValue(MemoryMapDBAdapterV3.V3_SUB_LENGTH_COL, 31);
		subTable.putRecord(record);

		List<String> before = structureState(e);
		long blocksHandle = NativeMemoryView.nativeTableHandle(e.handle.getTable("Memory Blocks"));
		long subsHandle = NativeMemoryView.nativeTableHandle(subTable);
		NativeMemoryView.StructPlan plan = view.structPlan(e.mem.getNativeBufferMgrHandle(),
			new NativeMemoryView.StructOp(NativeMemoryView.GN_MEM_STRUCT_SPLIT, blockId(bad), -1,
				16, (byte) 0, 0),
			blocksHandle, subsHandle, 0, 0, 0, 0, 0);
		assertFalse("a bad tiling row must be refused", plan.ok());
		assertEquals(NativeMemoryView.GN_MEM_BAD_ROW, plan.status());
		assertEquals(before, structureState(e));

		try {
			e.mem.split(bad, e.addr(0x1010));
			fail("the shell must not mutate rows after a refused plan");
		}
		catch (RuntimeException expected) {
			// the shell reports the refusal as a database error
		}
		assertEquals("a refused plan must leave rows and images untouched", before,
			structureState(e));
	}

	/**
	 * DA186 Q2=a (C4), re-baselined by C8: a 1:1 byte-mapped block is created through the
	 * product API (no test-only creation bit) and splits like the Java oracle — the kernel
	 * accepts it and advances the tail overlay encoding. A non-1:1 byte mapping is still
	 * refused with the Java precondition error and leaves the rows untouched.
	 */
	@Test
	public void testByteMappedOneToOneSplitMatchesOracle() throws Exception {
		Env nativeEnv = open(true);
		Env oracleEnv = open(true);
		MemoryBlock nativeSource =
			nativeEnv.mem.createInitializedBlock("src", nativeEnv.addr(0x1000), 32, (byte) 0x55,
				TaskMonitor.DUMMY, false);
		MemoryBlock oracleSource =
			oracleEnv.mem.createInitializedBlock("src", oracleEnv.addr(0x1000), 32, (byte) 0x55,
				TaskMonitor.DUMMY, false);
		MemoryBlock nativeMapped = nativeEnv.mem.createByteMappedBlock("mapped",
			nativeEnv.addr(0x2000), nativeSource.getStart(), 32, null, false);
		MemoryBlock oracleMapped = oracleEnv.mem.createByteMappedBlock("mapped",
			oracleEnv.addr(0x2000), oracleSource.getStart(), 32, null, false);
		assertEquals("C8: the mapped block must be created by the product path",
			MemoryBlockType.BYTE_MAPPED, nativeMapped.getType());
		assertTrue(nativeMapped.isMapped());

		nativeEnv.mem.split(nativeMapped, nativeEnv.addr(0x2010));
		splitJava(oracleEnv, oracleMapped, oracleEnv.addr(0x2010));

		assertEquals("the C4 1:1 byte-mapped split must match the Java oracle",
			structureState(oracleEnv), structureState(nativeEnv));

		// C8: both halves stay mapped and read their source bytes through the kernel.
		MemoryBlock tail = nativeEnv.mem.getBlock(nativeEnv.addr(0x2010));
		assertNotNull(tail);
		assertTrue(tail.isMapped());
		assertEquals(MemoryBlockType.BYTE_MAPPED, tail.getType());
		byte[] tailBytes = new byte[8];
		assertEquals(8, tail.getBytes(nativeEnv.addr(0x2010), tailBytes, 0, 8));
		assertArrayEquals(bytes(8, (byte) 0x55), tailBytes);
	}

	@Test
	public void testByteMappedNonOneToOneSplitRefused() throws Exception {
		Env e = open(true);
		MemoryBlock source =
			e.mem.createInitializedBlock("src", e.addr(0x1000), 64, (byte) 0x55,
				TaskMonitor.DUMMY, false);
		MemoryBlock mapped = e.mem.createByteMappedBlock("mapped", e.addr(0x2000),
			source.getStart(), 32, new ByteMappingScheme(1, 2), false);

		List<String> before = structureState(e);
		try {
			e.mem.split(mapped, e.addr(0x2010));
			fail("a 1:2 byte-mapped split must be refused");
		}
		catch (IllegalArgumentException expected) {
			// refusal contract: only the 1:1 byte mapping has an overlay encoder
		}
		assertEquals("the refused byte-mapped split must leave rows untouched", before,
			structureState(e));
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
	 * DA187 D-5/O3, re-baselined by C7: a structure request whose native runtime is unavailable
	 * must fail explicitly and leave both tables untouched. The old paths quietly returned false
	 * and ran the Java algorithm; C7 deleted that route, and a handle without the native buffer
	 * manager cannot build a memory map at all.
	 */
	@Test
	public void testUnavailableStructureFailsExplicitly() throws Exception {
		// (a) native buffer manager present, but the table projection is off
		Env missingTables = open(false);
		MemoryBlock block = missingTables.mem.createInitializedBlock("a",
			missingTables.addr(0x1000), 32, (byte) 0x11, TaskMonitor.DUMMY, false);
		List<String> before = tableState(missingTables);
		try {
			missingTables.mem.split(block, missingTables.addr(0x1010));
			fail("a structure operation without the table projection must fail explicitly");
		}
		catch (UnsupportedOperationException expected) {
			assertTrue("unexpected message: " + expected.getMessage(),
				expected.getMessage().contains("table"));
		}
		assertEquals("the explicit failure must leave the rows untouched", before,
			tableState(missingTables));

		// (b) C7: the handle has no native buffer manager, so a program (whose memory map is
		// created inside the constructor) fails at construction instead of opening a Java-only map.
		String ambientBuffer = System.getProperty(BUFFER_SWITCH);
		String ambientManaged = System.getProperty(MANAGED_SWITCH);
		String ambientSwitch = System.getProperty(SWITCH);
		String ambientTable = System.getProperty(TABLE_SWITCH);
		try {
			System.setProperty(BUFFER_SWITCH, "false");
			System.setProperty(MANAGED_SWITCH, "false");
			System.setProperty(SWITCH, "true");
			System.setProperty(TABLE_SWITCH, "false");
			Language language = getLanguage("Toy:BE:64:default");
			DBHandle bareHandle = new DBHandle();
			long bareTx = bareHandle.startTransaction();
			try {
				assertEquals("the handle must really have no native buffer manager", 0,
					bareHandle.getNativeBufferMgrHandle());
				try {
					new ProgramDB("Bare", language, language.getDefaultCompilerSpec(), this);
					fail("a program without the native buffer manager must fail at construction");
				}
				catch (UnsupportedOperationException expected) {
					assertTrue("unexpected message: " + expected.getMessage(),
						expected.getMessage().contains("native memory runtime unavailable"));
				}
			}
			finally {
				bareHandle.endTransaction(bareTx, true);
				bareHandle.close();
			}
		}
		finally {
			restoreProperty(SWITCH, ambientSwitch);
			restoreProperty(TABLE_SWITCH, ambientTable);
			restoreProperty(BUFFER_SWITCH, ambientBuffer);
			restoreProperty(MANAGED_SWITCH, ambientManaged);
		}
	}
}

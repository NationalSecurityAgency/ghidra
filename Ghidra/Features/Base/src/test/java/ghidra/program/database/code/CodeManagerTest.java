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
package ghidra.program.database.code;

import static org.junit.Assert.*;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;

import org.junit.*;

import db.NativeMemoryView;
import generic.test.AbstractGenericTest;
import generic.theme.GThemeDefaults.Colors.Palette;
import ghidra.program.database.ProgramDB;
import ghidra.program.database.mem.MemoryMapDB;
import ghidra.program.model.address.*;
import ghidra.program.model.data.*;
import ghidra.program.model.lang.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.util.CodeUnitInsertionException;
import ghidra.program.model.util.PropertyMap;
import ghidra.test.ToyProgramBuilder;
import ghidra.util.Lock;
import ghidra.util.Lock.Closeable;
import ghidra.util.SaveableColor;
import ghidra.util.exception.NoValueException;
import ghidra.util.task.TaskMonitor;
import ghidra.util.task.TaskMonitorAdapter;

/**
 * Test the code manager portion of listing.
 *
 *
 */
public class CodeManagerTest extends AbstractGenericTest {

	private ToyProgramBuilder builder;

	private Listing listing;
	private AddressSpace space;
	private Program program;
	private Memory mem;
	private int transactionID;

	/**
	 * Constructor for CodeManagerTest.
	 * @param arg0
	 */
	public CodeManagerTest() {
		super();
	}

	/*
	 * @see TestCase#setUp()
	 */
	@Before
	public void setUp() throws Exception {

		builder = new ToyProgramBuilder("Test", true, this);
		builder.createMemory("B1", "1000", 0x2000);

		program = builder.getProgram();

		space = program.getAddressFactory().getDefaultAddressSpace();
		listing = program.getListing();
		mem = program.getMemory();
		transactionID = program.startTransaction("Test");

	}

	@After
	public void tearDown() throws Exception {
		program.endTransaction(transactionID, true);
		program.release(this);
	}

	@Test
	public void testCreateInstruction() throws Exception {

		for (int i = 0; i < 0x80; i++) {
			builder.addBytesFallthrough(0x1000);
		}

		parseStatic(addr(0x1000), addr(0x10FF));
		assertEquals(0x80, listing.getNumInstructions());

		Instruction inst = listing.getInstructionAt(addr(0x1010));
		assertEquals(addr(0x1010), inst.getMinAddress());
		assertEquals("imm r0,#0x0", inst.toString());

	}

	/**
	 * LS-2 DA124 regression: a byte write fires MemoryMapDB.fireBytesChanged ->
	 * CodeManager.memoryChanged, which fully invalidates the code-unit cache
	 * (the range arguments are ignored by design). A previously cached
	 * instruction must come back as a fresh instance afterwards, and the
	 * patched bytes must parse as the new instruction.
	 */
	@Test
	public void testMemoryChangedInvalidatesCachedInstruction() throws Exception {

		builder.addBytesReturn(0x1000);
		builder.addBytesFallthrough(0x1002);
		parseStatic(addr(0x1000), addr(0x1002));

		Instruction before = listing.getInstructionAt(addr(0x1000));
		assertNotNull(before);
		assertSame(before, listing.getInstructionAt(addr(0x1000))); // cache hit
		String mnemonic = before.getMnemonicString();

		// Write bytes at an unrelated address: no instruction exists there, so
		// the write is permitted and fires memoryChanged(0x2000, 0x2001).
		program.getMemory().setShort(addr(0x2000), (short) 0xf400); // ret

		Instruction after = listing.getInstructionAt(addr(0x1000));
		assertNotNull(after);
		assertNotSame(before, after); // full cache invalidate dropped the old instance
		assertEquals(mnemonic, after.getMnemonicString());

		// The patched bytes themselves parse as a return instruction.
		parseOne(addr(0x2000));
		Instruction patched = listing.getInstructionAt(addr(0x2000));
		assertNotNull(patched);
		assertEquals(RefType.TERMINATOR, patched.getFlowType());
	}

	/**
	 * LS-2 DA125 regression: parsing reads route through the native mirror,
	 * and every successful image push enrols the block in the kernel's
	 * initialized projection with key ranges computed by this address map
	 * (the single Java implementation, DA123 route C). The served segments
	 * must cover the toy block's key range exactly, in order, with each
	 * span's keys as contiguous as its offsets.
	 */
	@Test
	public void testInitializedProjectionMatchesAddressMapKeys() throws Exception {

		NativeMemoryView view = NativeMemoryView.tryLoad();
		Assume.assumeTrue("kernel DLL unavailable", view != null);

		builder.addBytesReturn(0x1000);
		builder.addBytesFallthrough(0x1002);
		parseStatic(addr(0x1000), addr(0x1002));

		// The bulk read path is what pushes the native mirror (and with it
		// the projection keys); single-byte parse reads need not route there.
		byte[] probe = new byte[16];
		mem.getBytes(addr(0x1000), probe);

		long handle = ((MemoryMapDB) mem).getNativeBufferMgrHandle();
		Assume.assumeTrue("native buffer manager not selected", handle != 0);

		java.util.List<NativeMemoryView.InitSegment> segs = view.initializedSegments(handle);
		assertFalse("toy block must be enrolled after native reads; segs=" + segs.size() +
			" gen=" + view.initializedGeneration(handle) + " err=" + view.lastError(),
			segs.isEmpty());

		ghidra.program.database.map.AddressMap addrMap =
			((ProgramDB) program).getCodeManager().getAddressMap();
		assertEquals(addrMap.getKey(addr(0x1000), true), segs.get(0).keyLo());
		assertEquals(addrMap.getKey(addr(0x2fff), true) + 1,
			segs.get(segs.size() - 1).keyHi());
		assertEquals(0x1000L, segs.get(0).offLo());

		long prevKeyHi = Long.MIN_VALUE;
		for (NativeMemoryView.InitSegment seg : segs) {
			assertTrue(seg.keyHi() > seg.keyLo());
			assertTrue("segments must arrive sorted and disjoint",
				seg.keyLo() >= prevKeyHi);
			prevKeyHi = seg.keyHi();
			assertEquals("keys are contiguous within a span",
				seg.keyHi() - seg.keyLo(), seg.offHi() - seg.offLo());
			assertEquals(space.getSpaceID(), seg.spaceId());
		}
	}

	/**
	 * LS-2 DA126 equivalence: the kernel merged start sequence, walked by
	 * the merged-rows iterator, must reproduce the legacy two-stream
	 * merge sequence exactly -- same units, same order, same lengths --
	 * over instructions, defined data, a cached-undefined gap and a set
	 * boundary that starts inside an instruction (straddler guard falls
	 * back to the legacy path whole).
	 */
	@Test
	public void testMergedCodeUnitSequenceMatchesLegacyMerge() throws Exception {

		CodeManager cm = ((ProgramDB) program).getCodeManager();
		Assume.assumeTrue("native code adapter unavailable",
			cm.nativeCodeAdapter() != null);

		builder.addBytesReturn(0x1000);
		builder.addBytesFallthrough(0x1002);
		parseStatic(addr(0x1000), addr(0x1002));
		listing.createData(addr(0x1004), ByteDataType.dataType);
		// Populate a cached-undefined entry inside the gap, if the manager
		// caches one; both walks consult the same cache either way.
		listing.getDataAt(addr(0x1010));
		// Bulk read so the native mirror (and projection) is pushed.
		mem.getBytes(addr(0x1000), new byte[16]);

		AddressSet set = new AddressSet(addr(0x1000), addr(0x1010));
		List<String> legacy = unitSequence(new CodeUnitRecordIterator(cm,
			cm.getInstructions(set, true), cm.getDefinedData(set, true), set, true));

		ghidra.program.database.map.AddressMap addrMap = cm.getAddressMap();
		long bm = ((MemoryMapDB) mem).getNativeBufferMgrHandle();
		List<NativeCodeAdapter.MergedRow> rows = cm.nativeCodeAdapter()
				.mergedUnitRows(addrMap.getKey(set.getMinAddress(), false),
					addrMap.getKey(set.getMaxAddress(), false), bm);
		Assume.assumeTrue("merged rows unavailable", rows != null);
		assertFalse("merge must see the defined units", rows.isEmpty());

		List<String> merged = unitSequence(new CodeUnitRecordIterator(cm, rows, set));
		assertEquals(legacy, merged);

		// Straddler: the set starts inside the return instruction at
		// 0x1000, so the public entry must keep the legacy sequence whole.
		AddressSet straddler = new AddressSet(addr(0x1001), addr(0x1005));
		List<String> legacyStraddle = unitSequence(new CodeUnitRecordIterator(cm,
			cm.getInstructions(straddler, true), cm.getDefinedData(straddler, true),
			straddler, true));
		List<String> viaPublicEntry = unitSequence(cm.getCodeUnits(straddler, true));
		assertEquals(legacyStraddle, viaPublicEntry);
	}

	private static List<String> unitSequence(CodeUnitIterator it) {
		List<String> out = new ArrayList<>();
		for (CodeUnit cu = it.next(); cu != null; cu = it.next()) {
			String kind = cu instanceof Instruction ? "I"
					: ((Data) cu).isDefined() ? "D" : "U";
			out.add(Long.toHexString(cu.getMinAddress().getOffset()) + kind + cu.getLength());
		}
		return out;
	}

	@Test
	public void testInstruction() throws Exception {

		builder.addBytesBranch(0x2000, 0x2010);
		builder.addBytesReturn(0x2002);
		parseStatic(addr(0x2000), addr(0x2003));

		Instruction inst = listing.getInstructionAt(addr(0x2000));
		assertNotNull(inst);
		assertEquals("br", inst.getMnemonicString());
		assertEquals(1, inst.getNumOperands());
		assertEquals(addr(0x2010), inst.getAddress(0));

		try {
			listing.createData(addr(0x2000), ByteDataType.dataType);
			Assert.fail("Expected CodeUnitInsertionException");
		}
		catch (CodeUnitInsertionException e) {
			// expected
		}

		try {// should not be able to modify bytes where instruction exists
			program.getMemory().setByte(addr(0x2001), (byte) 0x12);
			Assert.fail("Expected MemoryAccessException");
		}
		catch (MemoryAccessException e) {
			// expected
		}

		// verify context change not permitted where instruction exists
		ProgramContext programContext = program.getProgramContext();
		try {
			programContext.setValue(programContext.getBaseContextRegister(), addr(0x1f00),
				addr(0x2100), BigInteger.ONE);
			Assert.fail("Expected ContextChangeException");
		}
		catch (ContextChangeException e) {
			// expected
		}
		programContext.setValue(programContext.getBaseContextRegister(), addr(0x1f00), addr(0x1fff),
			BigInteger.ONE);

		assertTrue(!inst.isFallThroughOverridden());
		assertEquals(FlowOverride.NONE, inst.getFlowOverride());
		assertEquals(RefType.UNCONDITIONAL_JUMP, inst.getFlowType());

		PcodeOp[] pcodeOps = inst.getPcode(true);
		assertEquals(1, pcodeOps.length);
		assertEquals(PcodeOp.BRANCH, pcodeOps[0].getOpcode());

		inst.setFlowOverride(FlowOverride.CALL_RETURN);

		assertEquals(FlowOverride.CALL_RETURN, inst.getFlowOverride());
		assertEquals(RefType.CALL_TERMINATOR, inst.getFlowType());

		pcodeOps = inst.getPcode(true);
		assertEquals(2, pcodeOps.length);
		assertEquals(PcodeOp.CALL, pcodeOps[0].getOpcode());
		assertEquals(PcodeOp.RETURN, pcodeOps[1].getOpcode());
	}

	@Test
	public void testCodeUnitComments() throws Exception {

		builder.addBytesBranch(0x2000, 0x2010);
		builder.addBytesReturn(0x2002);
		parseStatic(addr(0x2000), addr(0x2003));

		CodeUnit cu = listing.getCodeUnitAt(addr(0x2000));
		cu.setComment(CommentType.EOL, "eol comment");
		cu.setComment(CommentType.PLATE, "plate comment");

		cu = listing.getCodeUnitAt(addr(0x2000));
		String comment = cu.getComment(CommentType.EOL);
		assertNotNull(comment);
		assertEquals("eol comment", comment);
		comment = cu.getComment(CommentType.PLATE);
		assertNotNull(comment);
		assertEquals("plate comment", comment);
	}

	@Test
	public void testGetCodeUnitAfter() throws Exception {

		builder.addBytesBranch(0x2000, 0x2010);
		builder.addBytesReturn(0x2002);
		parseStatic(addr(0x2000), addr(0x2003));

		listing.createData(addr(0x2006), WordDataType.dataType);

		CodeUnit cu = listing.getCodeUnitAfter(addr(0x2000));
		assertTrue(cu instanceof Instruction);
		assertEquals(addr(0x2002), cu.getMinAddress());
		assertEquals("ret", cu.toString());

		cu = listing.getCodeUnitAfter(addr(0x2001));
		assertTrue(cu instanceof Instruction);
		assertEquals(addr(0x2002), cu.getMinAddress());
		assertEquals("ret", cu.toString());

		cu = listing.getCodeUnitAfter(addr(0x2002));
		assertTrue(cu instanceof Data);
		assertEquals(addr(0x2004), cu.getMinAddress());
		assertEquals("?? 00h", cu.toString());

		cu = listing.getCodeUnitAfter(addr(0x2005));
		assertTrue(cu instanceof Data);
		assertEquals(addr(0x2006), cu.getMinAddress());
		assertEquals("dw 0h", cu.toString());

	}

	@Test
	public void testGetCodeUnitBefore() throws Exception {

		builder.addBytesBranch(0x2000, 0x2010);
		builder.addBytesReturn(0x2002);
		parseStatic(addr(0x2000), addr(0x2003));

		listing.createData(addr(0x2006), WordDataType.dataType);

		CodeUnit cu = listing.getCodeUnitBefore(addr(0x2008));
		assertTrue(cu instanceof Data);
		assertEquals(addr(0x2006), cu.getMinAddress());
		assertEquals("dw 0h", cu.toString());

		cu = listing.getCodeUnitBefore(addr(0x2006));
		assertTrue(cu instanceof Data);
		assertEquals(addr(0x2005), cu.getMinAddress());
		assertEquals("?? 00h", cu.toString());

		cu = listing.getCodeUnitBefore(addr(0x2004));
		assertTrue(cu instanceof Instruction);
		assertEquals(addr(0x2002), cu.getMinAddress());
		assertEquals("ret", cu.toString());

		cu = listing.getCodeUnitBefore(addr(0x2003));
		assertTrue(cu instanceof Instruction);
		assertEquals(addr(0x2002), cu.getMinAddress());
		assertEquals("ret", cu.toString());

		cu = listing.getCodeUnitBefore(addr(0x2002));
		assertTrue(cu instanceof Instruction);
		assertEquals(addr(0x2000), cu.getMinAddress());
		assertEquals("br 0x00002010", cu.toString());
	}

	@Test
	public void testGetInstructionAfter() throws Exception {

		listing.createData(addr(0x1f00), WordDataType.dataType);

		builder.addBytesBranch(0x2000, 0x2010);
		builder.addBytesReturn(0x2002);
		parseStatic(addr(0x2000), addr(0x2003));

		listing.createData(addr(0x2006), WordDataType.dataType);

		Instruction inst = listing.getInstructionAfter(addr(0x1100));
		assertNotNull(inst);
		assertEquals(addr(0x2000), inst.getMinAddress());

		inst = listing.getInstructionAfter(addr(0x2000));
		assertNotNull(inst);
		assertEquals(addr(0x2002), inst.getMinAddress());

		inst = listing.getInstructionAfter(addr(0x2002));
		assertNull(inst);
	}

	@Test
	public void testGetInstructionBefore() throws Exception {

		listing.createData(addr(0x1f00), WordDataType.dataType);

		builder.addBytesBranch(0x2000, 0x2010);
		builder.addBytesReturn(0x2002);
		parseStatic(addr(0x2000), addr(0x2003));

		listing.createData(addr(0x2006), WordDataType.dataType);

		Instruction inst = listing.getInstructionBefore(addr(0x2100));
		assertNotNull(inst);
		assertEquals(addr(0x2002), inst.getMinAddress());

		inst = listing.getInstructionBefore(addr(0x2002));
		assertNotNull(inst);
		assertEquals(addr(0x2000), inst.getMinAddress());

		inst = listing.getInstructionBefore(addr(0x2000));
		assertNull(inst);

	}

	@Test
	public void testClear() throws Exception {

		listing.createData(addr(0x1f00), WordDataType.dataType);

		builder.addBytesBranch(0x2000, 0x2010);
		builder.addBytesReturn(0x2002);
		parseStatic(addr(0x2000), addr(0x2003));

		listing.createData(addr(0x2006), WordDataType.dataType);

		listing.createData(addr(0x2020), new StructureDataType("struct_1", 0x20));

		for (int i = 0; i < 100; i++) {
			listing.createData(addr(0x2040 + i), ByteDataType.dataType);
		}

		ProgramContext programContext = program.getProgramContext();
		programContext.setValue(programContext.getBaseContextRegister(), addr(0x1f00), addr(0x1fff),
			BigInteger.ONE);

		listing.clearCodeUnits(addr(0x1100), addr(0x2001), false);

		assertNull(listing.getInstructionContaining(addr(0x2001)));
		assertNull(listing.getDefinedDataAt(addr(0x1f00)));

		Instruction inst = listing.getInstructionAfter(addr(0x1000));
		assertNotNull(inst);
		assertEquals(addr(0x2002), inst.getMinAddress());

		Data data = listing.getDefinedDataAfter(addr(0x1f00));
		assertNotNull(data);
		assertEquals(addr(0x2006), data.getMinAddress());

		assertEquals(BigInteger.ONE,
			programContext.getValue(programContext.getBaseContextRegister(), addr(0x1f80), false));

		listing.clearCodeUnits(addr(0x2010), addr(0x2fff), false);

		assertNull(listing.getDefinedDataAfter(addr(0x2010)));

		assertNull(listing.getDefinedDataAt(addr(0x2020)));
		for (int i = 0; i < 1000; i++) {
			assertNull(listing.getDefinedDataAt(addr(0x2040 + i)));
		}
	}

	@Test
	public void testClearComments() throws Exception {

		builder.addBytesBranch(0x1000, 0x1010);
		builder.addBytesReturn(0x1002);
		parseStatic(addr(0x1000), addr(0x1003));

		listing.createData(addr(0x1f00), WordDataType.dataType);

		builder.addBytesBranch(0x2000, 0x2010);
		builder.addBytesReturn(0x2002);
		parseStatic(addr(0x2000), addr(0x2003));

		listing.createData(addr(0x2006), WordDataType.dataType);

		InstructionIterator iter = listing.getInstructions(true);
		while (iter.hasNext()) {
			Instruction inst = iter.next();
			inst.setComment(CommentType.PRE, "pre comment");
			inst.setComment(CommentType.EOL, "eol comment");

			assertEquals("pre comment", inst.getComment(CommentType.PRE));
			assertEquals("eol comment", inst.getComment(CommentType.EOL));
		}

		Instruction inst = listing.getInstructionAt(addr(0x2000));
		assertEquals("pre comment", inst.getComment(CommentType.PRE));
		assertEquals("eol comment", inst.getComment(CommentType.EOL));

		listing.clearComments(addr(0x2000), addr(0x2100));

		inst = listing.getInstructionAfter(addr(0x2000));
		assertNull(inst.getComment(CommentType.PRE));
		assertNull(inst.getComment(CommentType.EOL));

		inst = listing.getInstructionAt(addr(0x2000));
		assertNull(inst.getComment(CommentType.PRE));
		assertNull(inst.getComment(CommentType.EOL));

		inst = listing.getInstructionBefore(addr(0x2000));
		assertEquals("pre comment", inst.getComment(CommentType.PRE));
		assertEquals("eol comment", inst.getComment(CommentType.EOL));
	}

	@Test
	public void testGetInstructionContaining() throws Exception {

		listing.createData(addr(0x1f00), WordDataType.dataType);

		builder.addBytesBranch(0x2000, 0x2010);
		builder.addBytesReturn(0x2002);
		parseStatic(addr(0x2000), addr(0x2003));

		listing.createData(addr(0x2006), WordDataType.dataType);

		Instruction inst = listing.getInstructionContaining(addr(0x2001));
		assertNotNull(inst);
		assertEquals(addr(0x2000), inst.getMinAddress());
		assertEquals(addr(0x2001), inst.getMaxAddress());

		inst = listing.getInstructionContaining(addr(0x2002));
		assertNotNull(inst);
		assertEquals(addr(0x2002), inst.getMinAddress());
		assertEquals(addr(0x2003), inst.getMaxAddress());
	}

	@Test
	public void testGetInstructionsStartingAt() throws Exception {
		parseStatic(addr(0x1100), addr(0x1200));
		InstructionIterator iter = listing.getInstructions(addr(0x1100), true);
		Address addr = addr(0x1100);
		int cnt = 0;
		while (iter.hasNext()) {
			Instruction inst = iter.next();
			assertNotNull(inst);
			++cnt;
			assertEquals(addr, inst.getMinAddress());
			addr = addr.add(2);
		}

		assertEquals(0x81, cnt);
	}

	@Test
	public void testGetInstructionsForward() throws Exception {
		parseStatic(addr(0x1100), addr(0x1200));
		InstructionIterator iter = listing.getInstructions(addr(0x1000), true);
		Address addr = addr(0x1100);
		int cnt = 0;
		while (iter.hasNext()) {
			Instruction inst = iter.next();
			assertNotNull(inst);
			++cnt;
			assertEquals(addr, inst.getMinAddress());
			addr = addr.add(2);
		}

		assertEquals(0x81, cnt);
	}

	@Test
	public void testGetInstructionsBackwards() throws Exception {
		parseStatic(addr(0x1100), addr(0x1500));
		InstructionIterator iter = listing.getInstructions(addr(0x1600), false);
		Address addr = addr(0x1500);
		int cnt = 0;
		while (iter.hasNext()) {
			Instruction inst = iter.next();
			assertNotNull(inst);
			++cnt;
			assertEquals(addr, inst.getMinAddress());
			addr = addr.subtract(2);
		}

		assertEquals(0x201, cnt);
	}

	@Test
	public void testGetPropertyMap() throws Exception {
		parseStatic(addr(0x1100), addr(0x1500));

		Instruction inst = listing.getInstructionAt(addr(0x1100));
		inst.setProperty("Numbers", 12);

		PropertyMap<?> map = listing.getPropertyMap("Numbers");
		assertNotNull(map);

		inst.setProperty("FavoriteColor", new SaveableColor(Palette.RED));

		map = listing.getPropertyMap("FavoriteColor");
		assertNotNull(map);
	}

	@Test
	public void testGetUserDefinedProperties() throws Exception {
		parseStatic(addr(0x1100), addr(0x1500));

		Instruction inst = listing.getInstructionAt(addr(0x1100));
		inst.setProperty("Numbers", 12);
		assertEquals(12, inst.getIntProperty("Numbers"));

		inst.setProperty("FavoriteColor", new SaveableColor(Palette.RED));
		SaveableColor c = (SaveableColor) inst.getObjectProperty("FavoriteColor");
		assertNotNull(c);
		assertEquals(Palette.RED.getRGB(), c.getColor().getRGB());

		Iterator<String> iter = listing.getUserDefinedProperties();
		String name1 = iter.next();
		assertNotNull(name1);
		String name2 = iter.next();
		assertNotNull(name2);
		assertTrue(name1.equals("FavoriteColor") || name1.equals("Numbers"));
		assertTrue(name2.equals("FavoriteColor") || name2.equals("Numbers"));
	}

	@Test
	public void testRemoveUserDefinedProperty() throws Exception {
		parseStatic(addr(0x1100), addr(0x1500));
		Instruction inst = listing.getInstructionAt(addr(0x1100));

		inst.setProperty("Numbers", 12);
		listing.removeUserDefinedProperty("Numbers");
		try {
			inst.getIntProperty("Numbers");
			Assert.fail("Should not have gotten property");
		}
		catch (NoValueException e) {
			// expected
		}

		inst.setProperty("FavoriteColor", new SaveableColor(Palette.RED));
		SaveableColor c = (SaveableColor) inst.getObjectProperty("FavoriteColor");
		assertNotNull(c);
		listing.removeUserDefinedProperty("FavoriteColor");
		assertNull(inst.getObjectProperty("FavoriteColor"));
	}

	@Test
	public void testRemoveBlock() throws Exception {
		parseStatic(addr(0x1100), addr(0x1500));
		MemoryBlock block = mem.getBlock(addr(0x1000));
		mem.removeBlock(block, new TaskMonitorAdapter());
		assertNull(listing.getInstructionAt(addr(0x1100)));
	}

	@Test
	public void testMoveBlock() throws Exception {
		parseStatic(addr(0x1100), addr(0x1200));
		MemoryBlock block = mem.getBlock(addr(0x1000));
		CodeUnit cu = listing.getCodeUnitContaining(block.getEnd());
		cu.setComment(CommentType.EOL, "eol comment");
		Address oldMin = cu.getMinAddress();
		Address expectedNewMin = oldMin.addNoWrap(0x8000 - 0x1000);

		cu.setProperty("Numbers", 12);
		assertEquals(12, cu.getIntProperty("Numbers"));

		cu.setProperty("FavoriteColor", new SaveableColor(Palette.RED));
		SaveableColor c = (SaveableColor) cu.getObjectProperty("FavoriteColor");

		mem.moveBlock(block, addr(0x8000), new TaskMonitorAdapter());
		assertNotNull(listing.getInstructionAt(addr(0x8100 + 100)));
		block = mem.getBlock(addr(0x8100 + 100));

		cu = listing.getCodeUnitContaining(block.getEnd());
		assertEquals(expectedNewMin, cu.getMinAddress());
		assertNotNull(cu.getComment(CommentType.EOL));

		assertEquals(12, cu.getIntProperty("Numbers"));
		c = (SaveableColor) cu.getObjectProperty("FavoriteColor");
		assertNotNull(c);

	}

	@Test
	public void testCreateData() throws Exception {
		listing.createData(addr(0x1740), DefaultDataType.dataType, 1);
		assertNotNull(listing.getDataAt(addr(0x1740)));

		Structure struct = new StructureDataType("struct_1", 100);
		listing.createData(addr(0x1741), struct, 100);
		Data d = listing.getDataAt(addr(0x1741));
		assertNotNull(d);
		assertTrue(d.getDataType() instanceof Structure);
	}

	@Test
	public void testCompositeDataComments() throws Exception {

		CodeUnit cu = listing.getCodeUnitAt(addr(0x1741));
		cu.setComment(CommentType.EOL, "eol comment");
		cu.setComment(CommentType.PLATE, "plate comment");
		cu.setComment(CommentType.POST, "post comment");
		cu.setComment(CommentType.PRE, "pre comment");

		Structure struct = new StructureDataType("struct_1", 0);
		struct.add(DWordDataType.dataType);
		struct.add(DWordDataType.dataType);

		Data structData = listing.createData(addr(0x1741), struct, struct.getLength());
		assertEquals("eol comment", structData.getComment(CommentType.EOL));
		assertEquals("plate comment", structData.getComment(CommentType.PLATE));
		assertEquals("post comment", structData.getComment(CommentType.POST));
		assertEquals("pre comment", structData.getComment(CommentType.PRE));

		Data firstComp = structData.getComponent(0);
		assertEquals("eol comment", firstComp.getComment(CommentType.EOL));
		assertEquals("plate comment", firstComp.getComment(CommentType.PLATE));
		assertEquals("post comment", firstComp.getComment(CommentType.POST));
		assertEquals("pre comment", firstComp.getComment(CommentType.PRE));

		structData.setComment(CommentType.EOL, "EOL");
		assertEquals("EOL", firstComp.getComment(CommentType.EOL));

		firstComp.setComment(CommentType.POST, "POST");
		assertEquals("POST", structData.getComment(CommentType.POST));
	}

	@Test
	public void testCreatePointerDataType() throws Exception {

		Memory memory = program.getMemory();
		memory.setBytes(addr(0x2000), new byte[] { (byte) 0xd7, (byte) 05 });
		Pointer p = new PointerDataType();
		listing.createData(addr(0x2000), p, addr(0x2000).getPointerSize());
		Data data = listing.getDataAt(addr(0x2000));

		assertNotNull(data);
		Object obj = data.getValue();
		assertNotNull(obj);
		assertTrue(obj instanceof Address);
		assertEquals(addr(0xd7050000), obj);
	}

	@Test
	public void testCreateArrayPointersWithSomeNullsDoesntBail() throws Exception {
		Memory memory = program.getMemory();
		memory.setBytes(addr(0x2000), bytes(0, 0, 1, 1));
		Pointer p = new Pointer16DataType();
		assertEquals(2, p.getLength());
		Array pArray = new ArrayDataType(p, 2, 2);
		listing.createData(addr(0x2000), pArray, 4);
		Data data = listing.getDataAt(addr(0x2000));
		assertEquals(2, data.getNumComponents());
		assertEquals(addr(0x0000), data.getComponent(0).getValue());
		assertEquals(addr(0x0101), data.getComponent(1).getValue());
		Reference[] referencesFrom = data.getComponent(0).getReferencesFrom();
		assertEquals(0, referencesFrom.length);
		referencesFrom = data.getComponent(1).getReferencesFrom();
		assertEquals(1, referencesFrom.length);
		assertEquals(addr(0x0101), referencesFrom[0].getToAddress());
	}

	@Test
	public void testGetDataAt() throws Exception {
		listing.createData(addr(0x1740), DefaultDataType.dataType, 1);
		assertNotNull(listing.getDataAt(addr(0x1740)));

		Structure struct = new StructureDataType("struct_1", 0x100);
		listing.createData(addr(0x1741), struct, 0);

		Data d = listing.getDataAt(addr(0x1800));
		assertNull(d);

		d = listing.getDataContaining(addr(0x1800));
		assertNotNull(d);

		assertTrue(d.getDataType() instanceof Structure);

		assertNull(listing.getDefinedDataAt(addr(0x1700)));

		d = listing.getDataContaining(addr(0x1700));
		assertNotNull(d);
		assertFalse(d.isDefined());
	}

	@Test
	public void testGetCodeUnitContaining() throws Exception {
		parseStatic(addr(0x1100), addr(0x1500));

		CodeUnit cu = listing.getCodeUnitContaining(addr(0x1471));
		assertNotNull(cu);
		assertEquals(addr(0x1470), cu.getMinAddress());
	}

	@Test
	public void testGetDataContaining() throws Exception {
		mem.createInitializedBlock("test", addr(0x0), 100, (byte) 0, TaskMonitor.DUMMY, false);

		StringDataType s = new StringDataType();
		listing.createData(addr(0x0), s, 10);

		Data d = listing.getDefinedDataContaining(addr(0x5));
		assertNotNull(d);
		assertEquals(addr(0x0), d.getMinAddress());
		assertEquals(addr(0x9), d.getMaxAddress());

		d = listing.getDataContaining(addr(0x5));
		assertNotNull(d);
		assertEquals(addr(0x0), d.getMinAddress());
		assertEquals(addr(0x9), d.getMaxAddress());
	}

	@Test
	public void testGetDataAfter() throws Exception {

		Structure struct = new StructureDataType("struct_1", 100);
		listing.createData(addr(0x1741), struct, 100);

		Data d = listing.getDataAfter(addr(0x1745));
		assertNotNull(d);

		d = listing.getDataAfter(addr(0x1740));
		assertTrue(d.getDataType().isEquivalent(struct));
	}

	@Test
	public void testGetDataAfterAtEnd() throws Exception {
		WordDataType dt = new WordDataType();
		Address maxAddr = program.getMaxAddress();
		listing.createData(maxAddr.subtract(1), dt);
		Data d = listing.getDataAt(maxAddr.subtract(1));
		assertNotNull(d);
		d = listing.getDataAfter(maxAddr);
		assertNull(d);
	}

	@Test
	public void testGetDataBefore() throws Exception {
		mem.createInitializedBlock("test", addr(0x0), 200, (byte) 0, TaskMonitor.DUMMY, false);

		StringDataType s = new StringDataType();
		listing.createData(addr(0x0), s, 10);

		Structure struct = new StructureDataType("struct_1", 100);
		listing.createData(addr(0x50), struct, 100);
		Data d = listing.getDataBefore(addr(0x50));
		assertNotNull(d);
		assertTrue(d.getDataType().isEquivalent(DefaultDataType.dataType));

		d = listing.getDefinedDataBefore(addr(0x49));
		assertNotNull(d);

		assertEquals(addr(0x0), d.getMinAddress());
		assertEquals(addr(0x9), d.getMaxAddress());

	}

	@Test
	public void testGetDataBefore2() throws Exception {
		mem.createInitializedBlock("test", addr(0x0), 200, (byte) 0, TaskMonitor.DUMMY, false);

		StringDataType s = new StringDataType();
		listing.createData(addr(0x0), s, 0x10);

		parseStatic(addr(0x1100), addr(0x1500));

		// clear 1489 (0x05d1) to 1495 (0x5d7)
		listing.clearCodeUnits(addr(0x1489), addr(0x1495), false);

		listing.createData(addr(0x1489), new StringDataType(), 3);

		Data d = listing.getDefinedDataBefore(addr(0x1492));
		assertNotNull(d);

		assertTrue(d.getDataType() instanceof StringDataType);

		d = listing.getDataBefore(addr(0x10));
		assertEquals(addr(0x0), d.getMinAddress());
		assertEquals(addr(0xf), d.getMaxAddress());

	}

	@Test
	public void testIsUndefined() throws Exception {

		builder.addBytesBranch(0x1000, 0x1010);
		builder.addBytesReturn(0x1002);
		parseStatic(addr(0x1000), addr(0x1003));

		listing.createData(addr(0x1006), WordDataType.dataType);

		mem.createUninitializedBlock("test", addr(0x100), 0x500, false);

		assertTrue(listing.isUndefined(addr(0x200), addr(0x300)));

		parseStatic(addr(0x1100), addr(0x1500));
		assertTrue(!listing.isUndefined(addr(0x300), addr(0x1500)));

		assertTrue(!listing.isUndefined(addr(0x1200), addr(0x1500)));
	}

	@Test
	public void testGetUndefinedRanges() throws Exception {

		parseStatic(addr(0x1100), addr(0x1500));
		listing.createData(addr(0x1080), new StringDataType(), 0x20);

		AddressSet set = new AddressSet(addr(0x0), addr(0x11000));
		AddressSetView undefinedSet = listing.getUndefinedRanges(set, false, null);
		assertNotNull(undefinedSet);
		assertEquals(3, undefinedSet.getNumAddressRanges());

		Iterator<AddressRange> it = undefinedSet.iterator();
		AddressRange range = it.next();
		assertEquals(addr(0x1000), range.getMinAddress());
		assertEquals(addr(0x107f), range.getMaxAddress());

		range = it.next();
		assertEquals(addr(0x10a0), range.getMinAddress());
		assertEquals(addr(0x10ff), range.getMaxAddress());

		range = it.next();
		assertEquals(addr(0x1502), range.getMinAddress());
		assertEquals(addr(0x2fff), range.getMaxAddress());
	}

	@Test
	public void testGetUndefinedDataAt() throws Exception {
		parseStatic(addr(0x1100), addr(0x1500));
		Data d = listing.getUndefinedDataAt(addr(0x1099));
		assertNotNull(d);

		listing.createData(addr(0x1000), new StringDataType(), 0x20);
		d = listing.getUndefinedDataAt(addr(0x1010));
		assertNull(d);

		d = listing.getUndefinedDataAt(addr(0x0fff));
		assertNull(d);

		d = listing.getUndefinedDataAt(addr(0x1021));
		assertNotNull(d);
	}

	@Test
	public void testGetUndefinedDataAfter() throws Exception {
		mem.createInitializedBlock("bk1", addr(0x0), 0x200, (byte) 0, TaskMonitor.DUMMY, false);
		parseStatic(addr(0x1100), addr(0x1500));
		Instruction inst = listing.getInstructionContaining(addr(0x1500));

		Data data = listing.getUndefinedDataAfter(addr(0x100), TaskMonitor.DUMMY);
		assertNotNull(data);
		assertEquals(addr(0x101), data.getMinAddress());

		data = listing.getUndefinedDataAfter(addr(0x1499), TaskMonitor.DUMMY);
		assertNotNull(data);
		Address expectedAddr = inst.getMaxAddress().addNoWrap(1);
		assertEquals(expectedAddr, data.getMinAddress());

		data = listing.getUndefinedDataAfter(expectedAddr, TaskMonitor.DUMMY);
		assertNotNull(data);
		assertEquals(expectedAddr.addNoWrap(1), data.getMinAddress());

		parseStatic(addr(0x1700), addr(0x1705));
		inst = listing.getInstructionContaining(addr(0x1705));
		data = listing.getUndefinedDataAfter(addr(0x16ff), TaskMonitor.DUMMY);
		expectedAddr = inst.getMaxAddress().next();
		assertEquals(expectedAddr, data.getMinAddress());

		listing.clearCodeUnits(addr(0x1390), addr(0x1400), false);
		data = listing.getUndefinedDataAfter(addr(0x1300), TaskMonitor.DUMMY);
		assertNotNull(data);
		assertEquals(addr(0x1390), data.getMinAddress());
	}

	@Test
	public void testGetFirstUndefinedData() throws Exception {
		mem.createInitializedBlock("bk1", addr(0x0), 0x200, (byte) 0, TaskMonitor.DUMMY, false);
		parseStatic(addr(0x1100), addr(0x1500));
		Instruction inst = listing.getInstructionContaining(addr(0x1500));

		Data data = listing.getFirstUndefinedData(new AddressSet(addr(0x101), addr(0x500)),
			TaskMonitor.DUMMY);
		assertNotNull(data);
		assertEquals(addr(0x101), data.getMinAddress());

		data = listing.getFirstUndefinedData(new AddressSet(addr(0x1500), addr(0x2000)),
			TaskMonitor.DUMMY);
		assertNotNull(data);
		Address expectedAddr = inst.getMaxAddress().addNoWrap(1);
		assertEquals(expectedAddr, data.getMinAddress());

		data = listing.getFirstUndefinedData(
			new AddressSet(expectedAddr.add(1), expectedAddr.add(500)), TaskMonitor.DUMMY);
		assertNotNull(data);
		assertEquals(expectedAddr.addNoWrap(1), data.getMinAddress());

		parseStatic(addr(0x1700), addr(0x1705));
		inst = listing.getInstructionContaining(addr(0x1705));
		data = listing.getFirstUndefinedData(new AddressSet(addr(0x1700), addr(0x5000)),
			TaskMonitor.DUMMY);
		expectedAddr = inst.getMaxAddress().addNoWrap(1);
		assertEquals(expectedAddr, data.getMinAddress());

		listing.clearCodeUnits(addr(0x1390), addr(0x1400), false);
		data = listing.getFirstUndefinedData(new AddressSet(addr(0x1300), addr(0x5000)),
			TaskMonitor.DUMMY);
		assertNotNull(data);
		assertEquals(addr(0x1390), data.getMinAddress());
	}

	@Test
	public void testGetUndefinedDataBefore() throws Exception {
		parseStatic(addr(0x1100), addr(0x1500));

		Data data = listing.getUndefinedDataBefore(addr(0x1400), TaskMonitor.DUMMY);
		assertNotNull(data);
		assertEquals(addr(0x10ff), data.getMinAddress());

		listing.clearCodeUnits(addr(0x1495), addr(0x1500), false);
		data = listing.getUndefinedDataBefore(addr(0x1600), TaskMonitor.DUMMY);
		assertNotNull(data);
		assertEquals(addr(0x15ff), data.getMinAddress());
	}

	@Test
	public void testClearProperties() throws Exception {
		mem.createInitializedBlock("bk1", addr(0x0), 0x200, (byte) 0, TaskMonitor.DUMMY, false);
		// addresses 10-19
		for (int i = 0; i < 20; i++) {
			CodeUnit cu = listing.getCodeUnitAt(addr(i + 10));
			cu.setProperty("Numbers", i);
			assertTrue(cu.getIntProperty("Numbers") >= 0);
		}

		for (int i = 50; i < 100; i++) {
			CodeUnit cu = listing.getCodeUnitAt(addr(i));
			cu.setProperty("Name", "codeUnit_" + i);
			assertNotNull(cu.getStringProperty("Name"));
		}
		listing.clearProperties(addr(0x0), addr(0x15), TaskMonitor.DUMMY);
		CodeUnit cu = listing.getCodeUnitAt(addr(0x10));
		try {
			cu.getIntProperty("Numbers");
			Assert.fail("Should not have gotten property!");
		}
		catch (NoValueException e) {
			// expected
		}

		cu = listing.getCodeUnitAt(addr(0x18));
		cu.getIntProperty("Numbers");

		listing.clearProperties(addr(0x16), addr(0x200), TaskMonitor.DUMMY);
		cu = listing.getCodeUnitAt(addr(0x16));
		try {
			cu.getIntProperty("Numbers");
			Assert.fail("Should not have gotten property!");
		}
		catch (NoValueException e) {
			// expected
		}

		cu = listing.getCodeUnitAt(addr(0x55));
		assertNull(cu.getStringProperty("Name"));
	}

	@Test
	public void testClearAll() throws Exception {

		parseStatic(addr(0x1000), addr(0x1100));
		parseStatic(addr(0x1500), addr(0x1600));

		assertNotNull(listing.getInstructionAt(addr(0x1500)));
		listing.clearAll(false, TaskMonitor.DUMMY);

		assertNull(listing.getInstructionAt(addr(0x1500)));
		assertEquals(0, listing.getNumInstructions());
	}

	@Test
	public void testGetCommentHistory() throws Exception {

		// TODO: The CodeManager does some strange things to process history
		// records which results in only a single returned CommentHistory for
		// a given timestamp.  It is unclear why this is done and this test
		// does not appear to exercise/verify that functionality.  While
		// reworking this test the timestamp resolution was changed from 1-sec
		// to 1-msec to avoid testing delays.

		CodeUnit cu = listing.getCodeUnitAt(addr(0x1000));
		cu.setComment(CommentType.EOL, "This is comment 1");

		Thread.sleep(1);// force a new date to get used
		cu.setComment(CommentType.EOL, "This is a changed comment 2");

		Thread.sleep(1);// force a new date to get used
		cu.setComment(CommentType.EOL, "This is a changed comment 3");

		CodeManager cm = ((ProgramDB) program).getCodeManager();
		CommentHistory[] history = cm.getCommentHistory(addr(0x1000), CommentType.EOL);
		assertEquals(3, history.length);
		assertEquals("This is a changed comment 3", history[0].getComments());
		assertEquals("This is a changed comment 2", history[1].getComments());
		assertEquals("This is comment 1", history[2].getComments());
	}

	@Test
	public void testBasicFlowOverrideRedisassembly() throws Exception {
		builder.addBytesBranch(0x2000, 0x2010);
		builder.addBytesReturn(0x2002);
		parseStatic(addr(0x2000), addr(0x2003));

		ProgramDB pdb = (ProgramDB) program;
		Lock lock = pdb.getLock();

		try (Closeable c = lock.write()) {

			Instruction instructionAt = pdb.getListing().getInstructionAt(addr(0x2000));
			assertEquals(FlowOverride.NONE, instructionAt.getFlowOverride());
			instructionAt.setFlowOverride(FlowOverride.CALL);

			instructionAt = pdb.getListing().getInstructionAt(addr(0x2000));
			assertEquals(FlowOverride.CALL, instructionAt.getFlowOverride());

			pdb.getCodeManager().reDisassembleAllInstructions(TaskMonitor.DUMMY);

			instructionAt = pdb.getListing().getInstructionAt(addr(0x2000));
			assertEquals(FlowOverride.CALL, instructionAt.getFlowOverride());
		}
	}

	@Test
	public void testNoFlowRedisassembly() throws Exception {
		builder.addBytesCall(0x2000, 0x2010);
		parseStatic(addr(0x2000), addr(0x2001));

		ProgramDB pdb = (ProgramDB) program;
		Lock lock = pdb.getLock();

		try (Closeable c = lock.write()) {
			Instruction instructionAt = pdb.getListing().getInstructionAt(addr(0x2000));
			assertEquals(FlowOverride.NONE, instructionAt.getFlowOverride());

			pdb.getCodeManager().reDisassembleAllInstructions(TaskMonitor.DUMMY);

			instructionAt = pdb.getListing().getInstructionAt(addr(0x2002));
			assertEquals(null, instructionAt);
		}
	}

	private Address addr(long l) {
		return space.getAddress(l);
	}

	private void parseStatic(Address startAddr, Address endAddr) throws Exception {

		Address addr;

		for (addr = startAddr; addr.compareTo(endAddr) <= 0;) {
			parseOne(addr);
			CodeUnit unit = listing.getCodeUnitAt(addr);
			addr = addr.add(unit.getLength());
		}
	}

	private void parseOne(Address atAddr) throws Exception {

		MemBuffer buf = new DumbMemBufferImpl(mem, atAddr);
		ProcessorContext context = new ProgramProcessorContext(program.getProgramContext(), atAddr);
		InstructionPrototype proto = program.getLanguage().parse(buf, context, false);
		listing.createInstruction(atAddr, proto, buf, context, 0);

	}
}

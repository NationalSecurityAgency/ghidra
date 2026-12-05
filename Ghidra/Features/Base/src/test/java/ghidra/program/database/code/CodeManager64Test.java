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

import org.junit.*;

import generic.test.AbstractGenericTest;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.model.address.*;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.symbol.*;
import ghidra.program.model.util.CodeUnitInsertionException;
import ghidra.util.task.TaskMonitor;

/**
 * Test the code manager portion of listing.
 *
 *
 */
public class CodeManager64Test extends AbstractGenericTest {

	private Listing listing;
	private AddressSpace space;
	private Program program;
	private Memory mem;
	private int transactionID;

	/**
	 * Constructor for CodeManagerTest.
	 * @param arg0
	 */
	public CodeManager64Test() {
		super();
	}

	@Before
	public void setUp() throws Exception {

		ProgramBuilder builder = new ProgramBuilder("Test", ProgramBuilder._TOY64_LE, this);
		builder.createMemory("B1", "1000", 0x2000);

		program = builder.getProgram();

		space = program.getAddressFactory().getDefaultAddressSpace();
		listing = program.getListing();
		mem = program.getMemory();
		transactionID = program.startTransaction("Test");

		for (int i = 0; i < 40; i++) {
			mem.setInt(addr(0x2000 + i), i);
		}
	}

	@After
	public void tearDown() throws Exception {
		program.endTransaction(transactionID, true);
		program.release(this);
	}

	@Test
	public void testCreateArrayPointers64() throws Exception {
		Memory memory = program.getMemory();
		memory.setBytes(addr(0x2000),
			bytes(1, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0, 3, 0, 0, 0, 1, 0, 0, 0));
		Pointer p = new Pointer64DataType();
		assertEquals(8, p.getLength());
		Array pArray = new ArrayDataType(p, 3, 24);
		listing.createData(addr(0x2000), pArray, 24);
		Data data = listing.getDataAt(addr(0x2000));

		assertEquals(3, data.getNumComponents());
		assertEquals(addr(0x0000000100000001L), data.getComponent(0).getValue());
		assertEquals(addr(0x0000000100000002L), data.getComponent(1).getValue());
		assertEquals(addr(0x0000000100000003L), data.getComponent(2).getValue());

		Reference[] referencesFrom = data.getComponent(0).getReferencesFrom();
		assertEquals(1, referencesFrom.length);
		assertEquals(addr(0x0000000100000001L), referencesFrom[0].getToAddress());

		referencesFrom = data.getComponent(1).getReferencesFrom();
		assertEquals(1, referencesFrom.length);
		assertEquals(addr(0x0000000100000002L), referencesFrom[0].getToAddress());

		// limit of 2 new 32 bit segments can be created from array of pointers
		referencesFrom = data.getComponent(2).getReferencesFrom();
		assertEquals(1, referencesFrom.length);
		assertEquals(addr(0x0000000100000003L), referencesFrom[0].getToAddress());

	}

	@Test
	public void testCreateArrayPointers64WithMoreThanAllowed32Segments() throws Exception {
		Memory memory = program.getMemory();
		memory.setBytes(addr(0x2000),
			bytes(1, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 3, 0, 0, 0));
		Pointer p = new Pointer64DataType();
		assertEquals(8, p.getLength());
		Array pArray = new ArrayDataType(p, 3, 24);
		listing.createData(addr(0x2000), pArray, 24);
		Data data = listing.getDataAt(addr(0x2000));
		assertEquals(3, data.getNumComponents());
		assertEquals(addr(0x0000000100000001L), data.getComponent(0).getValue());
		assertEquals(addr(0x0000000200000002L), data.getComponent(1).getValue());
		assertEquals(addr(0x0000000300000003L), data.getComponent(2).getValue());

		Reference[] referencesFrom = data.getComponent(0).getReferencesFrom();
		assertEquals(1, referencesFrom.length);
		assertEquals(addr(0x0000000100000001L), referencesFrom[0].getToAddress());

		referencesFrom = data.getComponent(1).getReferencesFrom();
		assertEquals(1, referencesFrom.length);
		assertEquals(addr(0x0000000200000002L), referencesFrom[0].getToAddress());

		// limit of 2 new 32 bit segments can be created from array of pointers
		referencesFrom = data.getComponent(2).getReferencesFrom();
		assertEquals(0, referencesFrom.length);

	}

	@Test
	public void testDataLengthLimitedByFollowingCodeUnit() throws Exception {
		addReferencesToOtherSegments();

		Structure s1 = createStructure(0x1100, 4);
		listing.createData(addr(0x1104), DWordDataType.dataType);

		Structure s2 = createStructure(0x1200, 4);
		disassemble(0x1206);

		Structure s3 = createStructure(0x1300, 4);
		listing.createData(addr(0x130f), ByteDataType.dataType);

		Structure s4 = createStructure(0x1400, 4);
		listing.createData(addr(0x1410), ByteDataType.dataType);

		s1.growStructure(12);
		s2.growStructure(12);
		s3.growStructure(12);
		s4.growStructure(12);

		assertEquals(4, listing.getDataAt(addr(0x1100)).getLength());
		assertEquals(4, listing.getDataAt(addr(0x1104)).getLength());
		assertEquals(6, listing.getDataAt(addr(0x1200)).getLength());
		assertEquals(15, listing.getDataAt(addr(0x1300)).getLength());
		assertEquals(16, listing.getDataAt(addr(0x1400)).getLength());
	}

	@Test
	public void testDataLengthLimitedByBlockEnd() throws Exception {
		addReferencesToOtherSegments();
		// B1 is 0x1000-0x2fff; B2 follows it directly, B3 does not follow B2
		mem.createInitializedBlock("B2", addr(0x3000), 0x100, (byte) 0, TaskMonitor.DUMMY,
			false);
		mem.createInitializedBlock("B3", addr(0x5000), 0x100, (byte) 0, TaskMonitor.DUMMY,
			false);

		Structure s1 = createStructure(0x2ff8, 4);
		listing.createData(addr(0x2ffd), ByteDataType.dataType);

		Structure s2 = createStructure(0x2fff, 1);
		listing.createData(addr(0x3000), ByteDataType.dataType);

		Structure s3 = createStructure(0x30ff, 1);
		listing.createData(addr(0x5000), ByteDataType.dataType);

		Structure s4 = createStructure(0x50f8, 4);

		s1.growStructure(12);
		s2.growStructure(7);
		s3.growStructure(7);
		s4.growStructure(12);

		assertEquals(5, listing.getDataAt(addr(0x2ff8)).getLength());
		assertEquals(1, listing.getDataAt(addr(0x2fff)).getLength());
		assertEquals(1, listing.getDataAt(addr(0x30ff)).getLength());
		assertEquals(8, listing.getDataAt(addr(0x50f8)).getLength());
	}

	@Test
	public void testDataLengthAcross4GBoundary() throws Exception {
		addReferencesToOtherSegments();
		mem.createInitializedBlock("B2", addr(0xffffff00L), 0x200, (byte) 0, TaskMonitor.DUMMY,
			false);

		Structure s1 = createStructure(0xfffffffcL, 4);
		listing.createData(addr(0x100000004L), DWordDataType.dataType);

		Structure s2 = createStructure(0xffffffe0L, 4);
		disassemble(0xffffffeaL);

		s1.growStructure(12);
		s2.growStructure(12);

		assertEquals(8, listing.getDataAt(addr(0xfffffffcL)).getLength());
		assertEquals(10, listing.getDataAt(addr(0xffffffe0L)).getLength());
	}

	@Test
	public void testLengthOverrideConflictWithFollowingCodeUnit() throws Exception {
		addReferencesToOtherSegments();

		Instruction instr = disassemble(0x1600);
		assertEquals(2, instr.getLength());
		instr.setLengthOverride(1);
		listing.createData(addr(0x1601), ByteDataType.dataType);
		try {
			instr.setLengthOverride(0);
			fail("Expected CodeUnitInsertionException");
		}
		catch (CodeUnitInsertionException e) {
			// expected: the byte at 0x1601 is in the way
		}
		assertEquals(1, listing.getInstructionAt(addr(0x1600)).getLength());

		instr = disassemble(0x1610);
		instr.setLengthOverride(1);
		listing.createData(addr(0x1612), ByteDataType.dataType);
		instr.setLengthOverride(0);
		assertEquals(2, listing.getInstructionAt(addr(0x1610)).getLength());
	}

	/**
	 * Adds references to addresses in many distinct 4 GB segments above memory.  Each one adds
	 * an address-map key range, so a code unit lookup after the last instruction or data has
	 * many empty key ranges to skip.
	 */
	private void addReferencesToOtherSegments() {
		ReferenceManager refMgr = program.getReferenceManager();
		for (long k = 0; k < 100; k++) {
			refMgr.addMemoryReference(addr(0x1000), addr(0x10000000000L + (k << 32)),
				RefType.DATA, SourceType.USER_DEFINED, -1);
		}
	}

	private Structure createStructure(long offset, int length) throws Exception {
		Data data = listing.createData(addr(offset),
			new StructureDataType("struct_" + Long.toHexString(offset), length));
		return (Structure) data.getDataType();
	}

	private Instruction disassemble(long offset) {
		Address a = addr(offset);
		DisassembleCommand cmd = new DisassembleCommand(a, new AddressSet(a), false);
		assertTrue(cmd.applyTo(program));
		Instruction instr = listing.getInstructionAt(a);
		assertNotNull(instr);
		return instr;
	}

	private Address addr(long l) {
		return space.getAddress(l);
	}

//	private void addBlocks() throws Exception {
//		File ramblockoneFile = findTestDataFile("ramblockone");
//		File ramblocktwoFile = findTestDataFile("ramblocktwo");
//		File ramblockthreeFile = findTestDataFile("ramblockthree");
//
//		FileInputStream fis1 = new FileInputStream(ramblockoneFile);
//		FileInputStream fis2 = new FileInputStream(ramblocktwoFile);
//		FileInputStream fis3 = new FileInputStream(ramblockthreeFile);
//
//		byte[] bytesOne = new byte[(int) ramblockoneFile.length()];
//		byte[] bytesTwo = new byte[(int) ramblocktwoFile.length()];
//		byte[] bytesThree = new byte[(int) ramblockthreeFile.length()];
//
//		DataInputStream dis = new DataInputStream(fis1);
//		boolean done = false;
//		int i = 0;
//
//		while (!done) {
//			try {
//				bytesOne[i] = dis.readByte();
//				i++;
//			}
//			catch (EOFException e) {
//				done = true;
//			}
//		}
//		fis1.close();
//
//		done = false;
//		dis = new DataInputStream(fis2);
//		i = 0;
//
//		while (!done) {
//			try {
//				bytesTwo[i] = dis.readByte();
//				i++;
//			}
//			catch (EOFException e) {
//				done = true;
//			}
//		}
//		fis2.close();
//
//		done = false;
//		dis = new DataInputStream(fis3);
//		i = 0;
//
//		while (!done) {
//			try {
//				bytesThree[i] = dis.readByte();
//				i++;
//			}
//			catch (EOFException e) {
//				done = true;
//			}
//		}
//		fis3.close();
//		TaskMonitor m = TaskMonitor.DUMMY;
//		mem.createInitializedBlock("B1", addr(1000), new ByteArrayInputStream(bytesOne),
//			bytesOne.length, m, false);
//		mem.createInitializedBlock("B2", addr(10000), new ByteArrayInputStream(bytesTwo),
//			bytesTwo.length, m, false);
//		mem.createInitializedBlock("B3", addr(0x21000), new ByteArrayInputStream(bytesThree),
//			bytesThree.length, m, false);
//	}

}

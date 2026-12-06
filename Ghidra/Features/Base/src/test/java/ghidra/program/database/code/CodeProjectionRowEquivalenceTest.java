/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package ghidra.program.database.code;

import static org.junit.Assert.*;

import java.util.ArrayList;
import java.util.List;

import org.junit.*;

import db.NativeCodeView;
import generic.test.AbstractGenericTest;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.*;
import ghidra.program.model.data.WordDataType;
import ghidra.program.model.lang.InstructionPrototype;
import ghidra.program.model.lang.ProcessorContext;
import ghidra.program.model.lang.ProgramProcessorContext;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.DumbMemBufferImpl;
import ghidra.program.model.mem.MemBuffer;
import ghidra.test.ToyProgramBuilder;

/**
 * LS-2 code-M1 Task 8 differential test: instruction and data point reads,
 * boundary reads and both iterator directions are compared row by row against
 * the Java path. The projected adapter uses a private object cache so it cannot
 * accidentally return the same objects as the Java path.
 */
public class CodeProjectionRowEquivalenceTest extends AbstractGenericTest {

	private static final String REQUIRE_NATIVE_PROP = "ghidra.db.nativeCode.requireNative";

	private ToyProgramBuilder builder;
	private ProgramDB program;
	private Listing listing;
	private CodeManager codeMgr;
	private NativeCodeAdapter adapter;
	private AddressSpace space;
	private int tx;

	@Before
	public void setUp() throws Exception {
		Assume.assumeTrue("ghidra.db.nativeCode.enabled is off",
			NativeCodeView.isRequested());
		Assume.assumeNotNull(NativeCodeView.get());

		builder = new ToyProgramBuilder("CodeProjection", true, this);
		builder.createMemory("B1", "1000", 0x1000);
		builder.addBytesReturn(0x1000);
		builder.addBytesReturn(0x1002);
		builder.addBytesBranch(0x1004, 0x1008);
		builder.addBytesReturn(0x1008);
		builder.addBytesReturn(0x1010);
		program = (ProgramDB) builder.getProgram();
		space = program.getAddressFactory().getDefaultAddressSpace();
		listing = program.getListing();

		tx = program.startTransaction("CodeProjection");

		parseStatic(addr(0x1000), addr(0x1011));
		program.getMemory().setBytes(addr(0x1020), new byte[] { 1, 2, 3, 4 });
		listing.createData(addr(0x1020), new WordDataType());
		listing.createData(addr(0x1030), new WordDataType());
		listing.setComment(addr(0x1000), CommentType.EOL, "eol comment");

		codeMgr = program.getCodeManager();
		adapter = codeMgr.createNativeCodeAdapterForTest();
		if (adapter == null) {
			if (Boolean.getBoolean(REQUIRE_NATIVE_PROP)) {
				fail("native code adapter unavailable while " + REQUIRE_NATIVE_PROP + " is set");
			}
			Assume.assumeTrue("native code adapter unavailable", false);
		}
	}

	@After
	public void tearDown() {
		if (program != null) {
			program.endTransaction(tx, false);
		}
		if (builder != null) {
			builder.dispose();
		}
	}

	@Test
	public void instructionPointReadsMatchJavaRows() throws Exception {
		List<Instruction> javaRows = instructions(
			listing.getInstructions(addr(0x1000), true));
		assertFalse(javaRows.isEmpty());
		for (Instruction expected : javaRows) {
			long key = codeMgr.getAddressMap().getKey(expected.getMinAddress(), false);
			InstructionDB actual = adapter.getInstructionAt(key);
			assertNotNull("missing projected instruction at " + expected.getMinAddress(), actual);
			assertEquals(expected.getMinAddress(), actual.getMinAddress());
			assertSame("prototype identity (proto id)",
				expected.getPrototype(), actual.getPrototype());
			assertEquals(expected.getLength(), actual.getLength());
			assertEquals(expected.getMnemonicString(), actual.getMnemonicString());
			assertEquals(expected.getFlowOverride(), actual.getFlowOverride());
		}
		assertTrue("point reads must cross the native boundary",
			adapter.nativePointReads() > 0);
	}

	@Test
	public void instructionBoundariesMatchJava() throws Exception {
		for (long offset = 0x0ff0; offset <= 0x1040; offset += 2) {
			Address probe = addr(offset);
			assertEquals("instruction before " + probe,
				key(codeMgr.getInstructionBefore(probe)),
				key(adapter.getInstructionBefore(probe)));
			assertEquals("instruction after " + probe,
				key(codeMgr.getInstructionAfter(probe)),
				key(adapter.getInstructionAfter(probe)));
		}
	}

	@Test
	public void instructionIterationOrderMatchesJava() throws Exception {
		compareInstructions(codeMgr.getInstructions(addr(0x1002), true),
			adapter.iterateInstructions(addr(0x1002), true));
		compareInstructions(codeMgr.getInstructions(addr(0x1008), false),
			adapter.iterateInstructions(addr(0x1008), false));

		AddressSetView set = new AddressSet(addr(0x1002), addr(0x1010));
		compareInstructions(codeMgr.getInstructions(set, true),
			adapter.iterateInstructions(set, true));
		compareInstructions(codeMgr.getInstructions(set, false),
			adapter.iterateInstructions(set, false));

		assertTrue("iteration must use projection cursors",
			adapter.nativeIterationBatches() > 0);
		assertTrue("iteration must return projected rows",
			adapter.nativeIterationRows() > 0);
	}

	@Test
	public void dataPointBoundaryAndIterationMatchJava() throws Exception {
		for (Data expected : data(listing.getDefinedData(addr(0x1000), true))) {
			long key = codeMgr.getAddressMap().getKey(expected.getMinAddress(), false);
			DataDB actual = adapter.getDataAt(key);
			assertNotNull("missing projected data at " + expected.getMinAddress(), actual);
			assertEquals(expected.getMinAddress(), actual.getMinAddress());
			assertEquals(expected.getDataType(), actual.getDataType());
			assertEquals(expected.getLength(), actual.getLength());
		}

		for (long offset = 0x1010; offset <= 0x1040; offset += 2) {
			Address probe = addr(offset);
			assertEquals("data before " + probe,
				key(codeMgr.getDefinedDataBefore(probe)),
				key(adapter.getDataBefore(probe)));
			assertEquals("data after " + probe,
				key(codeMgr.getDefinedDataAfter(probe)),
				key(adapter.getDataAfter(probe)));
		}

		compareData(codeMgr.getDefinedData(addr(0x1000), true),
			adapter.iterateData(addr(0x1000), true));
		AddressSetView set = new AddressSet(addr(0x1000), addr(0x1040));
		compareData(codeMgr.getDefinedData(set, true), adapter.iterateData(set, true));
		compareData(codeMgr.getDefinedData(set, false), adapter.iterateData(set, false));
	}

	private static void compareInstructions(InstructionIterator expected,
			InstructionIterator actual) {
		List<Instruction> javaRows = instructions(expected);
		List<Instruction> projected = instructions(actual);
		assertEquals("instruction count", javaRows.size(), projected.size());
		for (int i = 0; i < javaRows.size(); i++) {
			assertEquals("instruction row " + i, javaRows.get(i).getMinAddress(),
				projected.get(i).getMinAddress());
			assertSame("instruction proto row " + i, javaRows.get(i).getPrototype(),
				projected.get(i).getPrototype());
		}
	}

	private static void compareData(DataIterator expected, DataIterator actual) {
		List<Data> javaRows = data(expected);
		List<Data> projected = data(actual);
		assertEquals("data count", javaRows.size(), projected.size());
		for (int i = 0; i < javaRows.size(); i++) {
			assertEquals("data row " + i, javaRows.get(i).getMinAddress(),
				projected.get(i).getMinAddress());
			assertEquals("data type row " + i, javaRows.get(i).getDataType(),
				projected.get(i).getDataType());
		}
	}

	private static List<Instruction> instructions(InstructionIterator it) {
		List<Instruction> rows = new ArrayList<>();
		while (it.hasNext()) {
			rows.add(it.next());
		}
		return rows;
	}

	private static List<Data> data(DataIterator it) {
		List<Data> rows = new ArrayList<>();
		while (it.hasNext()) {
			rows.add(it.next());
		}
		return rows;
	}

	private static String key(Instruction instruction) {
		return instruction == null ? "null" : instruction.getMinAddress().toString();
	}

	private static String key(Data data) {
		return data == null ? "null" : data.getMinAddress().toString();
	}

	private void parseStatic(Address start, Address end) throws Exception {
		Address at = start;
		while (at.compareTo(end) <= 0) {
			parseOne(at);
			CodeUnit unit = listing.getCodeUnitAt(at);
			assertNotNull("no code unit parsed at " + at, unit);
			at = at.add(unit.getLength());
		}
	}

	private void parseOne(Address at) throws Exception {
		MemBuffer buf = new DumbMemBufferImpl(program.getMemory(), at);
		ProcessorContext context = new ProgramProcessorContext(program.getProgramContext(), at);
		InstructionPrototype proto = program.getLanguage().parse(buf, context, false);
		listing.createInstruction(at, proto, buf, context, 0);
	}

	private Address addr(long offset) {
		return space.getAddress(offset);
	}
}

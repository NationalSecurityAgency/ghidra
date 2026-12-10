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

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;

import org.junit.*;

import db.DBRecord;
import db.NativeCodeView;
import db.RecordIterator;
import db.Table;
import generic.test.AbstractGenericTest;
import ghidra.framework.data.OpenMode;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.*;
import ghidra.program.model.data.WordDataType;
import ghidra.program.model.lang.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.DumbMemBufferImpl;
import ghidra.program.model.mem.MemBuffer;
import ghidra.test.ToyProgramBuilder;
import ghidra.util.task.TaskMonitor;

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
		listing.setComment(addr(0x1000), CommentType.PRE, "");
		listing.setComment(addr(0x1000), CommentType.POST, "中文");
		listing.setComment(addr(0x1000), CommentType.PLATE, "plate");
		listing.setComment(addr(0x1002), CommentType.REPEATABLE, "rep");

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
		if (program != null && tx >= 0) {
			program.endTransaction(tx, false);
		}
		if (builder != null) {
			builder.dispose();
		}
	}

	/**
	 * A rollback invalidates every native table handle ({@code DBHandle.reloadTables}
	 * -> {@code Table.resetNativeStorage}). The projection must re-resolve its
	 * handles at that boundary and keep serving native rows; it must neither throw
	 * {@link ghidra.util.exception.ClosedException} nor silently fall back to Java.
	 * The sequence mirrors {@code OptionsDBTest.tearDown}: read instructions,
	 * prototypes and context, roll back, then read again.
	 */
	@Test
	public void nativeProjectionSurvivesTransactionRollback() throws Exception {
		// The fixture was written in setUp's transaction; commit it so those rows
		// exist on the other side of the rollback.
		int fixtureTx = tx;
		tx = -1;
		program.endTransaction(fixtureTx, true);

		Address at = addr(0x1000);
		Instruction before = listing.getInstructionAt(at);
		assertNotNull("fixture instruction", before);
		String mnemonic = before.getMnemonicString();

		// Load prototypes and context through the projection before the boundary.
		codeMgr.invalidateCache(true);
		NativeCodeAdapter production = codeMgr.nativeCodeAdapter();
		assertNotNull("native projection must be active", production);
		long rowsBefore = production.nativeIterationRows();
		assertTrue("prototypes/context must come from the projection", rowsBefore > 0);

		// A dirty transaction makes endTransaction(false) perform a real rollback,
		// which is exactly the sequence OptionsDBTest.tearDown runs.
		int rollbackTx = program.startTransaction("NativeCodeRollback");
		listing.setComment(at, CommentType.EOL, "rollback me");
		tx = -1;
		program.endTransaction(rollbackTx, false);

		Instruction after = listing.getInstructionAt(at);
		assertNotNull("instruction projection must survive the rollback", after);
		assertEquals("instruction row must be preserved", mnemonic, after.getMnemonicString());

		codeMgr.invalidateCache(true);
		assertTrue("native projection must stay active after a rollback",
			codeMgr.isNativeCodeActive());
		assertEquals("a rollback must not cause a whole-feature fallback", 0,
			codeMgr.getFallbackWarnings());
		assertTrue("prototypes/context must be re-read through the projection",
			codeMgr.nativeCodeAdapter().nativeIterationRows() > rowsBefore);

		tx = program.startTransaction("NativeCodeAfterRollback");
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

	@Test
	public void commentColumnsMatchJavaRows() throws Exception {
		Table comments = program.getDBHandle().getTable(CommentsDBAdapter.COMMENTS_TABLE_NAME);
		RecordIterator it = comments.iterator();
		int rows = 0;
		while (it.hasNext()) {
			DBRecord rec = it.next();
			long key = rec.getKey();
			for (CommentType type : CommentType.values()) {
				assertEquals("comment " + key + " " + type, rec.getString(type.ordinal()),
					adapter.getComment(key, type));
			}
			++rows;
		}
		assertTrue("fixture must contain comments", rows > 0);
	}

	@Test
	public void prototypeColumnsMatchJavaRows() throws Exception {
		Table protos = program.getDBHandle().getTable(PrototypeManager.PROTO_TABLE_NAME);
		List<NativeCodeAdapter.ProtoRow> projected = adapter.prototypeRows();
		RecordIterator it = protos.iterator();
		int rows = 0;
		while (it.hasNext()) {
			DBRecord rec = it.next();
			NativeCodeAdapter.ProtoRow row = projected.get(rows);
			assertEquals("prototype key order", rec.getKey(), row.protoId());
			assertArrayEquals("prototype bytes " + rec.getKey(),
				rec.getBinaryData(PrototypeManager.BYTES_COL), row.bytes());
			assertEquals("prototype address " + rec.getKey(),
				rec.getLongValue(PrototypeManager.ADDR_COL), row.addressKey());
			assertEquals("prototype delay " + rec.getKey(),
				rec.getBooleanValue(PrototypeManager.DELAY_COL), row.inDelaySlot());
			++rows;
		}
		assertEquals("prototype count", rows, projected.size());
		assertTrue("fixture must contain prototypes", rows > 0);
	}

	@Test
	public void contextRowsMatchJavaRows() throws Exception {
		Table contexts = program.getDBHandle().getTable(PrototypeManager.CONTEXT_TABLE_NAME);
		// Keys above every real prototype ID exercise null, empty and non-numeric
		// strings without changing how any prototype parses.
		long synthetic = maxPrototypeId() + 1000;
		putContext(contexts, synthetic, "");
		putContext(contexts, synthetic + 1, null);
		putContext(contexts, synthetic + 2, "12345");

		List<NativeCodeAdapter.ContextRow> projected = adapter.contextRows();
		RecordIterator it = contexts.iterator();
		int rows = 0;
		while (it.hasNext()) {
			DBRecord rec = it.next();
			NativeCodeAdapter.ContextRow row = projected.get(rows);
			assertEquals("context key order", rec.getKey(), row.protoId());
			assertTrue("context row found " + rec.getKey(), row.found());
			assertEquals("context value " + rec.getKey(), rec.getString(0), row.value());
			++rows;
		}
		assertEquals("context count", rows, projected.size());
		assertTrue("fixture must contain context rows", rows > 0);
	}

	@Test
	public void nativePrototypeManagerMatchesJavaPrototypes() throws Exception {
		PrototypeManager nativePm = new PrototypeManager(program.getDBHandle(),
			codeMgr.getAddressMap(), OpenMode.UPDATE, TaskMonitor.DUMMY);
		nativePm.setNativeAdapter(adapter);
		nativePm.setProgram(program);
		assertTrue("native prototype stream must be used", adapter.nativeIterationRows() > 0);

		Table protos = program.getDBHandle().getTable(PrototypeManager.PROTO_TABLE_NAME);
		Table contexts = program.getDBHandle().getTable(PrototypeManager.CONTEXT_TABLE_NAME);
		RecordIterator it = protos.iterator();
		int rows = 0;
		while (it.hasNext()) {
			DBRecord rec = it.next();
			int protoId = (int) rec.getKey();
			InstructionPrototype expected = codeMgr.getInstructionPrototype(protoId);
			InstructionPrototype actual = nativePm.getPrototype(protoId);
			assertNotNull("java prototype " + protoId, expected);
			assertNotNull("native prototype " + protoId, actual);
			assertFalse("native prototype must parse " + protoId,
				actual instanceof InvalidPrototype);
			assertEquals("prototype length " + protoId, expected.getLength(), actual.getLength());
			assertEquals("prototype delay " + protoId, expected.isInDelaySlot(),
				actual.isInDelaySlot());
			assertEquals("prototype length row " + protoId,
				rec.getBinaryData(PrototypeManager.BYTES_COL).length,
				nativePm.getOriginalPrototypeLength(protoId));
			++rows;
		}
		assertTrue("fixture must contain prototypes", rows > 0);

		Register base = program.getProgramContext().getBaseContextRegister();
		if (base == null) {
			return;
		}
		it = protos.iterator();
		while (it.hasNext()) {
			int protoId = (int) it.next().getKey();
			InstructionPrototype actual = nativePm.getPrototype(protoId);
			DBRecord ctx = contexts.getRecord(protoId);
			RegisterValue expected = null;
			if (ctx != null) {
				String s = ctx.getString(0);
				BigInteger value = s != null ? new BigInteger(s) : BigInteger.ZERO;
				expected = new RegisterValue(base, value);
			}
			RegisterValue got = nativePm.getOriginalPrototypeContext(actual, base);
			if (expected == null) {
				assertNull("context absent " + protoId, got);
			}
			else {
				assertNotNull("context present " + protoId, got);
				assertEquals("context value " + protoId,
					expected.getUnsignedValueIgnoreMask(), got.getUnsignedValueIgnoreMask());
			}
		}
	}

	private long maxPrototypeId() throws Exception {
		Table protos = program.getDBHandle().getTable(PrototypeManager.PROTO_TABLE_NAME);
		RecordIterator it = protos.iterator();
		long max = 0;
		while (it.hasNext()) {
			max = Math.max(max, it.next().getKey());
		}
		return max;
	}

	private static void putContext(Table table, long key, String value) throws Exception {
		DBRecord rec = PrototypeManager.REGISTER_SCHEMA.createRecord(key);
		rec.setString(0, value);
		table.putRecord(rec);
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

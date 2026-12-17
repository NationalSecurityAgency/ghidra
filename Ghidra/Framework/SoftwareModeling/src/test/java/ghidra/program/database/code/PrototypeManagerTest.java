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

import java.io.IOException;
import java.lang.reflect.Proxy;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;

import org.junit.*;

import db.*;
import generic.test.AbstractGenericTest;
import ghidra.framework.data.OpenMode;
import ghidra.program.database.ProgramDB;
import ghidra.program.database.code.PrototypeManager.ProtoProcessorContext;
import ghidra.program.database.map.AddressMap;
import ghidra.program.model.address.*;
import ghidra.program.model.lang.*;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.mem.ByteMemBufferImpl;
import ghidra.program.util.DefaultLanguageService;
import ghidra.util.task.TaskMonitor;

/**
 * Unit tests for the prototype table decode path: the {@code Bytes}/{@code Address}/
 * {@code InDelaySlot} columns, the object identity of a cached prototype and the
 * ContextTable fallback to the program default context.
 */
public class PrototypeManagerTest extends AbstractGenericTest {

	private static final byte[] VALID_BYTES = { 0x00, (byte) 0x81 };

	private ProgramDB program;
	private CodeManager codeMgr;
	private Language language;
	private AddressMap addrMap;
	private int txId = -1;

	@Before
	public void setUp() throws Exception {
		language = getLanguage("Toy:BE:64:default");
		addrMap = stubAddressMap();
	}

	@After
	public void tearDown() {
		if (program != null) {
			if (txId >= 0) {
				program.endTransaction(txId, true);
			}
			program.release(this);
		}
	}

	/**
	 * Builds the program fixture on demand. A {@code ProgramDB} needs the native memory
	 * runtime (C7 removed the Java fallback), so the test is skipped when it is missing.
	 */
	private void requireProgram() throws Exception {
		if (program != null) {
			return;
		}
		try {
			program = new QuietProgramDB("PrototypeManagerTest", language,
				language.getDefaultCompilerSpec(), this);
		}
		catch (UnsupportedOperationException e) {
			Assume.assumeNoException("ProgramDB requires the native memory runtime", e);
			return;
		}
		txId = program.startTransaction("prototype manager test");
		codeMgr = program.getCodeManager();
		addrMap = program.getAddressMap();
		program.getMemory()
				.createInitializedBlock("code", addr(0x1000), 0x400, (byte) 0, TaskMonitor.DUMMY,
					false);
	}

	/** Address/key stub so the table tests do not need a ProgramDB. */
	private static AddressMap stubAddressMap() {
		AddressSpace space = new GenericAddressSpace("ram", 64, AddressSpace.TYPE_RAM, 0);
		return (AddressMap) Proxy.newProxyInstance(AddressMap.class.getClassLoader(),
			new Class<?>[] { AddressMap.class }, (proxy, method, args) -> {
				switch (method.getName()) {
					case "getKey":
						return ((Address) args[0]).getOffset();
					case "decodeAddress":
						return space.getAddress((Long) args[0]);
					case "getKeyRanges":
						return List.of(new KeyRange(0, Long.MAX_VALUE));
					case "findKeyRange":
						return 0;
					case "isUpgraded":
						return Boolean.FALSE;
					case "getOldAddressMap":
						return proxy;
					default:
						throw new UnsupportedOperationException(method.getName());
				}
			});
	}

	@Test
	public void testStoredPrototypeRowMatchesBufferedBytes() throws Exception {
		requireProgram();
		Address address = addr(0x1000);
		InstructionPrototype proto = parse(address, VALID_BYTES, false);

		codeMgr.createCodeUnit(address, proto, memBuf(address, VALID_BYTES),
			context(), 0);

		Table table = program.getDBHandle().getTable(PrototypeManager.PROTO_TABLE_NAME);
		assertNotNull(table);
		assertEquals(1, table.getRecordCount());

		RecordIterator it = table.iterator();
		DBRecord rec = it.next();
		assertFalse("one prototype row only", it.hasNext());
		int protoID = (int) rec.getKey();

		assertArrayEquals(VALID_BYTES, rec.getBinaryData(PrototypeManager.BYTES_COL));
		assertEquals("the row stores the encoded address key", addrMap.getKey(address, false),
			rec.getLongValue(PrototypeManager.ADDR_COL));
		assertFalse(rec.getBooleanValue(PrototypeManager.DELAY_COL));

		Instruction inst = codeMgr.getInstructionAt(address);
		assertNotNull(inst);
		assertSame("the instruction reuses the cached prototype instance", proto,
			inst.getPrototype());
		assertSame(proto, codeMgr.getInstructionPrototype(protoID));
	}

	@Test
	public void testRepeatedPrototypeKeepsIdentityAndSingleRow() throws Exception {
		requireProgram();
		Address first = addr(0x1000);
		Address second = addr(0x1010);
		InstructionPrototype proto1 = parse(first, VALID_BYTES, false);
		InstructionPrototype proto2 = parse(second, VALID_BYTES, false);
		assertEquals("equal bytes must produce an equal prototype", proto1, proto2);

		codeMgr.createCodeUnit(first, proto1, memBuf(first, VALID_BYTES),
			context(), 0);
		codeMgr.createCodeUnit(second, proto2, memBuf(second, VALID_BYTES),
			context(), 0);

		Table table = program.getDBHandle().getTable(PrototypeManager.PROTO_TABLE_NAME);
		assertEquals("a repeated prototype must not add a second row", 1, table.getRecordCount());

		Instruction inst2 = codeMgr.getInstructionAt(second);
		assertNotNull(inst2);
		assertSame("the second instruction shares the first cached instance", proto1,
			inst2.getPrototype());
	}

	@Test
	public void testGetPrototypeByIdBoundaries() throws Exception {
		requireProgram();
		Address address = addr(0x1000);
		InstructionPrototype proto = parse(address, VALID_BYTES, false);
		codeMgr.createCodeUnit(address, proto, memBuf(address, VALID_BYTES),
			context(), 0);

		Table table = program.getDBHandle().getTable(PrototypeManager.PROTO_TABLE_NAME);
		int protoID = (int) table.iterator().next().getKey();

		assertNull("negative ids are rejected", codeMgr.getInstructionPrototype(-1));
		assertNull("unknown ids are not created on demand", codeMgr.getInstructionPrototype(9999));
		assertSame(proto, codeMgr.getInstructionPrototype(protoID));
	}

	@Test
	public void testManagerCreatesMissingContextTable() throws Exception {
		DBHandle handle = new DBHandle();
		long handleTx = handle.startTransaction();
		try {
			handle.createTable(PrototypeManager.PROTO_TABLE_NAME, PrototypeManager.PROTO_SCHEMA);
			assertNull(handle.getTable(PrototypeManager.CONTEXT_TABLE_NAME));

			new PrototypeManager(handle, addrMap, OpenMode.UPDATE, TaskMonitor.DUMMY);

			Table contextTable = handle.getTable(PrototypeManager.CONTEXT_TABLE_NAME);
			assertNotNull("a missing ContextTable is created on open", contextTable);
			assertEquals(PrototypeManager.REGISTER_SCHEMA.getVersion(),
				contextTable.getSchema().getVersion());
			assertEquals("Register Context", contextTable.getSchema().getFieldNames()[0]);
			assertEquals(0, contextTable.getRecordCount());
		}
		finally {
			handle.endTransaction(handleTx, false);
			handle.close();
		}
	}

	@Test
	public void testGetPrototypeDecodesTableColumns() throws Exception {
		requireProgram();
		DBHandle handle = new DBHandle();
		long handleTx = handle.startTransaction();
		try {
			Table protos =
				handle.createTable(PrototypeManager.PROTO_TABLE_NAME, PrototypeManager.PROTO_SCHEMA);
			Table contexts = handle.createTable(PrototypeManager.CONTEXT_TABLE_NAME,
				PrototypeManager.REGISTER_SCHEMA);

			Address plainAddress = addr(0x2000);
			Address delayAddress = addr(0x2100);
			long plainKey = addrMap.getKey(plainAddress, true);
			long delayKey = addrMap.getKey(delayAddress, true);

			protos.putRecord(prototypeRecord(7, VALID_BYTES, plainKey, false));
			protos.putRecord(prototypeRecord(8, VALID_BYTES, delayKey, true));
			contexts.putRecord(contextRecord(7, "5"));

			PrototypeManager mgr = new PrototypeManager(handle, addrMap, OpenMode.UPDATE,
				TaskMonitor.DUMMY);
			mgr.setProgram(program);

			InstructionPrototype plain = mgr.getPrototype(7);
			assertNotNull(plain);
			assertFalse("InDelaySlot=false must decode as a normal prototype",
				plain.isInDelaySlot());
			assertEquals("the Bytes column must drive the decoded length", VALID_BYTES.length,
				plain.getLength());
			assertEquals("the decoded row must match a direct parse of its bytes",
				parse(plainAddress, VALID_BYTES, false).getLength(), plain.getLength());

			InstructionPrototype delayed = mgr.getPrototype(8);
			assertNotNull(delayed);
			assertTrue("InDelaySlot=true must decode as a delay slot prototype",
				delayed.isInDelaySlot());

			assertNull(mgr.getPrototype(-1));
			assertNull(mgr.getPrototype(9999));
		}
		finally {
			handle.endTransaction(handleTx, false);
			handle.close();
		}
	}

	@Test
	public void testClearCacheRebuildsWhenTableAdvanced() throws Exception {
		requireProgram();
		DBHandle handle = new DBHandle();
		long handleTx = handle.startTransaction();
		try {
			Table protos =
				handle.createTable(PrototypeManager.PROTO_TABLE_NAME, PrototypeManager.PROTO_SCHEMA);
			handle.createTable(PrototypeManager.CONTEXT_TABLE_NAME,
				PrototypeManager.REGISTER_SCHEMA);

			long key7 = addrMap.getKey(addr(0x2000), true);
			long key9 = addrMap.getKey(addr(0x2200), true);
			protos.putRecord(prototypeRecord(7, VALID_BYTES, key7, false));

			PrototypeManager mgr = new PrototypeManager(handle, addrMap, OpenMode.UPDATE,
				TaskMonitor.DUMMY);
			mgr.setProgram(program);

			InstructionPrototype before = mgr.getPrototype(7);
			assertNotNull(before);

			// a new row moves the table key past the cached nextKey
			protos.putRecord(prototypeRecord(9, VALID_BYTES, key9, false));
			mgr.clearCache();

			InstructionPrototype after = mgr.getPrototype(7);
			assertNotNull(after);
			assertNotSame("a rebuilt cache creates new prototype instances", before, after);
			assertEquals("the rebuilt prototype is equal to the cached one", before, after);
			assertNotNull("the newly added row is visible after the rebuild", mgr.getPrototype(9));
		}
		finally {
			handle.endTransaction(handleTx, false);
			handle.close();
		}
	}

	@Test
	public void testPrototypeContextFromTableRow() throws Exception {
		requireProgram();
		DBHandle handle = new DBHandle();
		long handleTx = handle.startTransaction();
		try {
			Table protos =
				handle.createTable(PrototypeManager.PROTO_TABLE_NAME, PrototypeManager.PROTO_SCHEMA);
			Table contexts = handle.createTable(PrototypeManager.CONTEXT_TABLE_NAME,
				PrototypeManager.REGISTER_SCHEMA);

			long key7 = addrMap.getKey(addr(0x2000), true);
			long key8 = addrMap.getKey(addr(0x2100), true);
			protos.putRecord(prototypeRecord(7, VALID_BYTES, key7, false));
			protos.putRecord(prototypeRecord(8, VALID_BYTES, key8, false));
			contexts.putRecord(contextRecord(7, "5"));

			PrototypeManager mgr = new PrototypeManager(handle, addrMap, OpenMode.UPDATE,
				TaskMonitor.DUMMY);
			mgr.setProgram(program);

			Register baseReg = program.getProgramContext().getBaseContextRegister();
			assertNotNull(baseReg);

			InstructionPrototype withContext = mgr.getPrototype(7);
			RegisterValue value = mgr.getOriginalPrototypeContext(withContext, baseReg);
			assertNotNull("the ContextTable row must be decoded", value);
			assertEquals(BigInteger.valueOf(5), value.getUnsignedValueIgnoreMask());

			InstructionPrototype withoutContext = mgr.getPrototype(8);
			assertNull("a missing ContextTable row has no original context",
				mgr.getOriginalPrototypeContext(withoutContext, baseReg));

			// the decoder context reports the row value when present
			assertEquals(BigInteger.valueOf(5),
				mgr.new ProtoProcessorContext(7, addr(0x2000))
						.getValue(baseReg, false));
			assertNull("a non base register has no value",
				mgr.new ProtoProcessorContext(7, addr(0x2000))
						.getRegisterValue(otherRegister()));
		}
		finally {
			handle.endTransaction(handleTx, false);
			handle.close();
		}
	}

	@Test
	public void testMissingContextRowUsesDefaultContext() throws Exception {
		requireProgram();
		DBHandle handle = new DBHandle();
		long handleTx = handle.startTransaction();
		try {
			Table protos =
				handle.createTable(PrototypeManager.PROTO_TABLE_NAME, PrototypeManager.PROTO_SCHEMA);
			handle.createTable(PrototypeManager.CONTEXT_TABLE_NAME,
				PrototypeManager.REGISTER_SCHEMA);

			long key8 = addrMap.getKey(addr(0x2100), true);
			protos.putRecord(prototypeRecord(8, VALID_BYTES, key8, false));

			PrototypeManager mgr = new PrototypeManager(handle, addrMap, OpenMode.UPDATE,
				TaskMonitor.DUMMY);
			mgr.setProgram(program);

			Register baseReg = program.getProgramContext().getBaseContextRegister();
			assertNotNull(baseReg);
			Address address = addr(0x2100);
			PrototypeManager.ProtoProcessorContext context =
				mgr.new ProtoProcessorContext(8, address);

			RegisterValue defaultValue =
				program.getProgramContext().getDefaultValue(baseReg, address);
			if (defaultValue == null) {
				assertNull(context.getRegisterValue(baseReg));
				assertNull(context.getValue(baseReg, false));
			}
			else {
				assertEquals(defaultValue.getUnsignedValueIgnoreMask(),
					context.getRegisterValue(baseReg).getUnsignedValueIgnoreMask());
				assertEquals(defaultValue.getUnsignedValueIgnoreMask(),
					context.getValue(baseReg, false));
			}

			// a register that is not the base context register is never answered
			assertNull(context.getRegisterValue(otherRegister()));
			assertNull(context.getValue(otherRegister(), false));
			assertFalse(context.hasValue(baseReg));
			assertEquals(baseReg, context.getBaseContextRegister());
		}
		finally {
			handle.endTransaction(handleTx, false);
			handle.close();
		}
	}

//==================================================================================================
// Helpers
//==================================================================================================

	private Address addr(long offset) {
		return program.getAddressFactory().getDefaultAddressSpace().getAddress(offset);
	}

	private Register otherRegister() {
		Register base = program.getProgramContext().getBaseContextRegister();
		List<Register> registers = new ArrayList<>(program.getProgramContext().getRegisters());
		for (Register register : registers) {
			if (!register.equals(base)) {
				return register;
			}
		}
		fail("no non base context register available in " + language.getLanguageID());
		return null;
	}

	private static DBRecord prototypeRecord(long id, byte[] bytes, long addressKey,
			boolean inDelaySlot) {
		DBRecord rec = PrototypeManager.PROTO_SCHEMA.createRecord(id);
		rec.setBinaryData(PrototypeManager.BYTES_COL, bytes);
		rec.setLongValue(PrototypeManager.ADDR_COL, addressKey);
		rec.setBooleanValue(PrototypeManager.DELAY_COL, inDelaySlot);
		return rec;
	}

	private static DBRecord contextRecord(long id, String value) {
		DBRecord rec = PrototypeManager.REGISTER_SCHEMA.createRecord(id);
		rec.setString(0, value);
		return rec;
	}

	private ByteMemBufferImpl memBuf(Address address, byte[] bytes) {
		return new ByteMemBufferImpl(address, bytes, language.isBigEndian());
	}

	private InstructionPrototype parse(Address address, byte[] bytes, boolean inDelaySlot)
			throws Exception {
		return language.parse(memBuf(address, bytes), context(), inDelaySlot);
	}

	/** Read-only context view: the program context is not a {@link ProcessorContext}. */
	private ProcessorContext context() {
		return new ProcessorContext() {
			@Override
			public Register getRegister(String name) {
				return program.getProgramContext().getRegister(name);
			}

			@Override
			public List<Register> getRegisters() {
				return program.getProgramContext().getRegisters();
			}

			@Override
			public boolean hasValue(Register register) {
				return false;
			}

			@Override
			public RegisterValue getRegisterValue(Register register) {
				return null;
			}

			@Override
			public BigInteger getValue(Register register, boolean signed) {
				return null;
			}

			@Override
			public void setValue(Register register, BigInteger value) {
				throw new UnsupportedOperationException();
			}

			@Override
			public void setRegisterValue(RegisterValue value) {
				throw new UnsupportedOperationException();
			}

			@Override
			public void clearRegister(Register register) {
				throw new UnsupportedOperationException();
			}

			@Override
			public Register getBaseContextRegister() {
				return program.getProgramContext().getBaseContextRegister();
			}
		};
	}

	private static Language getLanguage(String languageName) throws Exception {
		return DefaultLanguageService.getLanguageService().getLanguage(new LanguageID(languageName));
	}

	/** Keeps a prototype decode failure from marking the whole test program fatal. */
	private static class QuietProgramDB extends ProgramDB {
		QuietProgramDB(String name, Language language, CompilerSpec compilerSpec, Object consumer)
				throws IOException {
			super(name, language, compilerSpec, consumer);
		}

		@Override
		public void dbError(IOException e) {
			// no fatal escalation in tests
		}
	}
}

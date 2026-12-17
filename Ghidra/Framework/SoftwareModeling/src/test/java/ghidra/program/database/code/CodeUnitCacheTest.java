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
import java.lang.reflect.Field;
import java.math.BigInteger;
import java.util.List;

import org.junit.*;

import db.DBRecord;
import generic.test.AbstractGenericTest;
import ghidra.program.database.ProgramDB;
import ghidra.program.database.code.CodeManager.CodeUnitFactory;
import ghidra.program.database.map.AddressMap;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.lang.*;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.mem.ByteMemBufferImpl;
import ghidra.program.util.DefaultLanguageService;
import ghidra.util.Lock;
import ghidra.util.task.TaskMonitor;

/**
 * Unit tests for the code unit cache as used by {@link CodeManager}: instance identity per
 * address key, the typed instruction/data accessors, and the invalidate/delete behaviour.
 */
public class CodeUnitCacheTest extends AbstractGenericTest {

	private static final byte[] VALID_BYTES = { 0x00, (byte) 0x81 };

	private ProgramDB program;
	private CodeManager codeMgr;
	private Language language;
	private AddressMap addrMap;
	private CodeUnitCache cache;
	private Lock cacheLock;
	private int txId = -1;

	private Instruction instruction;
	private Data data;
	private long instKey;
	private long dataKey;

	@Before
	public void setUp() throws Exception {
		language = getLanguage("Toy:BE:64:default");
		try {
			program = new QuietProgramDB("CodeUnitCacheTest", language,
				language.getDefaultCompilerSpec(), this);
		}
		catch (UnsupportedOperationException e) {
			// a ProgramDB needs the native memory runtime (C7 removed the Java fallback)
			Assume.assumeNoException("ProgramDB requires the native memory runtime", e);
			return;
		}
		txId = program.startTransaction("code unit cache test");
		codeMgr = program.getCodeManager();
		addrMap = program.getAddressMap();
		cacheLock = new Lock("CodeUnitCacheTest");

		program.getMemory()
				.createInitializedBlock("code", addr(0x1000), 0x100, (byte) 0x55,
					TaskMonitor.DUMMY, false);

		Address instAddr = addr(0x1000);
		InstructionPrototype proto = language.parse(new ByteMemBufferImpl(instAddr, VALID_BYTES,
			language.isBigEndian()), context(), false);
		instruction = codeMgr.createCodeUnit(instAddr, proto,
			new ByteMemBufferImpl(instAddr, VALID_BYTES, language.isBigEndian()), context(), 0);
		instKey = addrMap.getKey(instAddr, false);

		Address dataAddr = addr(0x1020);
		data = program.getListing().createData(dataAddr, ByteDataType.dataType);
		dataKey = addrMap.getKey(dataAddr, false);

		cache = (CodeUnitCache) field(codeMgr, "cache");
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

	@Test
	public void testSameKeyReturnsSameObject() {
		assertSame(instruction, cache.getCachedInstance(instKey));
		assertSame(data, cache.getCachedInstance(dataKey));
		assertSame(instruction, cache.getIfValid(instKey));
		assertSame(data, cache.getIfValid(dataKey));
		assertSame(instruction, cache.getRaw(instKey));
		assertTrue(cache.size() >= 2);
	}

	@Test
	public void testSameKeyFromRecordReturnsSameObject() {
		DBRecord instRecord = InstDBAdapter.INSTRUCTION_SCHEMA.createRecord(instKey);
		DBRecord dataRecord = DataDBAdapter.DATA_SCHEMA.createRecord(dataKey);

		assertSame(instruction, cache.getCachedInstance(instRecord));
		assertSame(data, cache.getCachedInstance(dataRecord));
	}

	@Test
	public void testTypedAccessors() {
		DBRecord instRecord = InstDBAdapter.INSTRUCTION_SCHEMA.createRecord(instKey);
		DBRecord dataRecord = DataDBAdapter.DATA_SCHEMA.createRecord(dataKey);

		assertSame(instruction, cache.getInstruction(instRecord));
		assertNull("an instruction record is not data", cache.getData(instRecord));

		assertSame(data, cache.getData(dataRecord));
		assertNull("a data record is not an instruction", cache.getInstruction(dataRecord));

		assertNull(cache.getData(null));
		assertNull(cache.getInstruction(null));
	}

	@Test
	public void testInvalidateKeepsIdentityButDropsValidity() {
		assertSame(data, cache.getData(DataDBAdapter.DATA_SCHEMA.createRecord(dataKey)));

		cache.invalidate();

		assertNull("an invalidated unit is not handed out as valid", cache.getIfValid(dataKey));
		assertSame("the unit is revived, not replaced", data, cache.getData(
			DataDBAdapter.DATA_SCHEMA.createRecord(dataKey)));
		assertTrue(((CodeUnitDB) data).isValid());
		assertSame(data, cache.getIfValid(dataKey));
	}

	@Test
	public void testDeleteStopsHits() {
		cache.delete(dataKey);

		assertNull(cache.getIfValid(dataKey));
		assertNull(cache.getRaw(dataKey));
		assertTrue("a deleted unit stays marked deleted",
			((CodeUnitDB) data).isDeleted(cacheLock));

		CodeUnitDB recreated = cache.getCachedInstance(dataKey);
		assertNotNull(recreated);
		assertNotSame("a deleted unit is replaced by a fresh instance", data, recreated);
		assertNull("the replacement is a data record, not an instruction",
			cache.getInstruction(DataDBAdapter.DATA_SCHEMA.createRecord(dataKey)));
	}

	@Test
	public void testInstructionKeyDeleteStopsHits() {
		cache.delete(instKey);

		assertNull(cache.getIfValid(instKey));
		assertTrue(((CodeUnitDB) instruction).isDeleted(cacheLock));

		CodeUnitDB recreated = cache.getCachedInstance(instKey);
		assertNotNull(recreated);
		assertNotSame(instruction, recreated);
	}

	@Test
	public void testSecondCacheWithProductHardSizeStartsEmpty() {
		CodeUnitCache other =
			new CodeUnitCache(codeMgr.new CodeUnitFactory(), cacheLock, 1000);

		assertEquals(0, other.size());
		assertNull(other.getIfValid(instKey));

		CodeUnitDB created = other.getCachedInstance(instKey);
		assertNotNull(created);
		assertNotSame("caches do not share instances", instruction, created);
		assertEquals(1, other.size());
		assertSame(created, other.getIfValid(instKey));
		assertSame("the product cache still holds its own instance", instruction,
			cache.getIfValid(instKey));
	}

//==================================================================================================
// Helpers
//==================================================================================================

	private Address addr(long offset) {
		return program.getAddressFactory().getDefaultAddressSpace().getAddress(offset);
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

	private static Object field(Object target, String name) {
		try {
			Field field = target.getClass().getDeclaredField(name);
			field.setAccessible(true);
			return field.get(target);
		}
		catch (ReflectiveOperationException e) {
			throw new AssertionError(e);
		}
	}

	private static Language getLanguage(String languageName) throws Exception {
		return DefaultLanguageService.getLanguageService().getLanguage(new LanguageID(languageName));
	}

	/** Keeps a code unit failure from marking the whole test program fatal. */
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

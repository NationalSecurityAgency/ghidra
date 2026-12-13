/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package ghidra.program.database.data;

import static org.junit.Assert.*;

import org.junit.*;

import generic.test.AbstractGenericTest;
import ghidra.program.database.ProgramDB;
import ghidra.program.database.function.FunctionDB;
import ghidra.program.database.symbol.SymbolManager;
import ghidra.program.database.symbol.VariableSymbolDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.*;
import ghidra.program.model.lang.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.SymbolType;
import ghidra.program.util.DefaultLanguageService;

/**
 * LS-5a M2 admission behaviour, rejection-deletion cross-slice leg
 * (slice design §4 M2, contract §10.3 invariant 3, DA159 item 4 order):
 * a datatype still referenced by LS-2 {@code Data}, LS-3 {@code Symbols}
 * or Functions return type must be rejected at enqueue time (boolean
 * false / batch skip), never drained; the referencing record survives.
 *
 * <p>
 * Same-hit order applied here: BAD &gt; id&lt;=0 &gt; cross-slice preflight
 * (enqueue time) &gt; bitfield retention (drain time). This test covers
 * the cross-slice leg (third); bitfield drain leg is covered by
 * {@link DataTypeRemovalAdmissionTest}.
 */
public class DataTypeCrossRefRejectTest extends AbstractGenericTest {

	private ProgramDB program;
	private DataTypeManager dtm;
	private int txId;

	@Before
	public void setUp() throws Exception {
		Language language = getLanguage("Toy:BE:64:default");
		CompilerSpec compilerSpec = language.getDefaultCompilerSpec();
		program = new ProgramDB("Test", language, compilerSpec, this);
		dtm = program.getDataTypeManager();
		txId = program.startTransaction("cross-ref reject test");
	}

	@After
	public void tearDown() {
		if (txId >= 0) {
			program.endTransaction(txId, false);
		}
		program.release(this);
	}

	private static Language getLanguage(String name) throws LanguageNotFoundException {
		LanguageService svc = DefaultLanguageService.getLanguageService();
		return svc.getLanguage(new LanguageID(name));
	}

	/** Resolved user typedef (positive id) living in {@code /Admission}. */
	private DataType resolvedTypedef(String name) throws Exception {
		TypeDef td = new TypedefDataType(name, IntegerDataType.dataType);
		td.setCategoryPath(new CategoryPath("/Admission"));
		DataType resolved = dtm.resolve(td, null);
		assertNotNull(resolved);
		assertTrue("typedef id must be positive", dtm.getID(resolved) > 0);
		return resolved;
	}

	@Test
	public void testRemoveRejectedWhileDataUsesType() throws Exception {
		DataType target = resolvedTypedef("DataTarget");
		long targetId = dtm.getID(target);

		Address addr = program.getAddressFactory().getDefaultAddressSpace().getAddress(0x1000);
		program.getMemory().createInitializedBlock("crossRefData", addr, 16, (byte) 0,
			ghidra.util.task.TaskMonitor.DUMMY, false);
		Data data = program.getListing().createData(addr, target);
		assertNotNull(data);
		assertEquals(targetId, dtm.getID(data.getDataType()));

		boolean removed = dtm.remove(target);
		assertFalse("cross-slice (Data) removal must be rejected", removed);
		assertTrue("target must survive rejection", dtm.contains(target));
		assertNotNull("target must still resolve", dtm.getDataType(targetId));
		assertNotNull("referencing Data must survive", program.getListing().getDataAt(addr));

		// Release the reference: delete succeeds for real.
		program.getCodeManager().clearCodeUnits(addr, addr, false,
			ghidra.util.task.TaskMonitor.DUMMY);
		boolean removedAfter = dtm.remove(target);
		assertTrue("target must be deletable once unreferenced", removedAfter);
		assertNull("deleted target must no longer resolve", dtm.getDataType(targetId));
	}

	@Test
	public void testRemoveRejectedWhileFunctionReturnTypeUsesType() throws Exception {
		DataType target = resolvedTypedef("FuncTarget");

		Address entry = program.getAddressFactory().getDefaultAddressSpace().getAddress(0x2000);
		AddressSet body = new AddressSet(entry, entry.add(0x3f));
		Function func = program.getFunctionManager().createFunction("crossRefFunc", entry, body,
			SourceType.USER_DEFINED);
		assertNotNull(func);
		func.setReturnType(target, SourceType.USER_DEFINED);
		assertEquals(dtm.getID(target), dtm.getID(func.getReturnType()));

		boolean removed = dtm.remove(target);
		assertFalse("cross-slice (Function) removal must be rejected", removed);
		assertTrue("target must survive rejection", dtm.contains(target));

		// Release the reference: delete succeeds for real.
		func.setReturnType(DataType.DEFAULT, SourceType.USER_DEFINED);
		assertTrue("target must be deletable once unreferenced", dtm.remove(target));
	}

	@Test
	public void testRemoveRejectedWhileVariableSymbolUsesType() throws Exception {
		DataType target = resolvedTypedef("SymTarget");

		Address entry = program.getAddressFactory().getDefaultAddressSpace().getAddress(0x3000);
		AddressSet body = new AddressSet(entry, entry.add(0x3f));
		Function func = program.getFunctionManager().createFunction("crossRefVarFunc", entry, body,
			SourceType.USER_DEFINED);
		assertNotNull(func);

		SymbolManager symbolMgr =
			(SymbolManager) program.getSymbolTable();
		VariableStorage storage = new VariableStorage(program, 0, 4);
		VariableSymbolDB varSym = symbolMgr.createVariableSymbol("crossVar",
			(FunctionDB) func, SymbolType.LOCAL_VAR, 0, storage, SourceType.USER_DEFINED);
		assertNotNull(varSym);
		varSym.setStorageAndDataType(storage, target);
		assertEquals(dtm.getID(target), dtm.getID(varSym.getDataType()));

		boolean removed = dtm.remove(target);
		assertFalse("cross-slice (Symbol) removal must be rejected", removed);
		assertTrue("target must survive rejection", dtm.contains(target));

		// Release the reference: delete succeeds for real.
		varSym.setStorageAndDataType(storage, DataType.DEFAULT);
		assertTrue("target must be deletable once unreferenced", dtm.remove(target));
	}

	@Test
	public void testCascadeRejectedWhileDataUsesDerivedType() throws Exception {
		// Base target referenced only through a derived typedef; the
		// typedef is what Data uses. Deleting the base cascades into the
		// typedef enqueue — the central gate must retain the typedef
		// (and therefore the base) untouched.
		DataType base = resolvedTypedef("CascadeBase");

		TypeDef derivedTd = new TypedefDataType("CascadeDerived", base);
		derivedTd.setCategoryPath(new CategoryPath("/Admission"));
		DataType derived = dtm.resolve(derivedTd, null);
		assertNotNull(derived);
		long derivedId = dtm.getID(derived);
		long baseId = dtm.getID(base);

		Address addr = program.getAddressFactory().getDefaultAddressSpace().getAddress(0x4000);
		program.getMemory().createInitializedBlock("crossRefCascade", addr, 16, (byte) 0,
			ghidra.util.task.TaskMonitor.DUMMY, false);
		Data data = program.getListing().createData(addr, derived);
		assertNotNull(data);
		assertEquals(derivedId, dtm.getID(data.getDataType()));

		boolean removed = dtm.remove(base);
		assertFalse("cascade into referenced typedef must be rejected", removed);
		assertTrue("base must survive cascade rejection", dtm.contains(base));
		assertTrue("derived typedef must survive cascade rejection", dtm.contains(derived));
		assertNotNull("base must still resolve", dtm.getDataType(baseId));
		assertNotNull("derived typedef must still resolve", dtm.getDataType(derivedId));
		assertNotNull("referencing Data must survive", program.getListing().getDataAt(addr));

		// Release the reference: base delete cascades for real.
		program.getCodeManager().clearCodeUnits(addr, addr, false,
			ghidra.util.task.TaskMonitor.DUMMY);
		assertTrue("base must be deletable once unreferenced", dtm.remove(base));
		assertNull("deleted base must no longer resolve", dtm.getDataType(baseId));
		assertNull("cascaded typedef must no longer resolve", dtm.getDataType(derivedId));
	}
}

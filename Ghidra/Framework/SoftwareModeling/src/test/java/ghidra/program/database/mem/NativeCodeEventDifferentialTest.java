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
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.junit.*;

import db.NativeMemoryView;
import generic.test.AbstractGenericTest;
import ghidra.framework.model.DomainObjectChangeRecord;
import ghidra.framework.model.DomainObjectChangedEvent;
import ghidra.framework.model.DomainObjectListener;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressFactory;
import ghidra.program.model.data.*;
import ghidra.program.model.lang.*;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Data;
import ghidra.program.model.mem.MemBuffer;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.util.DefaultLanguageService;
import ghidra.program.util.ProgramChangeRecord;
import ghidra.util.UniversalID;
import ghidra.util.task.TaskMonitor;

/**
 * LS-2 E3 (#17/#18, §8.3 oracle): the native+shell code-event leg must deliver
 * exactly the product records the pure-Java leg delivers, in the same order.
 * <p>
 * The two legs cannot share one {@link ProgramDB}: the native switches are
 * sampled when the program (its memory map) is constructed, so this test opens
 * a fresh program per leg, sequentially, with the properties set for that leg
 * and restored afterwards. Both legs use the program's own memory manager
 * (a detached second map cannot seed the {@code CodeManager}).
 * <p>
 * Normalization: records are compared field by field (event type, start, end,
 * affected object, old/new value). Object instances differ across legs by
 * construction, so each value is reduced to a leg-independent rendering:
 * {@code null} stays null; addresses render as {@code spaceID@offset}; code
 * units render as class + min/max address; memory blocks as name + range;
 * data types by path name; everything else by class name + {@code toString}.
 * RESTORED records (block creation, gate reopen) are part of the sequence and
 * are compared at their positions. The first mismatch fails with both
 * renderings and both sequence lengths.
 */
public class NativeCodeEventDifferentialTest extends AbstractGenericTest {

	private static final String MEM_SWITCH = "ghidra.db.nativeMem.enabled";
	private static final String TABLE_SWITCH = "ghidra.db.nativeTable.enabled";
	private static final String CODE_SWITCH = "ghidra.db.nativeCode.enabled";
	private static final String CODE_EVENT_SWITCH = "ghidra.db.nativeCodeEvents.enabled";

	private static NativeMemoryView view;
	private static String ambientMem;
	private static String ambientTable;
	private static String ambientCode;
	private static String ambientCodeEvents;

	/** Real listener: receives both {@code setChanged} records and RESTORED. */
	private static final class RecordingListener implements DomainObjectListener {
		final List<DomainObjectChangeRecord> records =
			Collections.synchronizedList(new ArrayList<>());

		@Override
		public void domainObjectChanged(DomainObjectChangedEvent ev) {
			for (DomainObjectChangeRecord r : ev) {
				records.add(r);
			}
		}
	}

	/** One opened program, driven by {@link #runScript} and closed after capture. */
	private static final class Leg {
		boolean nativeLeg;
		Object consumer;
		ProgramDB program;
		MemoryMapDB mem;
		AddressFactory addressFactory;
		RecordingListener listener;
		int txId;

		Address addr(long offset) {
			return addressFactory.getDefaultAddressSpace().getAddress(offset);
		}

		List<DomainObjectChangeRecord> events() {
			program.flushEvents();
			synchronized (listener.records) {
				return new ArrayList<>(listener.records);
			}
		}

		void close() throws Exception {
			program.removeListener(listener);
			program.endTransaction(txId, true);
			program.release(consumer);
		}
	}

	@BeforeClass
	public static void loadNativeView() {
		view = NativeMemoryView.tryLoad();
		assumeTrue("native memory kernel is not available in this JVM", view != null);
		ambientMem = System.getProperty(MEM_SWITCH);
		ambientTable = System.getProperty(TABLE_SWITCH);
		ambientCode = System.getProperty(CODE_SWITCH);
		ambientCodeEvents = System.getProperty(CODE_EVENT_SWITCH);
	}

	@After
	public void tearDown() {
		restore(MEM_SWITCH, ambientMem);
		restore(TABLE_SWITCH, ambientTable);
		restore(CODE_SWITCH, ambientCode);
		restore(CODE_EVENT_SWITCH, ambientCodeEvents);
		MemoryMapDB.setMappedOracleForTests(false);
	}

	private static void restore(String key, String value) {
		if (value == null) {
			System.clearProperty(key);
		}
		else {
			System.setProperty(key, value);
		}
	}

	/**
	 * Open one fresh program with the switches for the requested leg. The Java
	 * leg must not take the native route at any layer, so its three code-event
	 * switches are cleared explicitly rather than left to ambient leakage; the
	 * native leg enables memory/table/code and leaves the code-event switch
	 * unset (it then follows nativeMem, per E2/DA182).
	 */
	/*
	 * Consumer identity for each opened program: release must use the same
	 * consumer the program was opened with.
	 */
	private static final class LegConsumer {
	}

	private Leg open(boolean nativeLeg) throws Exception {
		if (nativeLeg) {
			System.setProperty(MEM_SWITCH, "true");
			System.setProperty(TABLE_SWITCH, "true");
			System.setProperty(CODE_SWITCH, "true");
			System.clearProperty(CODE_EVENT_SWITCH);
		}
		else {
			System.clearProperty(MEM_SWITCH);
			System.clearProperty(TABLE_SWITCH);
			System.clearProperty(CODE_SWITCH);
			System.clearProperty(CODE_EVENT_SWITCH);
		}
		Language language = DefaultLanguageService.getLanguageService()
				.getLanguage(new LanguageID("Toy:BE:64:default"));
		Leg leg = new Leg();
		leg.consumer = new LegConsumer();
		leg.program = new ProgramDB("DifferentialOracle", language,
			language.getDefaultCompilerSpec(), leg.consumer);
		leg.nativeLeg = nativeLeg;
		leg.txId = leg.program.startTransaction("E3 oracle differential");
		leg.addressFactory = language.getAddressFactory();
		leg.mem = leg.program.getMemory();
		assertNotNull("program memory manager", leg.mem);
		assertEquals("leg switch recorded", nativeLeg, leg.nativeLeg);
		if (nativeLeg) {
			assumeTrue("native buffer manager is not active in this JVM",
				leg.mem.getNativeBufferMgrHandle() != 0);
		}
		leg.listener = new RecordingListener();
		leg.program.addListener(leg.listener);
		return leg;
	}

	/**
	 * The one script both legs execute verbatim, from a fresh program: block
	 * creation (with its RESTORED), a data creation, a comment set + clear
	 * (hit and miss), a memory write, a code-unit clear, and a datatype
	 * replacement. The listener is attached before the script runs, so the
	 * captured sequence is the whole product-visible history.
	 */
	private static void runScript(Leg leg) throws Exception {
		ProgramDB program = leg.program;
		MemoryBlock block = leg.mem.createInitializedBlock("code", leg.addr(0x1000), 64,
			(byte) 0x55, TaskMonitor.DUMMY, false);
		assertNotNull("seeded block", block);

		// createData: resolves the builtin int (datatype-archive events included).
		Data data = program.getListing().createData(leg.addr(0x1004),
			IntegerDataType.dataType);
		assertNotNull("created data", data);

		// Comment on a defined code unit, then clear hit and miss ranges.
		program.getListing().setComment(leg.addr(0x1004), CodeUnit.PLATE_COMMENT,
			"E3 comment");
		program.getCodeManager().clearComments(leg.addr(0x1004), leg.addr(0x1004));
		program.getCodeManager().clearComments(leg.addr(0x1020), leg.addr(0x1020));

		// Memory write over undefined bytes inside the block.
		block.putByte(leg.addr(0x1030), (byte) 0xAA);

		// Clear the data code unit (CODE_REMOVED with old value identity).
		program.getCodeManager().clearCodeUnits(leg.addr(0x1004), leg.addr(0x1004), false,
			TaskMonitor.DUMMY);

		// Replace int -> long on a fresh row (CODE_REPLACED per hit row). The
		// data-manager resolve() calls fire ordinary archive events on first
		// use; both legs run them, so they belong to the compared sequence.
		DataTypeManager mgr = program.getDataTypeManager();
		DataType from = mgr.getDataType(mgr.getID(
			mgr.resolve(IntegerDataType.dataType, DataTypeConflictHandler.DEFAULT_HANDLER)));
		DataType to = mgr.getDataType(mgr.getID(
			mgr.resolve(LongDataType.dataType, DataTypeConflictHandler.DEFAULT_HANDLER)));
		program.getListing().createData(leg.addr(0x1010), from);
		Map<Long, Long> replacements = new LinkedHashMap<>();
		replacements.put(mgr.getID(from), mgr.getID(to));
		program.getCodeManager().replaceDataTypes(replacements);
	}

	/** Leg-independent rendering of one value slot (object/old/new). */
	private static String renderValue(Object value) {
		if (value == null) {
			return "null";
		}
		String cls = value.getClass().getSimpleName();
		if (value instanceof Address) {
			Address addr = (Address) value;
			return cls + "(" + addr.getAddressSpace().getSpaceID() + "@0x" +
				Long.toHexString(addr.getOffset()) + ")";
		}
		if (value instanceof CodeUnit) {
			return cls + "(" + renderAddress(((CodeUnit) value).getMinAddress()) + ".." +
				renderAddress(((CodeUnit) value).getMaxAddress()) + ")";
		}
		if (value instanceof MemoryBlock) {
			MemoryBlock b = (MemoryBlock) value;
			return cls + "(" + b.getName() + "," + renderAddress(b.getStart()) + ".." +
				renderAddress(b.getEnd()) + ")";
		}
		if (value instanceof DataType) {
			return cls + "(" + ((DataType) value).getPathName() + ")";
		}
		if (value instanceof MemBuffer) {
			return cls + "(membuffer)";
		}
		if (value instanceof UniversalID) {
			// Archive identities are minted per program and cannot be compared
			// across legs; only their presence/type is meaningful.
			return cls + "(universal-id)";
		}
		return cls + "(" + value + ")";
	}

	private static String renderAddress(Address addr) {
		if (addr == null) {
			return "null";
		}
		return addr.getAddressSpace().getSpaceID() + "@0x" +
			Long.toHexString(addr.getOffset());
	}

	/** Normalize one record to its six comparable fields. */
	private static String renderRecord(DomainObjectChangeRecord record) {
		String start = "null";
		String end = "null";
		String object = "null";
		if (record instanceof ProgramChangeRecord) {
			ProgramChangeRecord pcr = (ProgramChangeRecord) record;
			start = renderAddress(pcr.getStart());
			end = renderAddress(pcr.getEnd());
			object = renderValue(pcr.getObject());
		}
		return record.getEventType() + " start=" + start + " end=" + end + " object=" +
			object + " old=" + renderValue(record.getOldValue()) + " new=" +
			renderValue(record.getNewValue());
	}

	private static List<String> normalize(List<DomainObjectChangeRecord> records) {
		List<String> out = new ArrayList<>(records.size());
		for (DomainObjectChangeRecord r : records) {
			out.add(renderRecord(r));
		}
		return out;
	}

	@Test
	public void testNativeCodeEventsMatchJavaOracle() throws Exception {
		MemoryMapDB.setMappedOracleForTests(true);

		Leg javaLeg = open(false);
		List<String> javaSequence;
		try {
			runScript(javaLeg);
			javaSequence = normalize(javaLeg.events());
		}
		finally {
			javaLeg.close();
		}

		Leg nativeLeg = open(true);
		List<String> nativeSequence;
		try {
			runScript(nativeLeg);
			nativeSequence = normalize(nativeLeg.events());
		}
		finally {
			nativeLeg.close();
		}

		assertNotNull("java oracle sequence captured", javaSequence);
		assertNotNull("native sequence captured", nativeSequence);
		// Non-vacuity: the script must have produced the code events under test,
		// the bytes event, and at least the block-creation RESTORED, in both legs.
		for (String name : new String[] { "CODE_ADDED", "CODE_REMOVED", "CODE_REPLACED",
				"MEMORY_BYTES_CHANGED", "RESTORED" }) {
			assertTrue("java oracle must contain " + name,
				javaSequence.toString().contains(name));
			assertTrue("native leg must contain " + name,
				nativeSequence.toString().contains(name));
		}

		int common = Math.min(javaSequence.size(), nativeSequence.size());
		for (int i = 0; i < common; i++) {
			assertEquals("first mismatch at index " + i + " of " + javaSequence.size() +
				" (java) / " + nativeSequence.size() + " (native): java=<" +
				javaSequence.get(i) + "> native=<" + nativeSequence.get(i) + ">",
				javaSequence.get(i), nativeSequence.get(i));
		}
		assertEquals("sequence length mismatch: java=" + javaSequence.size() + " " +
			javaSequence + " native=" + nativeSequence.size() + " " + nativeSequence,
			javaSequence.size(), nativeSequence.size());
	}
}


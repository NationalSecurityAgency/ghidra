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
import ghidra.framework.model.DomainObjectEvent;
import ghidra.framework.model.DomainObjectListener;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressFactory;
import ghidra.program.model.data.*;
import ghidra.program.model.lang.*;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Data;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.util.DefaultLanguageService;
import ghidra.program.util.ProgramChangeRecord;
import ghidra.program.util.ProgramEvent;
import ghidra.util.task.TaskMonitor;

/**
 * LS-2 #17/#18 E2: code-domain facts (18 CODE_ADDED / 19 CODE_REMOVED /
 * 20 CODE_REPLACED) are committed through the kernel and synchronously
 * re-delivered as the same product {@link ProgramChangeRecord}s the Java
 * {@code setChanged} path produced. The gate-closed case must consume the
 * invisible kernel event without a product event and replay exactly one
 * RESTORED when the kernel gate reopens.
 */
public class NativeCodeEventWiringTest extends AbstractGenericTest {

	private static final String MEM_SWITCH = "ghidra.db.nativeMem.enabled";
	private static final String TABLE_SWITCH = "ghidra.db.nativeTable.enabled";
	private static final String CODE_SWITCH = "ghidra.db.nativeCode.enabled";
	private static final String CODE_EVENT_SWITCH = "ghidra.db.nativeCodeEvents.enabled";

	private static NativeMemoryView view;
	private static String ambientMem;
	private static String ambientTable;
	private static String ambientCode;
	private static String ambientCodeEvents;

	private final List<ProgramDB> programs = new ArrayList<>();
	private ProgramDB program;
	private MemoryMapDB mem;
	private AddressFactory addressFactory;
	private int txId;
	private RecordingListener listener;

	/** Real listener: receives both code changes and RESTORED after flushEvents(). */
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

	@BeforeClass
	public static void loadNativeView() {
		view = NativeMemoryView.tryLoad();
		assumeTrue("native memory kernel is not available", view != null);
		ambientMem = System.getProperty(MEM_SWITCH);
		ambientTable = System.getProperty(TABLE_SWITCH);
		ambientCode = System.getProperty(CODE_SWITCH);
		ambientCodeEvents = System.getProperty(CODE_EVENT_SWITCH);
	}

	@Before
	public void setUp() {
		MemoryMapDB.setMappedOracleForTests(true);
	}

	@After
	public void tearDown() throws Exception {
		if (program != null) {
			if (txId >= 0) {
				program.endTransaction(txId, false);
				txId = -1;
			}
			if (listener != null) {
				program.removeListener(listener);
			}
			program.release(this);
		}
		programs.clear();
		listener = null;
		program = null;
		mem = null;
		MemoryMapDB.setMappedOracleForTests(false);
		restore(MEM_SWITCH, ambientMem);
		restore(TABLE_SWITCH, ambientTable);
		restore(CODE_SWITCH, ambientCode);
		restore(CODE_EVENT_SWITCH, ambientCodeEvents);
	}

	private static void restore(String key, String value) {
		if (value == null) {
			System.clearProperty(key);
		}
		else {
			System.setProperty(key, value);
		}
	}

	/** Open a native-backed ProgramDB with the kernel event gate enabled. */
	private void open() throws Exception {
		System.setProperty(MEM_SWITCH, "true");
		System.setProperty(TABLE_SWITCH, "true");
		// NativeCodeAdapter.instruction(row) reuses cached InstructionDB instances;
		// this is the same projection NativeEventDispatcherTest enables.
		System.setProperty(CODE_SWITCH, "true");
		// Unset => follows nativeMem per E2 design; never rely on ambient leakage.
		System.clearProperty(CODE_EVENT_SWITCH);
		Language language = DefaultLanguageService.getLanguageService()
				.getLanguage(new LanguageID("Toy:BE:64:default"));
		CompilerSpec compilerSpec = language.getDefaultCompilerSpec();
		program = new ProgramDB("CodeEvents", language, compilerSpec, this);
		programs.add(program);
		txId = program.startTransaction("E2 code wiring");
		addressFactory = language.getAddressFactory();
		mem = program.getMemory();
		assertNotNull("program memory manager", mem);
		assumeTrue("native buffer manager is not active in this JVM",
			mem.getNativeBufferMgrHandle() != 0);
		listener = new RecordingListener();
		program.addListener(listener);
	}

	private Address addr(long offset) {
		return addressFactory.getDefaultAddressSpace().getAddress(offset);
	}

	private MemoryBlock seedBlock(long start, int size) throws Exception {
		return mem.createInitializedBlock("code", addr(start), size, (byte) 0x55,
			TaskMonitor.DUMMY, false);
	}

	private List<DomainObjectChangeRecord> events() {
		program.flushEvents();
		synchronized (listener.records) {
			return new ArrayList<>(listener.records);
		}
	}

	private List<DomainObjectChangeRecord> events(ProgramEvent type) {
		List<DomainObjectChangeRecord> out = new ArrayList<>();
		for (DomainObjectChangeRecord r : events()) {
			if (r.getEventType() == type) {
				out.add(r);
			}
		}
		return out;
	}

	private int restoredCount() {
		int n = 0;
		for (DomainObjectChangeRecord r : events()) {
			if (r.getEventType() == DomainObjectEvent.RESTORED) {
				n++;
			}
		}
		return n;
	}

	private void clearEvents() {
		program.flushEvents();
		synchronized (listener.records) {
			listener.records.clear();
		}
	}

	private static ProgramChangeRecord single(List<DomainObjectChangeRecord> records) {
		assertEquals("exactly one product record", 1, records.size());
		DomainObjectChangeRecord r = records.get(0);
		assertTrue("expected ProgramChangeRecord, got " + r.getClass().getName(),
			r instanceof ProgramChangeRecord);
		return (ProgramChangeRecord) r;
	}

	private static void assertRange(Address expectedStart, Address expectedEnd,
			ProgramChangeRecord rec) {
		assertEquals("start", expectedStart, rec.getStart());
		assertEquals("end", expectedEnd, rec.getEnd());
	}

	@Test
	public void testCreateDataFiresCodeAddedWithNewValueIdentity() throws Exception {
		open();
		seedBlock(0x1000, 32);
		Address at = addr(0x1004);
		clearEvents();

		Data data = program.getListing().createData(at, IntegerDataType.dataType);
		assertNotNull("created data", data);

		ProgramChangeRecord rec = single(events(ProgramEvent.CODE_ADDED));
		assertEquals("event type", ProgramEvent.CODE_ADDED, rec.getEventType());
		assertRange(at, at.addNoWrap(data.getLength() - 1), rec);
		assertNull("oldValue", rec.getOldValue());
		assertSame("newValue must be the created Data instance", data, rec.getNewValue());
	}

	@Test
	public void testClearCodeUnitsFiresCodeRemovedWithOldValueIdentity() throws Exception {
		open();
		seedBlock(0x1000, 32);
		Address at = addr(0x1004);
		program.getListing().createData(at, IntegerDataType.dataType);
		Data data = program.getListing().getDataAt(at);
		assertNotNull("data before clear", data);
		assertSame("cache hit before clear", data, program.getListing().getCodeUnitContaining(at));
		CodeUnit cu = program.getCodeManager().getCodeUnitContaining(at);
		assertNotNull("code unit before clear", cu);
		assertSame("CodeManager cache hit before clear", data, cu);
		clearEvents();

		program.getCodeManager().clearCodeUnits(at, at, false, TaskMonitor.DUMMY);

		ProgramChangeRecord rec = single(events(ProgramEvent.CODE_REMOVED));
		assertEquals("event type", ProgramEvent.CODE_REMOVED, rec.getEventType());
		assertRange(cu.getMinAddress(), cu.getMaxAddress(), rec);
		assertSame("oldValue must be the pre-clear CodeUnit reference", cu, rec.getOldValue());
		assertNull("newValue", rec.getNewValue());
	}

	@Test
	public void testClearCommentsFiresOnlyWhenCommentRemoved() throws Exception {
		open();
		seedBlock(0x1000, 64);
		Address hit = addr(0x1010);
		Address miss = addr(0x1020);
		clearEvents();
		program.getListing().setComment(hit, CodeUnit.PLATE_COMMENT, "E2 comment");

		program.getCodeManager().clearComments(hit, hit);
		ProgramChangeRecord hitRec = single(events(ProgramEvent.CODE_REMOVED));
		assertEquals("event type", ProgramEvent.CODE_REMOVED, hitRec.getEventType());
		assertRange(hit, hit, hitRec);
		assertNull("oldValue", hitRec.getOldValue());
		assertNull("newValue", hitRec.getNewValue());

		clearEvents();
		program.getCodeManager().clearComments(miss, miss);
		assertEquals("clearComments with no records must not fire CODE_REMOVED", 0,
			events(ProgramEvent.CODE_REMOVED).size());
	}

	@Test
	public void testReplaceDataTypesFiresCodeReplacedPerHitRow() throws Exception {
		open();
		seedBlock(0x1000, 64);
		DataTypeManager mgr = program.getDataTypeManager();
		DataType from = mgr.getDataType(mgr.getID(
			mgr.resolve(IntegerDataType.dataType, DataTypeConflictHandler.DEFAULT_HANDLER)));
		DataType to = mgr.getDataType(mgr.getID(
			mgr.resolve(LongDataType.dataType, DataTypeConflictHandler.DEFAULT_HANDLER)));
		long fromId = mgr.getID(from);
		long toId = mgr.getID(to);
		assertTrue("source type id", fromId > 0);
		assertTrue("replacement type id", toId > 0);
		Address a1 = addr(0x1000);
		Address a2 = addr(0x1004);
		Address untouched = addr(0x1008);
		program.getListing().createData(a1, from);
		program.getListing().createData(a2, from);
		program.getListing().createData(untouched, to);
		clearEvents();

		Map<Long, Long> replacements = new LinkedHashMap<>();
		replacements.put(fromId, toId);
		program.getCodeManager().replaceDataTypes(replacements);

		List<DomainObjectChangeRecord> records = events(ProgramEvent.CODE_REPLACED);
		assertEquals("one CODE_REPLACED per matching row", 2, records.size());
		assertEquals("first replaced row", a1, ((ProgramChangeRecord) records.get(0)).getStart());
		assertEquals("first replaced row", a1, ((ProgramChangeRecord) records.get(0)).getEnd());
		assertEquals("second replaced row", a2, ((ProgramChangeRecord) records.get(1)).getStart());
		assertEquals("second replaced row", a2, ((ProgramChangeRecord) records.get(1)).getEnd());
		for (DomainObjectChangeRecord r : records) {
			ProgramChangeRecord rec = (ProgramChangeRecord) r;
			assertNull("oldValue", rec.getOldValue());
			assertNull("newValue", rec.getNewValue());
		}
	}

	@Test
	public void testKernelGateClosedCodeWritesAreConsumedWithoutProductEvents() throws Exception {
		open();
		seedBlock(0x1000, 64);
		long manager = mem.getNativeBufferMgrHandle();
		Address first = addr(0x1000);
		Address second = addr(0x1008);
		assertEquals(0, view.eventsSetEnabled(manager, false));
		clearEvents();
		long suppressedBefore = program.getNativeEventSuppressedCount();

		program.getListing().createData(first, IntegerDataType.dataType);
		assertEquals("no CODE_ADDED while kernel gate is closed", 0,
			events(ProgramEvent.CODE_ADDED).size());
		assertEquals("no RESTORED while kernel gate is closed", 0, restoredCount());
		assertTrue("invisible code event must be counted as suppressed",
			program.getNativeEventSuppressedCount() > suppressedBefore);

		int[] visible = new int[1];
		int[] all = new int[1];
		assertEquals(0, view.eventCount(manager, visible, true));
		assertEquals(0, view.eventCount(manager, all, false));
		assertEquals("visible kernel queue drained", 0, visible[0]);
		assertEquals("full kernel queue drained", 0, all[0]);

		// The first createData also resolves the builtin type, which produces
		// ordinary Java DataTypeManager events (DATA_TYPE_ADDED,
		// SOURCE_ARCHIVE_CHANGED). They are not code events; start the ordering
		// observation from a clean list so RESTORED-vs-CODE_ADDED is isolated.
		clearEvents();

		assertEquals(0, view.eventsSetEnabled(manager, true));
		program.getListing().createData(second, IntegerDataType.dataType);

		List<DomainObjectChangeRecord> allEvents = events();
		int restoredIndex = -1;
		int addedIndex = -1;
		for (int i = 0; i < allEvents.size(); i++) {
			if (allEvents.get(i).getEventType() == DomainObjectEvent.RESTORED) {
				restoredIndex = i;
			}
			if (allEvents.get(i).getEventType() == ProgramEvent.CODE_ADDED) {
				addedIndex = i;
			}
		}
		assertTrue("exactly one RESTORED after gate reopen", restoredCount() == 1);
		assertEquals("exactly one CODE_ADDED after gate reopen", 1,
			events(ProgramEvent.CODE_ADDED).size());
		assertTrue("RESTORED must precede the new CODE_ADDED", restoredIndex >= 0 &&
			addedIndex > restoredIndex);
		assertEquals("RESTORED was the first product event", 0, restoredIndex);
	}

	// Deliberately absent: no call to commitCodeFact / isNativeCodeEventsEnabled /
	// dispatchCodeEventNow / pushCodeEventValue. This file must compile against HEAD
	// so that the stashed (red) run measures behaviour, not compilation.
}

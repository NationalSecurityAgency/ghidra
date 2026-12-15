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
import java.util.List;

import org.junit.*;

import db.NativeMemoryView;
import generic.test.AbstractGenericTest;
import ghidra.app.util.PseudoInstruction;
import ghidra.framework.model.DomainObjectChangeRecord;
import ghidra.framework.model.DomainObjectChangedEvent;
import ghidra.framework.model.DomainObjectEvent;
import ghidra.framework.model.DomainObjectListener;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressFactory;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.DataType;
import ghidra.program.model.lang.*;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.mem.DumbMemBufferImpl;
import ghidra.program.model.mem.MemBuffer;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.util.DefaultLanguageService;
import ghidra.program.util.ProgramChangeRecord;
import ghidra.program.util.ProgramEvent;
import ghidra.util.task.TaskMonitor;

/**
 * LS-2 E3 (#17/#18, §8.3 gaps left by E2): instruction-side {@code CODE_ADDED}
 * (single instruction identity, block aggregation as one event, and the
 * {@code DataType.DEFAULT} zero-event case) and the #18 Java-gate contract for
 * BYTES under suppressed product events.
 * <p>
 * The #16 NO_KEY degrade case is intentionally not repeated here:
 * {@code NativeEventDispatcherTest.testNoKeyBytesEventDegradesToFullInvalidate}
 * already pins full-invalidate-only delivery plus
 * {@code getNativeEventDegradedCount()} increments.
 */
public class NativeCodeEventInstructionGateTest extends AbstractGenericTest {

	private static final String MEM_SWITCH = "ghidra.db.nativeMem.enabled";
	private static final String TABLE_SWITCH = "ghidra.db.nativeTable.enabled";
	private static final String CODE_SWITCH = "ghidra.db.nativeCode.enabled";
	private static final String CODE_EVENT_SWITCH = "ghidra.db.nativeCodeEvents.enabled";

	private static NativeMemoryView view;
	private static String ambientMem;
	private static String ambientTable;
	private static String ambientCode;
	private static String ambientCodeEvents;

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

	/** Open a native-backed ProgramDB with the kernel event gate enabled (Toy). */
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
		program = new ProgramDB("CodeEventsE3", language, compilerSpec, this);
		txId = program.startTransaction("E3 code instruction/gate");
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

	/** Parse the Toy instruction prototype at {@code at} (the seed pattern used by
	 *  {@code NativeEventDispatcherTest.seedInstruction}: {@code language.parse}). */
	private InstructionPrototype parsePrototype(Address at) throws Exception {
		MemBuffer buf = new DumbMemBufferImpl(program.getMemory(), at);
		ProcessorContext context = new ProgramProcessorContext(program.getProgramContext(), at);
		InstructionPrototype proto = program.getLanguage().parse(buf, context, false);
		assertNotNull("parsed prototype at " + at, proto);
		return proto;
	}

	@Test
	public void testCreateSingleInstructionFiresCodeAddedWithIdentity() throws Exception {
		open();
		seedBlock(0x1000, 32);
		Address at = addr(0x1000);
		InstructionPrototype proto = parsePrototype(at);
		clearEvents();

		CodeUnit created = program.getListing().createInstruction(at, proto,
			new DumbMemBufferImpl(program.getMemory(), at),
			new ProgramProcessorContext(program.getProgramContext(), at), 0);
		assertNotNull("created instruction", created);
		assertTrue("created unit is an instruction", created instanceof Instruction);

		ProgramChangeRecord rec = single(events(ProgramEvent.CODE_ADDED));
		assertEquals("event type", ProgramEvent.CODE_ADDED, rec.getEventType());
		assertRange(at, created.getMaxAddress(), rec);
		assertNull("oldValue", rec.getOldValue());
		assertSame("newValue must be the created instruction instance", created,
			rec.getNewValue());
	}

	@Test
	public void testAddInstructionsBlockFiresSingleAggregateCodeAdded() throws Exception {
		open();
		seedBlock(0x1000, 64);
		Address start = addr(0x1000);

		// Build one InstructionBlock of consecutive Toy instructions by parsing
		// each offset in turn (addInstruction requires immediacy). The whole
		// block must surface as exactly one CODE_ADDED spanning
		// blockStart..lastInstruction.maxAddr, with null old/new values.
		InstructionBlock block = new InstructionBlock(start);
		java.util.List<Address> starts = new java.util.ArrayList<>();
		Address blockEnd = start.addNoWrap(8);
		Address cursor = start;
		while (cursor.compareTo(blockEnd) < 0) {
			starts.add(cursor);
			InstructionPrototype proto = parsePrototype(cursor);
			MemBuffer buf = new DumbMemBufferImpl(program.getMemory(), cursor);
			ProcessorContext context =
				new ProgramProcessorContext(program.getProgramContext(), cursor);
			PseudoInstruction pseudo = new PseudoInstruction(cursor, proto, buf, context);
			block.addInstruction(pseudo);
			cursor = cursor.addNoWrap(proto.getLength());
		}
		Address expectedEnd = cursor.addNoWrap(-1);
		InstructionSet set = new InstructionSet(addressFactory);
		set.addBlock(block);
		clearEvents();

		AddressSetView added = program.getListing().addInstructions(set, false);
		assertNotNull("added address set", added);
		assertEquals("block start added", start, added.getMinAddress());
		assertEquals("block end added", expectedEnd, added.getMaxAddress());
		for (Address s : starts) {
			assertNotNull("instruction present at " + s,
				program.getCodeManager().getInstructionAt(s));
		}

		ProgramChangeRecord rec = single(events(ProgramEvent.CODE_ADDED));
		assertEquals("event type", ProgramEvent.CODE_ADDED, rec.getEventType());
		assertRange(start, expectedEnd, rec);
		assertNull("block aggregate oldValue", rec.getOldValue());
		assertNull("block aggregate newValue", rec.getNewValue());
	}

	@Test
	public void testCreateDataDefaultFiresNoCodeAdded() throws Exception {
		open();
		seedBlock(0x1000, 32);
		Address at = addr(0x1000);
		clearEvents();

		// DataType.DEFAULT (DefaultDataType, length 1, clone()==this) takes the
		// early-return branch in CodeManager.createCodeUnit: a cache-only unit
		// with NO fireCodeEvent call, so zero CODE_ADDED must be delivered.
		Data data = program.getListing().createData(at, DataType.DEFAULT);
		assertNotNull("created default data", data);
		assertEquals("DataType.DEFAULT must fire zero CODE_ADDED", 0,
			events(ProgramEvent.CODE_ADDED).size());
	}

	@Test
	public void testJavaGateClosedBytesWriteInvalidatesOnlyThenOneRestored()
			throws Exception {
		open();
		MemoryBlock block = seedBlock(0x1000, 64);
		// Seed a defined data unit and confirm the cache hit (same instance).
		Data seeded = program.getListing().createData(addr(0x1000),
			ghidra.program.model.data.ByteDataType.dataType);
		assertNotNull("seeded data", seeded);
		Data cached = program.getCodeManager().getDefinedDataAt(addr(0x1000));
		assertNotNull("cached data", cached);
		assertSame("cache hit before gate", seeded, cached);
		int modBefore = mem.getCodeUnitCacheModificationCount();
		byte[] buf0 = new byte[1];
		block.getBytes(addr(0x1000), buf0, 0, 1);
		byte before = buf0[0];
		clearEvents();

		// #18 Java gate: close product events on the Java side only (kernel gate
		// stays open). A memory write must be fully consumed by the dispatcher:
		// invalidate-only (BYTES visible=1 -> fireBytesChangedAndReport ->
		// memoryChanged + setChanged, the latter dropped by fireEvent), zero
		// product records, and the new byte must be readable afterwards.
		program.setEventsEnabled(false);
		try {
			assertEquals(0, events().size());
			assertEquals(0, events(ProgramEvent.MEMORY_BYTES_CHANGED).size());
			block.putByte(addr(0x1000), (byte) 0xAB);
			assertEquals("zero product records while Java gate is closed", 0,
				events().size());
			assertEquals("no MEMORY_BYTES_CHANGED while Java gate is closed", 0,
				events(ProgramEvent.MEMORY_BYTES_CHANGED).size());
		}
		finally {
			program.setEventsEnabled(true);
		}

		assertEquals("exactly one RESTORED on Java gate reopen", 1, restoredCount());
		List<DomainObjectChangeRecord> all = events();
		assertEquals("only the RESTORED record is delivered after reopen", 1, all.size());
		assertEquals("the single reopened record is RESTORED",
			DomainObjectEvent.RESTORED, all.get(0).getEventType());

		assertTrue("BYTES write under Java gate must invalidate the code-unit cache",
			mem.getCodeUnitCacheModificationCount() > modBefore);
		byte[] buf1 = new byte[1];
		block.getBytes(addr(0x1000), buf1, 0, 1);
		assertEquals("new byte must be readable (invalidate-only, no stale cache)",
			(byte) 0xAB, buf1[0]);
		assertTrue("byte actually changed", before != (byte) 0xAB);
		Data after = program.getCodeManager().getDefinedDataAt(addr(0x1000));
		assertNotNull("defined data after write", after);
		assertEquals("refetched data reads the new byte", (byte) 0xAB,
			after.getByte(0));
	}
}

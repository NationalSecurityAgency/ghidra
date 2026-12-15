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
import ghidra.framework.model.DomainObjectChangeRecord;
import ghidra.framework.model.DomainObjectChangedEvent;
import ghidra.framework.model.DomainObjectEvent;
import ghidra.framework.model.DomainObjectListener;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressFactory;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.lang.*;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.mem.DumbMemBufferImpl;
import ghidra.program.model.mem.MemBuffer;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.util.DefaultLanguageService;
import ghidra.program.util.ProgramEvent;
import ghidra.util.task.TaskMonitor;

/**
 * E0 (§5/§6): the unified {@code NativeEventDispatcher} is the sole poll consumer; the
 * kernel {@code visible} bit is the only dispatch authority. Suppressed ({@code visible=0})
 * BYTES events must invalidate the code-unit cache without firing a product event (#16
 * residual 1), and a kernel RESTORED that follows a Java-side
 * {@code setEventsEnabled(true)} must not reach listeners a second time (§6.2).
 * <p>
 * Scaffold note (deviation from the LS-1 split {@code MemoryEventDispatchNativeTest}):
 * this test uses the program's own {@link ProgramDB#getMemory()} manager, so the blocks
 * created here are the ones {@code CodeManager.checkValidAddressRange} (via
 * {@code program.getMemory()}) and the code cache observe; a detached second
 * {@code MemoryMapDB} would make seeding fail with "Insufficient memory". Product event
 * counting likewise uses a real {@link DomainObjectListener}: the Java-side RESTORED is
 * delivered straight to the change support, bypassing any {@code fireEvent} override, so
 * only a real listener sees both the Java RESTORED and a (wrongly) re-fired kernel one.
 * Counts are taken after {@code flushEvents()}.
 */
public class NativeEventDispatcherTest extends AbstractGenericTest {

	private static final String SWITCH = "ghidra.db.nativeMem.enabled";
	private static final String TABLE_SWITCH = "ghidra.db.nativeTable.enabled";
	private static final String CODE_SWITCH = "ghidra.db.nativeCode.enabled";

	private static NativeMemoryView view;
	private static String ambientSwitch;
	private static String ambientTableSwitch;
	private static String ambientCodeSwitch;

	private final List<Env> envs = new ArrayList<>();

	/** Records every delivered program change record (the product listener view). */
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

	private static final class Env {
		ProgramDB program;
		MemoryMapDB mem;
		RecordingListener listener;
		AddressFactory addressFactory;
		Object owner;
		int ptxID;

		Address addr(long offset) {
			return addressFactory.getDefaultAddressSpace().getAddress(offset);
		}

		/** Records delivered to the listener so far (flushes pending delivery first). */
		List<DomainObjectChangeRecord> events() {
			program.flushEvents();
			synchronized (listener.records) {
				return new ArrayList<>(listener.records);
			}
		}

		List<DomainObjectChangeRecord> events(ProgramEvent type) {
			List<DomainObjectChangeRecord> out = new ArrayList<>();
			for (DomainObjectChangeRecord r : events()) {
				if (r.getEventType() == type) {
					out.add(r);
				}
			}
			return out;
		}

		int restoredCount() {
			int n = 0;
			for (DomainObjectChangeRecord r : events()) {
				if (r.getEventType() == DomainObjectEvent.RESTORED) {
					n++;
				}
			}
			return n;
		}

		void clearEvents() {
			program.flushEvents();
			synchronized (listener.records) {
				listener.records.clear();
			}
		}

		Data cachedDataAt(long offset) {
			return program.getCodeManager().getDefinedDataAt(addr(offset));
		}

		Instruction cachedInstructionAt(long offset) {
			return program.getCodeManager().getInstructionAt(addr(offset));
		}

		void close() throws Exception {
			program.removeListener(listener);
			program.endTransaction(ptxID, true);
			program.release(owner);
		}
	}

	@BeforeClass
	public static void loadNativeView() {
		view = NativeMemoryView.tryLoad();
		assumeTrue("native memory kernel is not available", view != null);
		ambientSwitch = System.getProperty(SWITCH);
		ambientTableSwitch = System.getProperty(TABLE_SWITCH);
		ambientCodeSwitch = System.getProperty(CODE_SWITCH);
	}

	@Before
	public void setUp() {
		MemoryMapDB.setMappedOracleForTests(true);
	}

	@After
	public void tearDown() throws Exception {
		for (Env env : envs) {
			env.close();
		}
		envs.clear();
		MemoryMapDB.setMappedOracleForTests(false);
		if (ambientSwitch == null) {
			System.clearProperty(SWITCH);
		}
		else {
			System.setProperty(SWITCH, ambientSwitch);
		}
		if (ambientTableSwitch == null) {
			System.clearProperty(TABLE_SWITCH);
		}
		else {
			System.setProperty(TABLE_SWITCH, ambientTableSwitch);
		}
		if (ambientCodeSwitch == null) {
			System.clearProperty(CODE_SWITCH);
		}
		else {
			System.setProperty(CODE_SWITCH, ambientCodeSwitch);
		}
	}

	private Env open() throws Exception {
		System.setProperty(SWITCH, "true");
		System.setProperty(TABLE_SWITCH, "true");
		// NativeCodeAdapter.instruction(row) instantiates a fresh InstructionDB once the
		// cached object is invalidated; the Java cache path refreshes the same instance in
		// place. Enable the projection so the identity assertion matches
		// CodeManagerTest.testMemoryChangedInvalidatesCachedInstruction.
		System.setProperty(CODE_SWITCH, "true");
		Language language =
			DefaultLanguageService.getLanguageService().getLanguage(new LanguageID("Toy:BE:64:default"));
		CompilerSpec compilerSpec = language.getDefaultCompilerSpec();
		Env env = new Env();
		env.owner = this;
		env.program = new ProgramDB("Native", language, compilerSpec, this);
		env.ptxID = env.program.startTransaction("test");
		env.addressFactory = language.getAddressFactory();

		// The blocks must live in the program's own memory manager: CodeManager validates
		// against program.getMemory(), and the code cache is invalidated through it.
		env.mem = env.program.getMemory();
		assertNotNull("program memory manager", env.mem);
		assumeTrue("native buffer manager is not active in this JVM",
			env.mem.getNativeBufferMgrHandle() != 0);

		env.listener = new RecordingListener();
		env.program.addListener(env.listener);
		envs.add(env);
		return env;
	}

	/** Seed one defined byte data unit and return it (the cached instance). */
	private Data seedData(Env e, long offset) throws Exception {
		Data data = e.program.getCodeManager().createCodeUnit(e.addr(offset),
			ByteDataType.dataType, 1);
		assertNotNull("seeded data unit", data);
		Data cached = e.cachedDataAt(offset);
		assertNotNull("cached data unit", cached);
		assertSame(data, cached); // cache hit: same instance on re-read
		return cached;
	}

	/**
	 * Seed an instruction the way {@code CodeManagerTest.testMemoryChangedInvalidatesCachedInstruction}
	 * does, and assert the next point-read is a cache hit (same instance).
	 * <p>
	 * {@link CodeManager#memoryChanged} bumps {@code CodeUnitCache.modificationCount} rather than
	 * evicting entries, and {@link NativeCodeAdapter#instruction(NativeCodeView.Inst)} deliberately
	 * reuses a cached object that can still {@code refresh()} itself. Observing the invalidate
	 * therefore needs a native row that changes across the modification (e.g. the block byte
	 * under the instruction), which is exactly what the write below does: the refetched instance
	 * has a different encoding/prototype. A defined-data unit built with the fixed
	 * {@code ByteDataType} refreshes back to the same object, so data identity is not a valid
	 * oracle here (see the green-run note in CONTRACT.md).
	 */
	private Instruction seedInstruction(Env e, long offset) throws Exception {
		// Defined code units do not exist on a fresh 0x55-filled block, so create one
		// by parsing (the CodeProjectionEquivalenceTest.parseStatic pattern) before
		// asserting the point-read cache hit. An earlier revision of this helper only
		// read, which is why the seed assertions failed with a null instruction.
		Address at = e.addr(offset);
		Listing listing = e.program.getListing();
		MemBuffer buf = new DumbMemBufferImpl(e.program.getMemory(), at);
		ProcessorContext context = new ProgramProcessorContext(e.program.getProgramContext(), at);
		InstructionPrototype proto = e.program.getLanguage().parse(buf, context, false);
		assertNotNull("parsed prototype", proto);
		listing.createInstruction(at, proto, buf, context, 0);
		Instruction inst = e.program.getCodeManager().getInstructionAt(at);
		assertNotNull("seeded instruction", inst);
		assertSame("instruction cache hit before write", inst, e.cachedInstructionAt(offset));
		return inst;
	}

	@Test
	public void testNormalNativeWriteInvalidatesCachedInstruction() throws Exception {
		Env e = open();
		MemoryBlock block = e.mem.createInitializedBlock("code", e.addr(0x1000), 64,
			(byte) 0x55, TaskMonitor.DUMMY, false);
		Instruction before = seedInstruction(e, 0x1000);
		assertNotNull(before);
		int modBefore = e.mem.getCodeUnitCacheModificationCount();
		e.clearEvents();

		// MemoryMapDB.checkRangeForInstructions refuses writes that overlap a defined
		// instruction, so mutate the immediately following byte (outside the 2-byte
		// seed instruction). The event is still a native BYTES write; the dispatcher
		// must invalidate the cache, which is the behavior under test.
		block.putByte(e.addr(0x1004), (byte) 0xf4);

		Instruction after = e.cachedInstructionAt(0x1000);
		assertNotNull("cached instruction after write", after);
		assertTrue("native byte write must invalidate the code-unit cache (generation bump)",
			e.mem.getCodeUnitCacheModificationCount() > modBefore);
		assertNotSame("native byte write must invalidate the cached instruction", before, after);
		assertEquals("visible write fires exactly one product event", 1,
			e.events(ProgramEvent.MEMORY_BYTES_CHANGED).size());
		assertNotNull("mnemonic after refresh", after.getMnemonicString());
	}

	@Test
	public void testSuppressedNativeWriteInvalidatesCacheWithoutProductEvent() throws Exception {
		Env e = open();
		MemoryBlock block = e.mem.createInitializedBlock("code", e.addr(0x1000), 64,
			(byte) 0x55, TaskMonitor.DUMMY, false);
		Instruction before = seedInstruction(e, 0x1000);
		int modBefore = e.mem.getCodeUnitCacheModificationCount();
		e.clearEvents();
		long manager = e.mem.getNativeBufferMgrHandle();

		// Kernel gate closed: the write's BYTES event is queued with visible=0.
		// Write just past the seeded instruction: overlapping a defined instruction is
		// rejected by MemoryMapDB.checkRangeForInstructions before any event is queued.
		assertEquals(0, view.eventsSetEnabled(manager, false));
		block.putByte(e.addr(0x1004), (byte) 0xf4);

		assertEquals("suppressed write fires no product event", 0,
			e.events(ProgramEvent.MEMORY_BYTES_CHANGED).size());
		assertTrue("#16 residual 1: suppressed write must still invalidate the cache",
			e.mem.getCodeUnitCacheModificationCount() > modBefore);
		assertNotSame("suppressed write invalidates the cached instruction", before,
			e.cachedInstructionAt(0x1000));

		// Reopen: exactly one RESTORED reaches the program (the kernel's, since the
		// Java gate was never toggled), and the suppressed BYTES event is not replayed.
		assertEquals(0, view.eventsSetEnabled(manager, true));
		block.putByte(e.addr(0x1020), (byte) 0x44);

		assertEquals("one restored from the kernel gate reopen", 1, e.restoredCount());
		assertEquals("only the reopened write's event is delivered", 1,
			e.events(ProgramEvent.MEMORY_BYTES_CHANGED).size());
	}

	@Test
	public void testJavaGateReopenRestoredIsNotDuplicatedByKernel() throws Exception {
		Env e = open();
		MemoryBlock block = e.mem.createInitializedBlock("code", e.addr(0x1000), 64,
			(byte) 0x55, TaskMonitor.DUMMY, false);
		e.clearEvents();
		long manager = e.mem.getNativeBufferMgrHandle();

		// Both gates closed, then Java reopens (§6.2): the Java RESTORED is the sole
		// product source; the kernel's own kind-9 must be consumed and dropped.
		assertEquals(0, view.eventsSetEnabled(manager, false));
		e.program.setEventsEnabled(false);
		e.clearEvents();

		e.program.setEventsEnabled(true);
		assertEquals("Java reopen fires exactly one product RESTORED", 1, e.restoredCount());

		// Reopening the kernel gate independently (as a non-ProgramDB caller could)
		// queues a kernel kind-9 after the Java RESTORED; the next dispatch must drop it.
		assertEquals(0, view.eventsSetEnabled(manager, true));
		block.putByte(e.addr(0x1010), (byte) 0x66); // write triggers the drain
		assertEquals("kernel RESTORED must not be delivered a second time", 1,
			e.restoredCount());
		assertEquals("the write's own bytes-changed is still delivered once", 1,
			e.events(ProgramEvent.MEMORY_BYTES_CHANGED).size());
	}

	@Test
	public void testNoKeyBytesEventDegradesToFullInvalidate() throws Exception {
		Env e = open();
		e.mem.createInitializedBlock("code", e.addr(0x1000), 64, (byte) 0x55,
			TaskMonitor.DUMMY, false);
		Instruction before = seedInstruction(e, 0x1000);
		int modBefore = e.mem.getCodeUnitCacheModificationCount();
		e.clearEvents();

		// A real NO_KEY BYTES event cannot be produced through the public write path
		// (the kernel always packs the written address), so exercise the §6.3 degrade
		// branch directly through the dispatcher's test seam with the exact sentinel
		// the kernel would carry (GN_EVENT_NO_KEY == Long.MIN_VALUE in addr1).
		NativeMemoryView.EventRecord noKey = new NativeMemoryView.EventRecord(0L,
			NativeMemoryView.GN_EV_MEM_BYTES_CHANGED, 1, 0L,
			NativeMemoryView.GN_EVENT_NO_KEY, 0L, 0, 1);
		NativeMemoryView.EventDetail noKeyDetail = new NativeMemoryView.EventDetail(0L,
			NativeMemoryView.GN_EVENT_NO_KEY, NativeMemoryView.GN_EVENT_NO_KEY, 0L, 0L);

		assertTrue("degrade path is handled (invalidate-only)",
			e.program.dispatchOneNativeEventForTests(noKey, noKeyDetail));
		assertEquals("degraded counter incremented exactly once", 1,
			e.program.getNativeEventDegradedCount());
		assertTrue("NO_KEY BYTES bumps the code-unit cache modification generation",
			e.mem.getCodeUnitCacheModificationCount() > modBefore);
		assertEquals("degrade path fires no product bytes-changed event", 0,
			e.events(ProgramEvent.MEMORY_BYTES_CHANGED).size());

		// Missing detail (memEventDetail == null) takes the same degrade path.
		int modBefore2 = e.mem.getCodeUnitCacheModificationCount();
		Instruction before2 = e.cachedInstructionAt(0x1000);
		assertNotNull(before2);
		assertTrue(e.program.dispatchOneNativeEventForTests(noKey, null));
		assertEquals("degraded counter incremented again", 2,
			e.program.getNativeEventDegradedCount());
		assertTrue("no-detail BYTES also bumps the cache generation",
			e.mem.getCodeUnitCacheModificationCount() > modBefore2);
		assertEquals("no product event on the no-detail degrade either", 0,
			e.events(ProgramEvent.MEMORY_BYTES_CHANGED).size());
	}
}

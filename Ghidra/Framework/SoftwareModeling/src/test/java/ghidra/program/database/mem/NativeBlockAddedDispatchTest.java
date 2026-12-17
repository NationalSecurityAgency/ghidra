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

import java.io.ByteArrayInputStream;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import org.junit.*;

import db.DBHandle;
import db.NativeMemoryView;
import generic.test.AbstractGenericTest;
import ghidra.framework.model.DomainObjectChangeRecord;
import ghidra.framework.model.DomainObjectChangedEvent;
import ghidra.framework.model.DomainObjectEvent;
import ghidra.framework.model.DomainObjectListener;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressFactory;
import ghidra.program.model.lang.*;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.util.DefaultLanguageService;
import ghidra.program.util.ProgramEvent;
import ghidra.util.Lock;
import ghidra.util.task.TaskMonitor;

/**
 * C11/E0 regression: a block created through the kernel add-block route publishes exactly one
 * {@code MEMORY_BLOCK_ADDED} (kind 11) fact, and the dispatcher must consume every fact that
 * fact's handler appends (the tree projection writes {@code Trees}/{@code Fragment} rows) before
 * it returns. The pre-fix drain stopped as soon as a poll came back with fewer events than the
 * poll cap, which left the projection's facts queued after every creation (13 facts per block).
 * <p>
 * The production shape is used throughout: a real {@link ProgramDB} whose
 * {@code getMemory()} is the {@link MemoryMapDB} under test, so the memory tables and the
 * {@code ADDRESS MAP} table live on one {@link DBHandle} and the kernel row writer accepts the
 * block. The scratch case at the end shows the shape difference (memory tables on a detached
 * handle, address map on the program's) - there the shell falls back to the Java row writer, so
 * no kernel block-added fact exists at all.
 * <p>
 * Counts are asserted exactly (one block-added and one RESTORED per creation, five of each per
 * listener after {@code flushEvents()}); "at least once" is not used anywhere.
 */
public class NativeBlockAddedDispatchTest extends AbstractGenericTest {

	private static final String MEM_SWITCH = "ghidra.db.nativeMem.enabled";
	private static final String TABLE_SWITCH = "ghidra.db.nativeTable.enabled";
	private static final String MAX_BATCHES_PROPERTY = "ghidra.db.native.dispatch.maxBatches";

	/**
	 * Row facts the block-added handler appends through the tree projection
	 * ({@code Trees}/{@code Fragment} rows). This is exactly the residue the pre-fix
	 * short-batch break left behind after every creation.
	 */
	private static final int TREE_PROJECTION_FACTS = 13;

	/**
	 * Row facts (kinds 1-8) the kernel add-block call queues per block shape, before the one
	 * kind-11 fact: {@code Memory Blocks} / {@code Sub Memory Blocks} row writes plus the
	 * address-map rows of the block range (the first block also creates the address-map rows
	 * its range needs). Pinned by this test so the unhandled accounting is exact; a kernel
	 * change to the row-write count must be reflected here.
	 */
	private static final int[] KERNEL_ROW_FACTS = { 7, 4, 4, 4, 4 };

	private static NativeMemoryView view;
	private static String ambientMemSwitch;
	private static String ambientTableSwitch;
	private static String ambientMaxBatches;

	private final List<Env> envs = new ArrayList<>();

	/** Captures the synchronous product-event view ({@code setChanged}/{@code fireEvent}). */
	private static final class RecordingProgram extends ProgramDB {
		final List<DomainObjectChangeRecord> events =
			Collections.synchronizedList(new ArrayList<>());

		RecordingProgram(String name, Language language, CompilerSpec compilerSpec, Object consumer)
				throws java.io.IOException {
			super(name, language, compilerSpec, consumer);
		}

		@Override
		public void fireEvent(DomainObjectChangeRecord ev) {
			if (events != null) { // super constructors run before field initializers
				events.add(ev);
			}
			super.fireEvent(ev);
		}
	}

	/** The asynchronous listener view, counted after {@code flushEvents()}. */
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
		RecordingProgram program;
		MemoryMapDB mem;
		RecordingListener listener;
		AddressFactory addressFactory;
		Object owner;
		int ptxID;

		Address addr(long offset) {
			return addressFactory.getDefaultAddressSpace().getAddress(offset);
		}

		/** Facts still queued for this manager; the drain must always end with zero. */
		int queuedFacts() {
			int[] count = new int[1];
			assertEquals(0, view.eventCount(mem.getNativeBufferMgrHandle(), count, false));
			return count[0];
		}

		List<DomainObjectChangeRecord> syncEvents() {
			synchronized (program.events) {
				return new ArrayList<>(program.events);
			}
		}

		int syncCount(ProgramEvent type) {
			int n = 0;
			for (DomainObjectChangeRecord r : syncEvents()) {
				if (r.getEventType() == type) {
					n++;
				}
			}
			return n;
		}

		int syncRestoredCount() {
			int n = 0;
			for (DomainObjectChangeRecord r : syncEvents()) {
				if (r.getEventType() == DomainObjectEvent.RESTORED) {
					n++;
				}
			}
			return n;
		}

		List<DomainObjectChangeRecord> listenerEvents() {
			program.flushEvents();
			synchronized (listener.records) {
				return new ArrayList<>(listener.records);
			}
		}

		int listenerCount(ProgramEvent type) {
			int n = 0;
			for (DomainObjectChangeRecord r : listenerEvents()) {
				if (r.getEventType() == type) {
					n++;
				}
			}
			return n;
		}

		int listenerRestoredCount() {
			int n = 0;
			for (DomainObjectChangeRecord r : listenerEvents()) {
				if (r.getEventType() == DomainObjectEvent.RESTORED) {
					n++;
				}
			}
			return n;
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
		ambientMemSwitch = System.getProperty(MEM_SWITCH);
		ambientTableSwitch = System.getProperty(TABLE_SWITCH);
		ambientMaxBatches = System.getProperty(MAX_BATCHES_PROPERTY);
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
		restore(MEM_SWITCH, ambientMemSwitch);
		restore(TABLE_SWITCH, ambientTableSwitch);
		restore(MAX_BATCHES_PROPERTY, ambientMaxBatches);
	}

	private static void restore(String property, String ambient) {
		if (ambient == null) {
			System.clearProperty(property);
		}
		else {
			System.setProperty(property, ambient);
		}
	}

	private Env open() throws Exception {
		System.setProperty(MEM_SWITCH, "true");
		System.setProperty(TABLE_SWITCH, "true");
		Language language = DefaultLanguageService.getLanguageService()
				.getLanguage(new LanguageID("Toy:BE:64:default"));
		CompilerSpec compilerSpec = language.getDefaultCompilerSpec();
		Env env = new Env();
		env.owner = this;
		env.program = new RecordingProgram("NativeBlockAdded", language, compilerSpec, this);
		env.ptxID = env.program.startTransaction("test");
		env.addressFactory = language.getAddressFactory();

		// The production shape: the program's own memory manager owns the memory tables, so
		// the kernel add-block call finds the ADDRESS MAP rows on the same handle.
		env.mem = env.program.getMemory();
		assertNotNull("program memory manager", env.mem);
		assumeTrue("native buffer manager is not active in this JVM",
			env.mem.getNativeBufferMgrHandle() != 0);

		env.listener = new RecordingListener();
		env.program.addListener(env.listener);
		envs.add(env);
		return env;
	}

	/** The five handle conditions the kernel add-block route needs, for failure messages. */
	private static String kernelRouteConditions(Env env, MemoryMapDBAdapterV3Base v3)
			throws Exception {
		int[] queued = new int[1];
		long manager = env.mem.getNativeBufferMgrHandle();
		int status = view.eventCount(manager, queued, false);
		return "view=" + (env.mem.getNativeViewHandle() != null) + " manager=" + manager +
			" blocksTable=" + v3.nativeBlocksTableHandle() + " subsTable=" +
			v3.nativeSubsTableHandle() + " addrMapTable=" + v3.getAddressMapTableForTests() +
			" eventCount(status=" + status + ", queued=" + queued[0] + ")";
	}

	/**
	 * Five production-shape creations (buffered / FileBytes / uninitialized / bit-mapped /
	 * byte-mapped), each through the kernel add-block route: exactly one block-added fact per
	 * creation, no fact left queued, and no suppressed/dropped/unhandled block-added fact.
	 */
	@Test
	public void testFiveProductionShapeBlocksDispatchExactlyOnce() throws Exception {
		Env e = open();
		assertSame("the program's own memory manager is under test", e.program.getMemory(), e.mem);
		MemoryMapDBAdapter adapter = e.mem.getAdapterForTests();
		assertNotNull("memory map adapter", adapter);
		assertTrue("V3 adapter", adapter instanceof MemoryMapDBAdapterV3Base);
		MemoryMapDBAdapterV3Base v3 = (MemoryMapDBAdapterV3Base) adapter;
		assertNotNull("the memory tables and the ADDRESS MAP table share the program's DBHandle: " +
			kernelRouteConditions(e, v3), v3.getAddressMapTableForTests());
		// The program construction queues row facts of its own (table creation); drain them so
		// every count below belongs to one creation.
		assertEquals("the baseline drain finds no block-added fact",
			0, e.program.dispatchNativeEvents());
		assertEquals("no fact is queued before the first creation", 0, e.queuedFacts());

		FileBytes fileBytes = e.mem.createFileBytes("fb", 0, 64,
			new ByteArrayInputStream(new byte[64]), TaskMonitor.DUMMY);

		String[] names =
			{ "buffered", "fileBytes", "uninitialized", "bitMapped", "byteMapped" };
		long[] starts = { 0x1000, 0x2000, 0x3000, 0x4000, 0x5000 };

		for (int i = 0; i < names.length; i++) {
			String where = "creation " + (i + 1) + " (" + names[i] + ")";
			long unhandledBefore = e.program.getNativeEventUnhandledKindCount();
			long suppressedBefore = e.program.getNativeEventSuppressedCount();
			long droppedBefore = e.program.getNativeEventDroppedDetailCount();
			int addedBefore = e.syncCount(ProgramEvent.MEMORY_BLOCK_ADDED);
			int restoredBefore = e.syncRestoredCount();

			MemoryBlock block = switch (i) {
				case 0 -> e.mem.createInitializedBlock(names[i], e.addr(starts[i]), 32, (byte) 0x11,
					TaskMonitor.DUMMY, false);
				case 1 -> e.mem.createInitializedBlock(names[i], e.addr(starts[i]), fileBytes, 0, 16,
					false);
				case 2 -> e.mem.createUninitializedBlock(names[i], e.addr(starts[i]), 16, false);
				case 3 -> e.mem.createBitMappedBlock(names[i], e.addr(starts[i]), e.addr(0x1000), 16,
					false);
				default -> e.mem.createByteMappedBlock(names[i], e.addr(starts[i]), e.addr(0x1000),
					16, false);
			};
			assertNotNull(where + " created a block", block);

			assertTrue(where + " must write its rows through gn_mem_struct_add_block: " +
				kernelRouteConditions(e, v3), v3.lastCreateWentThroughKernel());
			assertEquals(where + ": exactly one MEMORY_BLOCK_ADDED (synchronous setChanged view)",
				1, e.syncCount(ProgramEvent.MEMORY_BLOCK_ADDED) - addedBefore);
			assertEquals(where + ": exactly one RESTORED (synchronous setChanged view)", 1,
				e.syncRestoredCount() - restoredBefore);
			assertEquals(where + ": the drain must consume every fact (the pre-fix short-batch " +
				"break left 13 queued)", 0, e.queuedFacts());
			assertEquals(where + ": no handled fact may be dropped", 0,
				e.program.getNativeEventDroppedDetailCount() - droppedBefore);
			assertEquals(where + ": nothing may be suppressed", 0,
				e.program.getNativeEventSuppressedCount() - suppressedBefore);
			// The queue of this creation held KERNEL_ROW_FACTS row facts and one kind-11 fact;
			// the drain routed the kind-11 fact (the product event above) and, with it, the
			// tree projection's row facts. The unhandled bucket therefore grows by the row
			// facts plus the projection only - a kind-11 fact in it would break both numbers.
			assertEquals(where + ": kind 11 is dispatched, never unhandled (unhandled = kernel " +
				"row facts + tree projection facts)",
				KERNEL_ROW_FACTS[i] + TREE_PROJECTION_FACTS,
				e.program.getNativeEventUnhandledKindCount() - unhandledBefore);
		}

		// Asynchronous listener view: five of each after the flush, one per creation.
		assertEquals("one delivered MEMORY_BLOCK_ADDED per creation", 5,
			e.listenerCount(ProgramEvent.MEMORY_BLOCK_ADDED));
		assertEquals("one delivered RESTORED per creation", 5, e.listenerRestoredCount());

		// A second drain finds nothing: no fact (and in particular no kind-11 fact) was left.
		long unhandledAfter = e.program.getNativeEventUnhandledKindCount();
		assertEquals("a second drain must find nothing to dispatch", 0,
			e.program.dispatchNativeEvents());
		assertEquals("the second drain must not add an unhandled kind", unhandledAfter,
			e.program.getNativeEventUnhandledKindCount());
		assertEquals("the kernel queue is empty after the second drain", 0, e.queuedFacts());
	}

	/**
	 * Shape difference, not a kernel defect: when the memory tables live on a detached
	 * {@link DBHandle} and the address map belongs to the program (the LS-1 scratch harness),
	 * there is no {@code ADDRESS MAP} table on the memory handle. The adapter's kernel route
	 * refuses to run ({@code lastCreateWentThroughKernel()} stays false), the shell fires the
	 * Java block-added notification itself, and the queue holds no kind-11 fact to dispatch.
	 */
	@Test
	public void testScratchShapeWithoutAddressMapTableFallsBackToJavaRows() throws Exception {
		Env e = open();
		MemoryMapDBAdapterV3Base programAdapter =
			(MemoryMapDBAdapterV3Base) e.mem.getAdapterForTests();
		assertNotNull("the production shape owns an ADDRESS MAP table on the memory handle",
			programAdapter.getAddressMapTableForTests());

		DBHandle handle = new DBHandle();
		assumeTrue("native buffer manager is not active for a detached handle",
			handle.getNativeBufferMgrHandle() != 0);
		long txID = handle.startTransaction();
		try {
			MemoryMapDB scratch =
				new MemoryMapDB(handle, e.program.getAddressMap(), true, new Lock("Test"));
			MemoryMapDBAdapter adapter = new MemoryMapDBAdapterV3(handle, scratch, 16, true);
			scratch.init(adapter, new FileBytesAdapterV0(handle, true));
			scratch.setDomainObject(e.program);
			MemoryMapDBAdapterV3Base v3 = (MemoryMapDBAdapterV3Base) scratch.getAdapterForTests();

			assertNull("the address map is on the program's handle, not on the memory handle",
				v3.getAddressMapTableForTests());
			assertTrue("the kernel itself is available (view bound, manager live)",
				scratch.getNativeViewHandle() != null &&
					handle.getNativeBufferMgrHandle() != 0);

			int addedBefore = e.syncCount(ProgramEvent.MEMORY_BLOCK_ADDED);
			int restoredBefore = e.syncRestoredCount();
			MemoryBlock block = scratch.createInitializedBlock("scratch", e.addr(0x1000), 16,
				(byte) 0x22, TaskMonitor.DUMMY, false);
			assertNotNull("scratch block", block);
			assertFalse("no address-map rows on the memory handle: the Java row writer ran",
				v3.lastCreateWentThroughKernel());
			assertEquals("the shell fires the one block-added notification itself", 1,
				e.syncCount(ProgramEvent.MEMORY_BLOCK_ADDED) - addedBefore);
			assertEquals("the shell fires the one RESTORED itself", 1,
				e.syncRestoredCount() - restoredBefore);

			// No kind-11 fact exists on this manager: the drain delivers nothing, and the
			// remaining facts are only the Java row writes' own events (kinds 1-8).
			assertEquals("no kernel block-added fact in the scratch shape", 0,
				e.program.dispatchNativeEvents(scratch));
			int[] queued = new int[1];
			assertEquals(0, view.eventCount(handle.getNativeBufferMgrHandle(), queued, false));
			assertEquals("the scratch queue is drained", 0, queued[0]);
		}
		finally {
			handle.endTransaction(txID, true);
			handle.close();
		}
	}

	/**
	 * A drain that reaches the batch bound with facts still queued fails loudly instead of
	 * returning with a non-empty queue. With the bound pinned to one round, the first creation's
	 * drain delivers its single block-added fact, appends the tree projection's facts and then
	 * has to stop - the exception names the rounds, the deliveries and the residue.
	 */
	@Test
	public void testDrainBatchLimitFailsLoudlyWithFactsQueued() throws Exception {
		Env e = open();
		System.setProperty(MAX_BATCHES_PROPERTY, "1");
		assertEquals("the baseline drain finds no block-added fact",
			0, e.program.dispatchNativeEvents());

		IllegalStateException ex = assertThrows(IllegalStateException.class,
			() -> e.mem.createInitializedBlock("limited", e.addr(0x1000), 32, (byte) 0x33,
				TaskMonitor.DUMMY, false));
		String message = ex.getMessage();
		assertNotNull("the failure must carry a message", message);
		assertTrue("message names the rounds: " + message, message.contains("batches=1"));
		assertTrue("message names the deliveries: " + message, message.contains("delivered=1"));
		assertTrue("message names the residue: " + message,
			message.contains("remaining=" + TREE_PROJECTION_FACTS));
		assertEquals("the residue is still queued after the failure", TREE_PROJECTION_FACTS,
			e.queuedFacts());
	}

	/** A malformed or non-positive override keeps the default bound; an empty queue is fine. */
	@Test
	public void testInvalidBatchLimitFallsBackToTheDefault() throws Exception {
		Env e = open();
		int before = e.program.dispatchNativeEvents();
		System.setProperty(MAX_BATCHES_PROPERTY, "not-a-number");
		assertEquals("malformed override keeps the default bound", before,
			e.program.dispatchNativeEvents());
		System.setProperty(MAX_BATCHES_PROPERTY, "-5");
		assertEquals("non-positive override keeps the default bound", before,
			e.program.dispatchNativeEvents());
		assertEquals("the queue stays empty", 0, e.queuedFacts());
	}
}

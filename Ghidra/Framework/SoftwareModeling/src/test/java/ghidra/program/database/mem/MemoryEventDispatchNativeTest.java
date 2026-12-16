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
import java.util.List;

import org.junit.*;

import db.DBHandle;
import db.NativeMemoryView;
import generic.test.AbstractGenericTest;
import ghidra.framework.model.DomainObjectChangeRecord;
import ghidra.framework.model.DomainObjectEvent;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressFactory;
import ghidra.program.model.lang.*;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.util.DefaultLanguageService;
import ghidra.program.util.ProgramChangeRecord;
import ghidra.program.util.ProgramEvent;
import ghidra.util.Lock;
import ghidra.util.task.TaskMonitor;

/**
 * T1 LS-1 D1 unit 8: the U7 kernel memory events (removed / changed / split / joined /
 * bytes-changed / restored) are replayed through the existing product event methods,
 * each exactly once, with the parameters the kernel recorded. Suppressed events
 * ({@code visible=0}) must never reach the program.
 */
public class MemoryEventDispatchNativeTest extends AbstractGenericTest {

	private static final String SWITCH = "ghidra.db.nativeMem.enabled";
	private static final String TABLE_SWITCH = "ghidra.db.nativeTable.enabled";

	private static NativeMemoryView view;
	private static String ambientSwitch;
	private static String ambientTableSwitch;

	private final List<Env> envs = new ArrayList<>();

	/** Records every program event synchronously, before the async change support. */
	private static final class RecordingProgram extends ProgramDB {
		final List<DomainObjectChangeRecord> events = new ArrayList<>();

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

	private static final class Env {
		ProgramDB program;
		DBHandle handle;
		int ptxID;
		long txID;
		MemoryMapDB mem;
		AddressFactory addressFactory;
		Object owner;

		Address addr(long offset) {
			return addressFactory.getDefaultAddressSpace().getAddress(offset);
		}

		List<DomainObjectChangeRecord> events() {
			return ((RecordingProgram) program).events;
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
			events().clear();
		}

	/**
	 * Number of kernel events still queued. {@code visibleOnly=false} counts all events:
	 * the visible ones must be consumed by dispatch, and E0 additionally consumes
	 * suppressed BYTES events (invalidate-only, §6.3) rather than leaving them queued.
	 */
	int visibleEventCount() {
		int[] n = new int[1];
		assertEquals(0, view.eventCount(mem.getNativeBufferMgrHandle(), n, false));
		return n[0];
	}

		void close() throws Exception {
			program.endTransaction(ptxID, true);
			handle.endTransaction(txID, true);
			handle.close();
			program.release(owner);
		}
	}

	@BeforeClass
	public static void loadNativeView() {
		view = NativeMemoryView.tryLoad();
		assumeTrue("native memory kernel is not available", view != null);
		ambientSwitch = System.getProperty(SWITCH);
		ambientTableSwitch = System.getProperty(TABLE_SWITCH);
	}

	@Before
	public void setUp() {
		// C2e: writer routing (like reads) goes through the Java walk while the mapped
		// oracle flag is on; this class exercises the kernel write/dispatch path, so the
		// flag stays off here (the switch-off oracle Env still uses setStructureOracleForTests).
	}

	@After
	public void tearDown() throws Exception {
		for (Env env : envs) {
			env.close();
		}
		envs.clear();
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
	}

	private Env open(boolean nativeOn) throws Exception {
		System.setProperty(SWITCH, nativeOn ? "true" : "false");
		System.setProperty(TABLE_SWITCH, nativeOn ? "true" : "false");
		Language language =
			DefaultLanguageService.getLanguageService().getLanguage(new LanguageID("Toy:BE:64:default"));
		CompilerSpec compilerSpec = language.getDefaultCompilerSpec();
		Env env = new Env();
		env.owner = this;
		env.program = new RecordingProgram(nativeOn ? "Native" : "Oracle", language, compilerSpec, this);
		env.ptxID = env.program.startTransaction("test");
		env.addressFactory = language.getAddressFactory();

		env.handle = new DBHandle();
		assumeTrue("native buffer manager is not active in this JVM",
			env.handle.getNativeBufferMgrHandle() != 0);
		env.txID = env.handle.startTransaction();

		env.mem = new MemoryMapDB(env.handle, env.program.getAddressMap(), true, new Lock("Test"));
		env.mem.setStructureOracleForTests(MemBlockStructureOracle.INSTANCE);
		MemoryMapDBAdapter adapter = new MemoryMapDBAdapterV3(env.handle, env.mem, 16, true);
		env.mem.init(adapter, new FileBytesAdapterV0(env.handle, true));
		env.mem.setDomainObject(env.program);
		envs.add(env);
		return env;
	}

	private static void assertAddress(Address expectedSpace, long expectedOffset, Address actual) {
		assertNotNull(actual);
		assertEquals("address space", expectedSpace.getAddressSpace().getSpaceID(),
			actual.getAddressSpace().getSpaceID());
		assertEquals("address offset", expectedOffset, actual.getOffset());
	}

	private static void assertSameValue(String where, Object expected, Object actual) {
		if (expected instanceof Address a && actual instanceof Address b) {
			assertEquals(where + " space", a.getAddressSpace().getSpaceID(),
				b.getAddressSpace().getSpaceID());
			assertEquals(where + " offset", a.getOffset(), b.getOffset());
		}
		else if (expected instanceof MemoryBlock a && actual instanceof MemoryBlock b) {
			assertEquals(where + " name", a.getName(), b.getName());
			assertEquals(where + " start", a.getStart().getOffset(), b.getStart().getOffset());
			assertEquals(where + " size", a.getSize(), b.getSize());
		}
		else {
			assertEquals(where + " (" + (expected == null ? "null" : expected.getClass().getName())
				+ " vs " + (actual == null ? "null" : actual.getClass().getName()) + ")", expected,
				actual);
		}
	}

	private static void assertSameEvents(String label, List<DomainObjectChangeRecord> expected,
			List<DomainObjectChangeRecord> actual) {
		assertEquals(label + " event count", expected.size(), actual.size());
		for (int i = 0; i < expected.size(); i++) {
			DomainObjectChangeRecord e = expected.get(i);
			DomainObjectChangeRecord a = actual.get(i);
			String where = label + " event[" + i + "]";
			assertEquals(where + " type", e.getEventType(), a.getEventType());
			if (e instanceof ProgramChangeRecord pe && a instanceof ProgramChangeRecord pa) {
				if (pe.getStart() == null) {
					assertNull(where + " start", pa.getStart());
				}
				else {
					assertAddress(pe.getStart(), pe.getStart().getOffset(), pa.getStart());
				}
				if (pe.getEnd() == null) {
					assertNull(where + " end", pa.getEnd());
				}
				else {
					assertAddress(pe.getEnd(), pe.getEnd().getOffset(), pa.getEnd());
				}
				assertSameValue(where + " old", pe.getOldValue(), pa.getOldValue());
				assertSameValue(where + " new", pe.getNewValue(), pa.getNewValue());
			}
		}
	}

	@Test
	public void testBytesChangedFiresOnceWithDecodedAddresses() throws Exception {
		Env e = open(true);
		MemoryBlock block = e.mem.createInitializedBlock("code", e.addr(0x1000), 32, (byte) 0x55,
			TaskMonitor.DUMMY, false);
		e.clearEvents();

		byte[] data = { 1, 2, 3, 4 };
		Address writeAddr = e.addr(0x1004);
		assertEquals(data.length, block.putBytes(writeAddr, data));

		// the kernel event was taken by the shell's dispatch, not left queued
		assertEquals("kernel event consumed by dispatch", 0, e.visibleEventCount());
		List<DomainObjectChangeRecord> changed = e.events(ProgramEvent.MEMORY_BYTES_CHANGED);
		assertEquals("one bytes-changed event per kernel write", 1, changed.size());
		ProgramChangeRecord rec = (ProgramChangeRecord) changed.get(0);
		// the decoded kernel addresses name the written range
		assertAddress(writeAddr, 0x1004, rec.getStart());
		assertAddress(writeAddr, 0x1004 + data.length - 1, rec.getEnd());
	}

	@Test
	public void testSuppressedEventsDoNotReachProgram() throws Exception {
		Env e = open(true);
		MemoryBlock block = e.mem.createInitializedBlock("code", e.addr(0x1000), 32, (byte) 0x55,
			TaskMonitor.DUMMY, false);
		e.clearEvents();
		long manager = e.mem.getNativeBufferMgrHandle();

		// close the kernel event gate, independently of the product's own gate
		assertEquals(0, view.eventsSetEnabled(manager, false));
		block.putBytes(e.addr(0x1000), new byte[] { 7, 7, 7, 7 });

		assertEquals("suppressed bytes-changed must not reach the program", 0,
			e.events(ProgramEvent.MEMORY_BYTES_CHANGED).size());
		assertEquals("no restored event while suppressed", 0, e.restoredCount());

		// the write itself reached the kernel: its event was queued invisible, but E0's
		// unified dispatcher consumes suppressed BYTES events (invalidate-only, §6.3)
		// instead of leaving them queued. Only this queue-residue assertion changes;
		// the product-event assertions below are untouched.
		int[] visible = new int[1];
		int[] all = new int[1];
		assertEquals(0, view.eventCount(manager, visible, true));
		assertEquals(0, view.eventCount(manager, all, false));
		assertEquals(0, visible[0]);
		assertEquals("E0 consumes the suppressed event (invalidate-only)", 0, all[0]);

		// opening the gate appends one RESTORED; the next write's dispatch delivers the
		// restored event once, then that write's own bytes-changed event, in that order
		assertEquals(0, view.eventsSetEnabled(manager, true));
		block.putBytes(e.addr(0x1010), new byte[] { 1, 2 });

		assertEquals("restored delivered once", 1, e.restoredCount());
		List<DomainObjectChangeRecord> changed = e.events(ProgramEvent.MEMORY_BYTES_CHANGED);
		assertEquals("only the second write is delivered", 1, changed.size());
		ProgramChangeRecord rec = (ProgramChangeRecord) changed.get(0);
		assertAddress(e.addr(0x1010), 0x1010, rec.getStart());
		assertAddress(e.addr(0x1010), 0x1011, rec.getEnd());

		int restoredIndex = -1;
		int changedIndex = -1;
		List<DomainObjectChangeRecord> allEvents = e.events();
		for (int i = 0; i < allEvents.size(); i++) {
			if (allEvents.get(i).getEventType() == DomainObjectEvent.RESTORED) {
				restoredIndex = i;
			}
			if (allEvents.get(i).getEventType() == ProgramEvent.MEMORY_BYTES_CHANGED) {
				changedIndex = i;
			}
		}
		assertTrue("RESTORED precedes the new bytes-changed", restoredIndex >= 0 &&
			changedIndex > restoredIndex);
	}

	@Test
	public void testSplitAndJoinEventOrder() throws Exception {
		Env nativeEnv = open(true);
		Env oracleEnv = open(false);

		MemoryBlock a = nativeEnv.mem.createInitializedBlock("a", nativeEnv.addr(0x1000), 64,
			(byte) 0x11, TaskMonitor.DUMMY, false);
		nativeEnv.mem.createInitializedBlock("b", nativeEnv.addr(0x2000), 32, (byte) 0x22,
			TaskMonitor.DUMMY, false);
		MemoryBlock oa = oracleEnv.mem.createInitializedBlock("a", oracleEnv.addr(0x1000), 64,
			(byte) 0x11, TaskMonitor.DUMMY, false);
		oracleEnv.mem.createInitializedBlock("b", oracleEnv.addr(0x2000), 32, (byte) 0x22,
			TaskMonitor.DUMMY, false);

		nativeEnv.clearEvents();
		oracleEnv.clearEvents();
		nativeEnv.mem.split(a, nativeEnv.addr(0x1020));
		oracleEnv.mem.split(oa, oracleEnv.addr(0x1020));
		assertEquals("split kernel event consumed by dispatch", 0, nativeEnv.visibleEventCount());
		assertSameEvents("split", oracleEnv.events(), nativeEnv.events());

		// join the two halves back
		MemoryBlock left = nativeEnv.mem.getBlock(nativeEnv.addr(0x1000));
		MemoryBlock right = nativeEnv.mem.getBlock(nativeEnv.addr(0x1020));
		MemoryBlock oleft = oracleEnv.mem.getBlock(oracleEnv.addr(0x1000));
		MemoryBlock oright = oracleEnv.mem.getBlock(oracleEnv.addr(0x1020));
		nativeEnv.clearEvents();
		oracleEnv.clearEvents();
		assertNotNull(nativeEnv.mem.join(left, right));
		assertNotNull(oracleEnv.mem.join(oleft, oright));
		assertEquals("join kernel event consumed by dispatch", 0, nativeEnv.visibleEventCount());
		assertSameEvents("join", oracleEnv.events(), nativeEnv.events());
	}

	/**
	 * D5 residual (object old/new restoration): the native convert commits queue kinds 13
	 * and 17. The dispatcher must resolve the block id carried by kind 13 to the current
	 * Java {@link MemoryBlock} object (the "old" value of MEMORY_BLOCK_CHANGED), not
	 * fabricate a value or leave the event to a direct fire. The oracle fires the same two
	 * events in the same order.
	 */
	@Test
	public void testConvertEventsCarryBlockObject() throws Exception {
		Env nativeEnv = open(true);
		Env oracleEnv = open(false);
		MemoryBlock nb = nativeEnv.mem.createInitializedBlock("blk", nativeEnv.addr(0x4000), 32,
			(byte) 0x44, TaskMonitor.DUMMY, false);
		MemoryBlock ob = oracleEnv.mem.createInitializedBlock("blk", oracleEnv.addr(0x4000), 32,
			(byte) 0x44, TaskMonitor.DUMMY, false);

		// initialized -> uninitialized: kind 13 then kind 17
		nativeEnv.clearEvents();
		oracleEnv.clearEvents();
		nativeEnv.mem.convertToUninitialized(nb);
		oracleEnv.mem.convertToUninitialized(ob);
		assertEquals("convert kernel events consumed by dispatch", 0,
			nativeEnv.visibleEventCount());
		assertSameEvents("convertToUninitialized", oracleEnv.events(), nativeEnv.events());
		List<DomainObjectChangeRecord> changed =
			nativeEnv.events(ProgramEvent.MEMORY_BLOCK_CHANGED);
		assertEquals("one block-changed event per convert", 1, changed.size());
		ProgramChangeRecord rec = (ProgramChangeRecord) changed.get(0);
		assertTrue("kind 13 old value is a MemoryBlock object",
			rec.getOldValue() instanceof MemoryBlock);
		assertSame("kind 13 old value is the current Java block object",
			nativeEnv.mem.getBlock(nativeEnv.addr(0x4000)), rec.getOldValue());
		assertNull("MEMORY_BLOCK_CHANGED carries no new value", rec.getNewValue());
		assertEquals("convert follows block-changed with bytes-changed", 1,
			nativeEnv.events(ProgramEvent.MEMORY_BYTES_CHANGED).size());

		// uninitialized -> initialized: the same two kinds, the block object again
		nativeEnv.clearEvents();
		oracleEnv.clearEvents();
		nativeEnv.mem.convertToInitialized(nativeEnv.mem.getBlock(nativeEnv.addr(0x4000)),
			(byte) 0x66);
		oracleEnv.mem.convertToInitialized(oracleEnv.mem.getBlock(oracleEnv.addr(0x4000)),
			(byte) 0x66);
		assertEquals("convert kernel events consumed by dispatch", 0,
			nativeEnv.visibleEventCount());
		assertSameEvents("convertToInitialized", oracleEnv.events(), nativeEnv.events());
		changed = nativeEnv.events(ProgramEvent.MEMORY_BLOCK_CHANGED);
		assertEquals(1, changed.size());
		rec = (ProgramChangeRecord) changed.get(0);
		assertTrue("kind 13 old value is a MemoryBlock object",
			rec.getOldValue() instanceof MemoryBlock);
		assertSame("kind 13 old value is the current Java block object",
			nativeEnv.mem.getBlock(nativeEnv.addr(0x4000)), rec.getOldValue());
	}

	/**
	 * D5 residual (object old/new restoration): the native remove commits kind 12 with the
	 * removed block's start address; the dispatcher restores that Address as the "old"
	 * value of MEMORY_BLOCK_REMOVED.
	 */
	@Test
	public void testRemoveEventCarriesOldStartAddress() throws Exception {
		Env nativeEnv = open(true);
		Env oracleEnv = open(false);
		MemoryBlock nb = nativeEnv.mem.createInitializedBlock("gone", nativeEnv.addr(0x5000), 32,
			(byte) 0x11, TaskMonitor.DUMMY, false);
		MemoryBlock ob = oracleEnv.mem.createInitializedBlock("gone", oracleEnv.addr(0x5000), 32,
			(byte) 0x11, TaskMonitor.DUMMY, false);

		nativeEnv.clearEvents();
		oracleEnv.clearEvents();
		nativeEnv.mem.removeBlock(nb, TaskMonitor.DUMMY);
		oracleEnv.mem.removeBlock(ob, TaskMonitor.DUMMY);
		assertEquals("remove kernel events consumed by dispatch", 0,
			nativeEnv.visibleEventCount());
		assertSameEvents("removeBlock", oracleEnv.events(ProgramEvent.MEMORY_BLOCK_REMOVED),
			nativeEnv.events(ProgramEvent.MEMORY_BLOCK_REMOVED));
		List<DomainObjectChangeRecord> removed =
			nativeEnv.events(ProgramEvent.MEMORY_BLOCK_REMOVED);
		assertEquals("one block-removed event per remove", 1, removed.size());
		ProgramChangeRecord rec = (ProgramChangeRecord) removed.get(0);
		assertTrue("kind 12 old value is an Address", rec.getOldValue() instanceof Address);
		assertAddress(nativeEnv.addr(0x5000), 0x5000, (Address) rec.getOldValue());
		assertNull("MEMORY_BLOCK_REMOVED carries no new value", rec.getNewValue());
	}

	/**
	 * D5 residual (object old/new restoration): the split event carries the original
	 * and the fresh block as its old/new values, and the joined event carries the
	 * absorbed block's start Address as old and the merged block as new. The
	 * dispatcher must resolve the kernel block ids to the current Java objects.
	 */
	@Test
	public void testSplitAndJoinEventsCarryBlockObjects() throws Exception {
		Env e = open(true);
		MemoryBlock a = e.mem.createInitializedBlock("a", e.addr(0x1000), 64, (byte) 0x11,
			TaskMonitor.DUMMY, false);
		e.clearEvents();
		e.mem.split(a, e.addr(0x1020));

		List<DomainObjectChangeRecord> split = e.events(ProgramEvent.MEMORY_BLOCK_SPLIT);
		assertEquals("one block-split event", 1, split.size());
		ProgramChangeRecord rec = (ProgramChangeRecord) split.get(0);
		assertSame("split old value is the original Java block object",
			e.mem.getBlock(e.addr(0x1000)), rec.getOldValue());
		assertSame("split new value is the fresh Java block object",
			e.mem.getBlock(e.addr(0x1020)), rec.getNewValue());

		MemoryBlock left = e.mem.getBlock(e.addr(0x1000));
		MemoryBlock right = e.mem.getBlock(e.addr(0x1020));
		e.clearEvents();
		assertNotNull(e.mem.join(left, right));

		List<DomainObjectChangeRecord> joined = e.events(ProgramEvent.MEMORY_BLOCKS_JOINED);
		assertEquals("one blocks-joined event", 1, joined.size());
		rec = (ProgramChangeRecord) joined.get(0);
		assertTrue("joined old value is an Address", rec.getOldValue() instanceof Address);
		assertAddress(e.addr(0x1020), 0x1020, (Address) rec.getOldValue());
		assertSame("joined new value is the merged Java block object",
			e.mem.getBlock(e.addr(0x1000)), rec.getNewValue());
	}

	/**
	 * C2b (A4, DA187 D-5): a native structure commit produces its product event only by
	 * the dispatcher consuming the queued kernel event. The shell must not fire a direct
	 * split/join/... branch alongside (or instead of) it: the counts equal the oracle and
	 * the queue is empty afterwards, so a direct-fire implementation would show a doubled
	 * event list or a leftover kernel event.
	 */
	@Test
	public void testNoDirectFireOnNativeCommit() throws Exception {
		Env nativeEnv = open(true);
		Env oracleEnv = open(false);

		MemoryBlock nb = nativeEnv.mem.createInitializedBlock("blk", nativeEnv.addr(0x1000), 64,
			(byte) 0x33, TaskMonitor.DUMMY, false);
		MemoryBlock ob = oracleEnv.mem.createInitializedBlock("blk", oracleEnv.addr(0x1000), 64,
			(byte) 0x33, TaskMonitor.DUMMY, false);
		// this scratch environment links the memory manager to the program by hand, so the
		// manager-scoped dispatch is the equivalent of the production program-level call
		nativeEnv.program.dispatchNativeEvents(nativeEnv.mem);
		nativeEnv.clearEvents();
		oracleEnv.clearEvents();

		long degradedBefore = nativeEnv.program.getNativeEventDegradedCount();
		long droppedDetailBefore = nativeEnv.program.getNativeEventDroppedDetailCount();
		assertEquals("no kernel structure event exists before the commit", 0,
			nativeEnv.visibleEventCount());

		nativeEnv.mem.split(nb, nativeEnv.addr(0x1020));
		oracleEnv.mem.split(ob, oracleEnv.addr(0x1020));

		assertEquals("the kernel event must be consumed by dispatch", 0,
			nativeEnv.visibleEventCount());
		// row events (kinds 1-8) queued by the native table writes are unhandled by design
		// (§5.2), so the unhandled counter is expected to grow; only those two counters
		// must stay put for the block-split event itself
		assertEquals("the dispatcher must not have degraded the kernel split event",
			degradedBefore, nativeEnv.program.getNativeEventDegradedCount());
		assertEquals("the dispatcher must not have lost the kernel split detail",
			droppedDetailBefore, nativeEnv.program.getNativeEventDroppedDetailCount());
		assertEquals("exactly one product split event", 1,
			nativeEnv.events(ProgramEvent.MEMORY_BLOCK_SPLIT).size());
		assertSameEvents("the native commit event must equal the oracle event",
			oracleEnv.events(), nativeEnv.events());
		assertEquals("a second dispatch after the commit must find nothing to replay", 0,
			nativeEnv.program.dispatchNativeEvents(nativeEnv.mem));
	}
}

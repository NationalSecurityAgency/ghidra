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
package ghidra.program.database;

import java.util.ArrayDeque;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;

import db.NativeMemoryView;
import ghidra.framework.model.DomainObjectChangeRecord;
import ghidra.framework.model.DomainObjectEvent;
import ghidra.program.database.mem.MemoryMapDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.util.ProgramEvent;

/**
 * E0 (§5/§6, DA182 O-A): the single consumer of the native kernel event queue for one
 * program. This class is the ONLY caller of {@link NativeMemoryView#pollEvents} in the
 * production tree ({@code MemoryMapDB.dispatchNativeEvents} delegates here); tests that
 * keep their own oracle polls are out of scope.
 * <p>
 * The kernel {@code gn_event.visible} bit is the sole dispatch authority: batches are
 * taken with {@code pollEvents(manager, 64, false)} (full view — a
 * {@code visibleOnly=true} poll would hide suppressed events entirely) and routed here
 * per event. No gate mirror is made: {@code DomainObjectAdapter.setEventsEnabled} and
 * the kernel {@code gn_events_set_enabled} are both untouched (DA182 O-A).
 * <p>
 * Routing by kernel kind (dispatch = the event reached a product/code path):
 * <ul>
 * <li>9 RESTORED — §6.2 dedup: if the Java side already fired its RESTORED
 * ({@link #noteJavaRestored()} was signalled by {@code ProgramDB.setEventsEnabled}),
 * this kernel copy is dropped (counted as suppressed, never re-fired); otherwise one
 * product RESTORED is fired.</li>
 * <li>17 BYTES_CHANGED — visible: the migrated handler
 * ({@code MemoryMapDB.fireBytesChanged}, invalidate-then-setChanged order unchanged).
 * Invisible ({@code visible=0}): invalidate-only via
 * {@code CodeManager.memoryChanged(addr,end)} — no {@code setChanged} (#16 residual 1).
 * No-address / no-detail: full invalidate-only via {@code memoryChanged(null,null)}
 * plus the degraded counter (#16 residual 2). Never silent.</li>
 * <li>12/13/15/16 block events — visible only: migrated handlers delegate to the
 * existing {@code fireBlock*} methods in {@code MemoryMapDB}. Invisible copies are
 * consumed and dropped (counted suppressed); they are never replayed as product
 * events after reopen (§6.3). Kind 11 (C11) is routed the same way now that the
 * kernel add-block path produces it; kind 14 never fires and keeps its
 * no-fire semantics.</li>
 * <li>everything else (1–8 row events, 10, 14 and any unknown kind) — no domain
 * handler exists: dropped but counted in {@link #unhandledKindCount()} (§5.2).</li>
 * </ul>
 * Every discard path increments an observable counter; nothing is dropped silently.
 * Handler-object misses (detail present but block/address unresolvable) are counted in
 * {@link #droppedDetailCount()} for the block kinds; for BYTES they take the §6.3
 * degraded path above. CODE kinds 18–20 are E1/E2 and intentionally have no handler
 * here yet, so they land in the unhandled counter rather than being fabricated.
 */
class NativeEventDispatcher {

	/** Maximum kernel events taken by one poll round (§5.3, keeps the U8 cap). */
	static final int EVENT_POLL_CAP = 64;

	/**
	 * Maximum number of poll rounds one drain may run. A drain ends when a poll comes back
	 * empty, but a handler may append facts of its own while the drain is running (the block
	 * added handler writes the tree projection, which queues row facts), so the round count is
	 * bounded: reaching the bound with facts still queued is an explicit failure, never a
	 * silent return with a non-empty queue.
	 */
	static final int MAX_DRAIN_BATCHES = 1024;

	/**
	 * Overrides {@link #MAX_DRAIN_BATCHES} for one JVM. A missing, malformed or non-positive
	 * value keeps the default.
	 */
	static final String MAX_DRAIN_BATCHES_PROPERTY = "ghidra.db.native.dispatch.maxBatches";

	/** A kind handler returns {@code true} when the event was delivered/handled. */
	@FunctionalInterface
	interface EventHandler {
		boolean handle(MemoryMapDB memory, NativeMemoryView.EventRecord event,
			NativeMemoryView.EventDetail detail);
	}

	private final ProgramDB program;
	private final Map<Integer, EventHandler> handlers = new HashMap<>();

	private final AtomicLong degradedCount = new AtomicLong();
	private final AtomicLong unhandledKindCount = new AtomicLong();
	private final AtomicLong droppedDetailCount = new AtomicLong();
	private final AtomicLong suppressedCount = new AtomicLong();

	/** §6.2: a Java-side RESTORED has been fired and not yet matched by a kernel kind 9. */
	private volatile boolean pendingJavaRestored;

	NativeEventDispatcher(ProgramDB program) {
		this.program = program;
		handlers.put(NativeMemoryView.GN_EV_MEM_BLOCK_ADDED, this::handleBlockAdded);
		handlers.put(NativeMemoryView.GN_EV_MEM_BLOCK_REMOVED, this::handleBlockRemoved);
		handlers.put(NativeMemoryView.GN_EV_MEM_BLOCK_CHANGED, this::handleBlockChanged);
		handlers.put(NativeMemoryView.GN_EV_MEM_BLOCK_SPLIT, this::handleBlockSplit);
		handlers.put(NativeMemoryView.GN_EV_MEM_BLOCKS_JOINED, this::handleBlocksJoined);
		handlers.put(NativeMemoryView.GN_EV_MEM_BYTES_CHANGED, this::handleBytesChanged);
	}

	/**
	 * Signals that the Java side fired its (authoritative) RESTORED product event.
	 * Called only from {@code ProgramDB.setEventsEnabled(true)} on the false→true
	 * transition, before {@code super} fires it (§6.2 rule 3, single-consume flag).
	 */
	void noteJavaRestored() {
		pendingJavaRestored = true;
	}

	/** @return number of BYTES events taken via the §6.3 no-address/no-detail degrade path. */
	long degradedCount() {
		return degradedCount.get();
	}

	/** @return number of events whose kind has no handler (dropped but counted, §5.2). */
	long unhandledKindCount() {
		return unhandledKindCount.get();
	}

	/** @return number of handled-kind events dropped because their detail could not be resolved. */
	long droppedDetailCount() {
		return droppedDetailCount.get();
	}

	/** @return number of events consumed without product delivery: kernel RESTORED copies
	 *         deduplicated against a Java RESTORED, plus invisible block/BYTES copies
	 *         handled invalidate-only (BYTES) or dropped (blocks). */
	long suppressedCount() {
		return suppressedCount.get();
	}

	/**
	 * Drain the whole kernel queue for this program's memory manager, routing every
	 * event by its {@code visible} bit. The sole production poll loop (§5.1): batches
	 * of {@link #EVENT_POLL_CAP} are taken with {@code visibleOnly=false} until a poll
	 * returns empty/null, so no queued event is left behind by a batch boundary.
	 * @return the number of events delivered to a product/code path (visible handled
	 *         events, plus invisible BYTES events taken invalidate-only); deduplicated
	 *         kernel RESTORED copies and unhandled kinds are not counted here
	 * @throws IllegalStateException when {@link #MAX_DRAIN_BATCHES} rounds ran and the
	 *         queue is still not empty
	 */
	int dispatchAll() {
		MemoryMapDB memory = program.getMemory();
		if (memory == null) {
			return 0;
		}
		return dispatchAll(memory);
	}

	/**
	 * Drain the kernel queue of the given manager, routing every event by its
	 * {@code visible} bit. The caller is the memory instance that queued the events
	 * ({@code MemoryMapDB.dispatchNativeEvents}); in production that is always
	 * {@code program.getMemory()}, but the LS-1 detached-map scaffold feeds a second
	 * manager through the same path. Handlers and detail lookups run against the given
	 * instance, never against the program's own manager.
	 * <p>
	 * Only an empty poll ends the drain ({@link #MAX_DRAIN_BATCHES} bounds the rounds so a
	 * handler that keeps appending facts fails loudly instead of looping).
	 * @param memory the memory instance whose kernel queue is drained
	 * @return the number of events delivered to a product/code path (visible handled
	 *         events, plus invisible BYTES events taken invalidate-only); deduplicated
	 *         kernel RESTORED copies and unhandled kinds are not counted here
	 * @throws IllegalStateException when {@link #MAX_DRAIN_BATCHES} rounds ran and the
	 *         queue is still not empty
	 */
	int dispatchAll(MemoryMapDB memory) {
		if (memory == null || !memory.isNativeMemoryRuntimeActive()) {
			return 0;
		}
		long manager = memory.getNativeBufferMgrHandle();
		NativeMemoryView view = memory.getNativeViewHandle();
		if (manager == 0 || view == null) {
			return 0;
		}
		int maxBatches = resolveMaxDrainBatches();
		int delivered = 0;
		int batches = 0;
		while (true) {
			List<NativeMemoryView.EventRecord> batch =
				view.pollEvents(manager, EVENT_POLL_CAP, false);
			if (batch == null || batch.isEmpty()) {
				break;
			}
			batches++;
			for (NativeMemoryView.EventRecord event : batch) {
				if (route(memory, view, manager, event)) {
					delivered++;
				}
			}
			if (batches >= maxBatches) {
				int remaining = queuedEventCount(view, manager);
				if (remaining > 0) {
					throw new IllegalStateException("native event drain stopped at the batch " +
						"limit with facts still queued: batches=" + batches + " maxBatches=" +
						maxBatches + " delivered=" + delivered + " remaining=" + remaining);
				}
				break;
			}
		}
		return delivered;
	}

	/** @return {@link #MAX_DRAIN_BATCHES}, or its positive override property value */
	private static int resolveMaxDrainBatches() {
		String value = System.getProperty(MAX_DRAIN_BATCHES_PROPERTY);
		if (value == null) {
			return MAX_DRAIN_BATCHES;
		}
		try {
			int parsed = Integer.parseInt(value.trim());
			return parsed > 0 ? parsed : MAX_DRAIN_BATCHES;
		}
		catch (NumberFormatException e) {
			return MAX_DRAIN_BATCHES;
		}
	}

	/** @return the number of facts still queued for the manager, or -1 when the query fails */
	private static int queuedEventCount(NativeMemoryView view, long manager) {
		int[] count = new int[1];
		return view.eventCount(manager, count, false) == 0 ? count[0] : -1;
	}

	private boolean route(MemoryMapDB memory, NativeMemoryView view, long manager,
			NativeMemoryView.EventRecord event) {
		int kind = event.type();
		boolean visible = event.visible() != 0;

		if (kind == NativeMemoryView.GN_EV_RESTORED) {
			return handleRestored(visible);
		}

		EventHandler handler = handlers.get(kind);
		if (handler == null) {
			// 1–8 row events, 10, 14 (never fires), 18–20 (E2 handles them at the
			// commit site) and any unknown kind: no domain handler here — drop but
			// count (§5.2).
			unhandledKindCount.incrementAndGet();
			return false;
		}

		// Detail is a query (never consumes); kinds 12/13/15/16/17 all carry one.
		NativeMemoryView.EventDetail detail =
			view.memEventDetail(manager, event.seq(), new int[1]);

		if (kind == NativeMemoryView.GN_EV_MEM_BYTES_CHANGED) {
			return handleBytesWithDetail(memory, event, detail, visible);
		}
		if (!visible) {
			// §6.3: suppressed block events are consumed and never replayed as product
			// events; they carry no cache-invalidate duty (unlike BYTES).
			suppressedCount.incrementAndGet();
			return false;
		}
		if (detail == null) {
			droppedDetailCount.incrementAndGet();
			return false;
		}
		if (handler.handle(memory, event, detail)) {
			return true;
		}
		droppedDetailCount.incrementAndGet();
		return false;
	}

	/** §6.2 single-sided RESTORED: the Java side is authoritative; never double-fire. */
	private boolean handleRestored(boolean visible) {
		if (!visible) {
			suppressedCount.incrementAndGet();
			return false;
		}
		if (pendingJavaRestored) {
			// The Java RESTORED already reached listeners; drop this kernel copy once.
			pendingJavaRestored = false;
			suppressedCount.incrementAndGet();
			return false;
		}
		program.fireEvent(new DomainObjectChangeRecord(DomainObjectEvent.RESTORED));
		return true;
	}

	private boolean handleBytesWithDetail(MemoryMapDB memory, NativeMemoryView.EventRecord event,
			NativeMemoryView.EventDetail detail, boolean visible) {
		Address addr = (detail == null) ? null
				: memory.decodeNativeEventAddressForDispatch(detail.addr1());
		if (addr == null) {
			// §6.3 / #16 residual 2: GN_EVENT_NO_KEY or missing detail — full
			// invalidate-only (memoryChanged ignores the range), counted degraded,
			// and no product event. Applies whether visible or suppressed: there is
			// no address to fire about either way.
			degradedCount.incrementAndGet();
			suppressedCount.incrementAndGet();
			program.getCodeManager().memoryChanged(null, null);
			return true;
		}
		if (!visible) {
			// §6.3 / #16 residual 1: invalidate-only, deliberately no setChanged and
			// no product event, but the code-unit cache must not go stale.
			suppressedCount.incrementAndGet();
			invalidateBytesRange(addr, event.len());
			return true;
		}
		return memory.fireBytesChangedAndReport(addr, event.len());
	}

	/** Mirror of the {@code fireBytesChanged} prelude: memoryChanged(addr, addr+len-1). */
	private void invalidateBytesRange(Address addr, int count) {
		Address end;
		try {
			end = addr.addNoWrap(count - 1);
		}
		catch (Exception e) {
			// Unresolvable range (overflow): fall back to the full invalidate rather
			// than silently skipping the cache duty.
			program.getCodeManager().memoryChanged(null, null);
			return;
		}
		program.getCodeManager().memoryChanged(addr, end);
	}

	// -- migrated block handlers (logic unchanged; objects resolved via the dispatching
	//    MemoryMapDB instance passed by the route, never via program.getMemory()) --

	private boolean handleBytesChanged(MemoryMapDB memory, NativeMemoryView.EventRecord event,
			NativeMemoryView.EventDetail detail) {
		// Unreachable via route() (BYTES is routed inline for the visible split);
		// kept as the registered visible-path delegate for completeness.
		return handleBytesWithDetail(memory, event, detail, event.visible() != 0);
	}

	private boolean handleBlockAdded(MemoryMapDB memory, NativeMemoryView.EventRecord event,
			NativeMemoryView.EventDetail detail) {
		// C11: the kernel wrote the block/sub rows and the address-map range, so the
		// shell only runs the object-side tail (tree projection + product events).
		MemoryBlock block = memory.findBlockByIdForDispatch(event.tableNum());
		if (block == null) {
			return false;
		}
		memory.fireBlockAddedFromNative(block);
		return true;
	}

	private boolean handleBlockRemoved(MemoryMapDB memory, NativeMemoryView.EventRecord event,
			NativeMemoryView.EventDetail detail) {
		Address addr = memory.decodeNativeEventAddressForDispatch(detail.addr1());
		if (addr == null) {
			return false;
		}
		memory.fireBlockRemovedFromNative(addr);
		return true;
	}

	private boolean handleBlockChanged(MemoryMapDB memory, NativeMemoryView.EventRecord event,
			NativeMemoryView.EventDetail detail) {
		MemoryBlock block = memory.findBlockByIdForDispatch(event.tableNum());
		if (block == null) {
			return false;
		}
		memory.fireBlockChangedFromNative(block);
		return true;
	}

	private boolean handleBlockSplit(MemoryMapDB memory, NativeMemoryView.EventRecord event,
			NativeMemoryView.EventDetail detail) {
		MemoryBlock original = memory.findBlockByIdForDispatch(detail.blockIdOld());
		MemoryBlock fresh = memory.findBlockByIdForDispatch(detail.blockIdNew());
		if (original == null || fresh == null) {
			return false;
		}
		memory.fireBlockSplitFromNative(original, fresh);
		return true;
	}

	private boolean handleBlocksJoined(MemoryMapDB memory, NativeMemoryView.EventRecord event,
			NativeMemoryView.EventDetail detail) {
		MemoryBlock merged = memory.findBlockByIdForDispatch(detail.blockIdNew());
		Address oldStart = memory.decodeNativeEventAddressForDispatch(detail.addr1());
		if (merged == null || oldStart == null) {
			return false;
		}
		memory.fireBlocksJoinedFromNative(merged, oldStart);
		return true;
	}

	/** One committed code fact located in the queue: the polled record and its detail. */
	record LocatedCodeEvent(NativeMemoryView.EventRecord event,
			NativeMemoryView.CodeEventDetail detail) {}

	private final ThreadLocal<ArrayDeque<LocatedCodeEvent>> locatedCodeEvents =
		ThreadLocal.withInitial(ArrayDeque::new);

	/**
	 * E2 (§7.2): locate the code event just committed by {@code ProgramDB.commitCodeFact}.
	 * The kernel export does not return the sequence (DA182 O-B), so single events are
	 * taken in production order until the one matching kind+table+key is found; earlier
	 * events are routed through the normal path. The matched record and its
	 * {@code gn_code_event_detail} are pushed for
	 * {@link #dispatchCodeEventNow(long, ProgramEvent, Address, Address)} in the same
	 * lock and thread.
	 * @return the event sequence, or {@link ProgramDB#SEQUENCE_UNAVAILABLE} when the
	 *         event cannot be located (never silently dropped: the caller falls back to
	 *         the Java path only before any fact was recorded)
	 */
	long locateCommittedCodeEvent(MemoryMapDB memory, NativeMemoryView view, long manager,
			int kind, long tableNum, long key) {
		for (int i = 0; i < EVENT_POLL_CAP * 8; i++) {
			List<NativeMemoryView.EventRecord> batch = view.pollEvents(manager, 1, false);
			if (batch == null || batch.isEmpty()) {
				return ProgramDB.SEQUENCE_UNAVAILABLE;
			}
			NativeMemoryView.EventRecord event = batch.get(0);
			if (event.type() != kind || event.tableNum() != tableNum || event.key() != key) {
				route(memory, view, manager, event);
				continue;
			}
			NativeMemoryView.CodeEventDetail detail =
				view.codeEventDetail(manager, event.seq(), new int[1]);
			if (detail == null) {
				return ProgramDB.SEQUENCE_UNAVAILABLE;
			}
			locatedCodeEvents.get().push(new LocatedCodeEvent(event, detail));
			return event.seq();
		}
		return ProgramDB.SEQUENCE_UNAVAILABLE;
	}

	/**
	 * E2 (§4.2/§7.3): deliver the located code event in the same write lock as the
	 * commit. The side-channel value must be present and match the event: an empty or
	 * mismatched stack, or a kind/event mismatch, parks the call with an exception
	 * rather than degrading to a null oldValue. An invisible event is consumed without
	 * product delivery and counted suppressed.
	 * @param seq sequence returned by {@code ProgramDB.commitCodeFact}
	 * @param event product event to fire when visible
	 * @param start event start address
	 * @param end event end address
	 */
	void dispatchCodeEventNow(long seq, ProgramEvent event, Address start, Address end) {
		LocatedCodeEvent located = locatedCodeEvents.get().poll();
		ProgramDB.CodeEventValue value = program.pollCodeEventValue();
		if (located == null || value == null || located.event().seq() != seq) {
			locatedCodeEvents.get().clear();
			throw new IllegalStateException(
				"native code event side channel mismatch for seq " + seq);
		}
		int expectedKind = switch (event) {
			case CODE_ADDED -> NativeMemoryView.GN_EV_CODE_BLOCK_ADDED;
			case CODE_REMOVED -> NativeMemoryView.GN_EV_CODE_RANGE_REMOVED;
			case CODE_REPLACED -> NativeMemoryView.GN_EV_CODE_ROW_REPLACED;
			default -> -1;
		};
		if (located.event().type() != expectedKind) {
			throw new IllegalStateException("native code event kind " + located.event().type() +
				" does not match " + event);
		}
		if (located.event().visible() == 0) {
			suppressedCount.incrementAndGet();
			return;
		}
		program.setChanged(event, start, end, value.oldValue(), value.newValue());
	}

	/**
	 * Test hook / E2 seam: route one already-polled record through the same visible
	 * split used by {@link #dispatchAll()} without touching the kernel queue. Package
	 * private; only the NO_KEY degrade path is exercised from tests (a real NO_KEY
	 * BYTES event cannot be produced through the public write path).
	 */
	boolean dispatchOneForTests(NativeMemoryView.EventRecord event,
			NativeMemoryView.EventDetail detail) {
		if (event.type() == NativeMemoryView.GN_EV_MEM_BYTES_CHANGED) {
			return handleBytesWithDetail(program.getMemory(), event, detail, event.visible() != 0);
		}
		if (event.type() == NativeMemoryView.GN_EV_RESTORED) {
			return handleRestored(event.visible() != 0);
		}
		EventHandler handler = handlers.get(event.type());
		if (handler == null) {
			unhandledKindCount.incrementAndGet();
			return false;
		}
		if (event.visible() == 0) {
			suppressedCount.incrementAndGet();
			return false;
		}
		if (detail == null || !handler.handle(program.getMemory(), event, detail)) {
			droppedDetailCount.incrementAndGet();
			return false;
		}
		return true;
	}
}

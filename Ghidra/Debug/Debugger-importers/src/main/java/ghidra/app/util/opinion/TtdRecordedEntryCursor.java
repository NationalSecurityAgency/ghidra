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
package ghidra.app.util.opinion;

import static ghidra.app.util.opinion.TtdExecutionPacketReader.*;

import java.io.File;
import java.io.IOException;
import java.util.*;

import ghidra.pcode.emu.*;
import ghidra.pcode.exec.*;
import ghidra.pcode.exec.PcodeExecutorStatePiece.Reason;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.lang.*;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.util.LittleEndianDataConverter;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * An intentionally bounded, single-thread cursor starting from a decoded 0x23 entry context.
 * The internal architecture contract currently supports only the observed Windows x64 profile.
 * Counter-timed replay delivers cache lines at candidate instruction counters,
 * retaining completed guest writes and stopping at conflicts or unhandled control events.
 * In that mode, LOCK-prefixed instructions execute with their architectural semantics; only the
 * SLEIGH LOCK/UNLOCK bus-lock marker userops are elided, and each elision is labelled in the
 * results after instruction success. Other userops, including operations modeled by the default
 * emulator library, stop the cursor with their op name unless validated recorded results apply.
 * No cross-thread schedule is reconstructed, and no result from
 * this cursor is imported as authoritative TTD state.
 */
final class TtdRecordedEntryCursor {
	private static final int MAX_STEPS = 4096;
	private static final int PROGRESS_STEP_MASK = 0x3f;
	private static final int MAX_SELECTED_INTERVALS = 8;
	private static final Set<Integer> PASSIVE_EXIT_SUBTYPES = Set.of(
		TtdMinorCounter.EXIT_SUBTYPE_0B, TtdMinorCounter.EXIT_SUBTYPE_0C,
		TtdMinorCounter.EXIT_SUBTYPE_0D);

	enum StopReason {
		BUDGET,
		MISSING_INPUT,
		MISSING_ENTRY_CACHE,
		EMULATION_ERROR,
		TIMING_BOUNDARY,
		MAJOR_COMPLETE,
		INPUT_CONFLICT,
		UNSUPPORTED_USEROP
	}

	record CounterInput(long fileOffset, int type, long minor, long address) {}

	record Step(int inferredOrdinal, long pc, Map<String, Long> registers,
			byte[] instructionBytes) {}

	/** Recorded result consumed instead of executing a native special operation. */
	record SpecialResult(long major, int minor, long pc, long instructionOffset,
			long registerOffset, String kind) {}

	record Sequence(List<Result> intervals, List<SpecialResult> specialResults) {}

	/**
	 * Single persistent processor, bounded by a total instruction budget and supplied exact
	 * interval markers. Only numerically adjacent majors on this stream may be crossed.
	 */
	static Sequence replaySequence(File run, TtdThreadContextReader.ThreadContext entry,
			Language language, int maxSteps, Set<Long> selectedMarkers, TaskMonitor monitor)
			throws IOException, CancelledException {
		TtdRecordedEntryArchitecture architecture = new TtdX64RecordedEntryArchitecture(language);
		Map<Long, TtdExecutionPacketReader.MajorInterval> intervals = new HashMap<>();
		TtdExecutionPacketReader.forEachMajorInterval(run, selectedMarkers, interval -> {
			if (interval.streamId() != entry.streamId()) {
				return;
			}
			if (intervals.size() >= MAX_SELECTED_INTERVALS ||
				intervals.putIfAbsent(interval.major(), interval) != null) {
				throw new IOException("Ambiguous or over-budget persistent TTD sequence");
			}
		}, monitor);
		List<Result> completed = new ArrayList<>();
		List<SpecialResult> specialResults = new ArrayList<>();
		var options = new ReplayOptions(maxSteps);
		Result last = new ReplaySession(run, entry, language, architecture, monitor, options)
				.replay(new Continuation(intervals, completed, specialResults));
		completed.add(last);
		return new Sequence(List.copyOf(completed), List.copyOf(specialResults));
	}

	private record Special(TtdExecutionPacketReader.MajorPacket instruction,
			TtdExecutionPacketReader.MajorPacket output, Map<String, Long> values) {}

	/**
	 * {@code lockElisions} lists the step ordinals whose instruction executed with its
	 * LOCK/UNLOCK bus-lock markers elided. The instruction's own p-code ran unmodified; only
	 * the marker userops, which carry no architectural state effect, were skipped.  This is
	 * exact for a single thread but asserts nothing about cross-thread atomic ordering. Both this
	 * list and {@code lockMarkerCount} describe completed instructions only and are informational,
	 * not counter-timing or budget inputs.
	 */
	record Result(int streamId, long initialMarkerMajor, long entryMajor,
			long entryPacketOffset, long initialMarkerOffset, long selectedMarkerOffset,
			Long preludeOffset, int codeLines,
			Long stackLineOffset, int lockMarkerCount, List<Step> steps,
			StopReason reason, long nextPc,
			Long missingAddress, String detail,
			List<CounterInput> counterInputs, Long stopPacketOffset,
			List<Integer> lockElisions, Map<String, Long> stopRegisters) {}

	private static final class UnsupportedUseropException extends RuntimeException {
		final String opName;

		UnsupportedUseropException(String opName) {
			super("Unsupported user operation " + opName +
				"; a recorded result or explicit model is required");
			this.opName = opName;
		}
	}

	private static final class CounterInputException extends RuntimeException {
		final StopReason reason;
		final Long address;
		final Long packetOffset;

		CounterInputException(StopReason reason, String detail, Long address, Long packetOffset) {
			super(detail);
			this.reason = reason;
			this.address = address;
			this.packetOffset = packetOffset;
		}
	}

	/** Counter-scheduled cache records; shadow bytes include all completed guest stores. */
	private static final class TimedInputs {
		private final TtdRecordedEntryArchitecture architecture;
		final NavigableMap<Long, List<TtdExecutionPacketReader.MajorPacket>> scheduled =
			new TreeMap<>();
		final Map<Long, Byte> known = new HashMap<>();
		final List<CounterInput> used = new ArrayList<>();
		final Map<Long, Special> specials = new HashMap<>();
		TtdExecutionPacketReader.MajorInterval interval;
		boolean complete;
		long stopMinor;
		Long stopOffset;
		String stopDetail;
		Long rejectedSpecialOffset;
		String rejectedSpecialDetail;

		TimedInputs(TtdExecutionPacketReader.MajorInterval interval,
				TtdRecordedEntryArchitecture architecture, TaskMonitor monitor)
				throws CancelledException {
			this.architecture = architecture;
			load(interval, monitor, false);
		}

		void load(TtdExecutionPacketReader.MajorInterval interval, TaskMonitor monitor,
				boolean persistent)
				throws CancelledException {
			this.interval = interval;
			scheduled.clear();
			specials.clear();
			used.clear();
			rejectedSpecialOffset = null;
			rejectedSpecialDetail = null;
			var counter = TtdMinorCounter.analyze(interval, monitor);
			complete = counter.complete() && counter.checkpoint() == null;
			stopMinor = counter.progress();
			stopOffset =
				counter.stopOffset() != null ? counter.stopOffset() : interval.nextMarkerOffset();
			stopDetail = "End of counted entry interval: " + counter.status();
			scheduleInputs(counter, persistent);
		}

		private void scheduleInputs(TtdMinorCounter.Result counter, boolean persistent) {
			for (int index = 0; index < counter.packets().size(); index++) {
				var positioned = counter.packets().get(index);
				var packet = positioned.packet();
				if (packet.type() == TYPE_DATA_CACHE || packet.type() == TYPE_CODE_CACHE) {
					scheduled.computeIfAbsent(positioned.minor(), ignored -> new ArrayList<>())
							.add(packet);
					continue;
				}
				if (isPassivePacket(packet, persistent)) {
					continue;
				}
				if (persistent && registerSpecial(counter.packets(), index)) {
					index++;
					continue;
				}
				stopAt(positioned);
				break;
			}
		}

		private boolean isPassivePacket(TtdExecutionPacketReader.MajorPacket packet,
				boolean persistent) {
			if (packet.fileOffset() == interval.markerOffset() || packet.type() == TYPE_0E ||
				packet.type() == TYPE_CUSTOM_EVENT) {
				return true;
			}
			return persistent && packet.type() == TYPE_EXIT &&
				PASSIVE_EXIT_SUBTYPES.contains(packet.subType());
		}

		private boolean registerSpecial(List<TtdMinorCounter.PositionedPacket> packets, int index) {
			var positioned = packets.get(index);
			var packet = positioned.packet();
			if (packet.type() != TYPE_2E || packet.subType() != 1 || index + 1 >= packets.size()) {
				return false;
			}
			var output = packets.get(index + 1);
			if (output.packet().type() != TYPE_REGISTER_DATA ||
				output.minor() != positioned.followingMinor()) {
				return false;
			}
			try {
				var values = architecture.decodeSpecial(output.packet());
				if (values == null) {
					rejectedSpecialOffset = output.packet().fileOffset();
					rejectedSpecialDetail = "Unsupported recorded special-result layout";
					return false;
				}
				specials.put(positioned.minor(), new Special(packet, output.packet(), values));
				return true;
			}
			catch (IOException e) {
				rejectedSpecialOffset = output.packet().fileOffset();
				rejectedSpecialDetail = "Unsupported recorded special result: " + e.getMessage();
				return false;
			}
		}

		private void stopAt(TtdMinorCounter.PositionedPacket positioned) {
			// A countable control event does not necessarily supply its architectural effects.
			var packet = positioned.packet();
			stopMinor = positioned.minor();
			stopOffset =
				rejectedSpecialOffset == null ? packet.fileOffset() : rejectedSpecialOffset;
			stopDetail = rejectedSpecialDetail == null
					? "Entry replay reached counter event 0x" + Integer.toHexString(packet.type()) +
						"/0x" + Integer.toHexString(packet.subType())
					: rejectedSpecialDetail;
			complete = false;
		}

		void supply(PcodeEmulator emulator, AddressSpace memory, int minor) {
			if (minor >= stopMinor) {
				throw new CounterInputException(StopReason.TIMING_BOUNDARY, stopDetail, null,
					stopOffset);
			}
			supplyLines(emulator, memory, minor);
		}

		void supplyLines(PcodeEmulator emulator, AddressSpace memory, int minor) {
			for (var packet : scheduled.getOrDefault((long) minor, List.of())) {
				long address = packet.guestAddress();
				byte[] data =
					Arrays.copyOfRange(packet.bytes(), CACHE_BYTES_OFFSET, CACHE_PACKET_SIZE);
				for (int i = 0; i < data.length; i++) {
					Byte old = known.get(address + i);
					if (old != null && old.byteValue() != data[i]) {
						throw new CounterInputException(StopReason.INPUT_CONFLICT,
							"Counter cache conflicts with prior input or guest write at 0x" +
								Long.toHexString(address + i),
							address + i, packet.fileOffset());
					}
				}
				emulator.getSharedState().setVar(memory, address, data.length, true, data);
				remember(address, data);
				used.add(new CounterInput(packet.fileOffset(), packet.type(), minor, address));
			}
		}

		boolean applySpecial(PcodeThread<byte[]> thread, int minor,
				List<SpecialResult> results) {
			Special special = specials.get((long) minor);
			if (special == null) {
				return false;
			}
			long pc = thread.getCounter().getOffset();
			int length = special.instruction().parameter();
			String kind = getSpecialKind(special, minor, pc);
			architecture.applyValues(thread, special.values());
			thread.overrideCounter(thread.getCounter()
					.getAddressSpace()
					.getAddress(architecture.getProgramCounter(special.values(), pc + length)));
			results.add(
				new SpecialResult(interval.major(), minor, pc, special.instruction().fileOffset(),
					special.output().fileOffset(), kind));
			return true;
		}

		private byte[] readOpcode(long pc, int length) {
			byte[] opcode = new byte[length];
			for (int i = 0; i < length; i++) {
				Byte value = known.get(pc + i);
				if (value == null) {
					throw new MissingInputException("Missing special-instruction code", pc + i);
				}
				opcode[i] = value;
			}
			return opcode;
		}

		private String getSpecialKind(Special special, int minor, long pc) {
			byte[] opcode = readOpcode(pc, special.instruction().parameter());
			String kind = architecture.getSpecialKind(opcode, special.values(),
				minor == 0 && stopMinor == 1 && complete);
			if (kind == null) {
				throw new CounterInputException(StopReason.TIMING_BOUNDARY,
					"Recorded special result does not match a supported SYSCALL/CPUID instruction",
					pc, special.instruction().fileOffset());
			}
			return kind;
		}

		void remember(long address, byte[] bytes) {
			for (int i = 0; i < bytes.length; i++) {
				known.put(address + i, bytes[i]);
			}
		}

		int codeCount() {
			return (int) used.stream().filter(input -> input.type() == TYPE_CODE_CACHE).count();
		}
	}

	private static final class MissingInputException extends RuntimeException {
		private final Long address;

		MissingInputException(String message, Long address) {
			super(message);
			this.address = address;
		}
	}

	private TtdRecordedEntryCursor() {
	}

	/** Deliver code/data lines only at their candidate counter minor; never preload later lines. */
	static Result replayCounterTimed(File run, TtdThreadContextReader.ThreadContext entry,
			Language language, int maxSteps, TaskMonitor monitor)
			throws IOException, CancelledException {
		TtdRecordedEntryArchitecture architecture = new TtdX64RecordedEntryArchitecture(language);
		return new ReplaySession(run, entry, language, architecture, monitor,
			new ReplayOptions(maxSteps)).replay(null);
	}

	private record ReplayOptions(int maxSteps) {
		ReplayOptions {
			if (maxSteps <= 0 || maxSteps > MAX_STEPS) {
				throw new IllegalArgumentException(
					"TTD replay budget must be between 1 and 4096 steps");
			}
		}
	}

	private record Continuation(Map<Long, TtdExecutionPacketReader.MajorInterval> intervals,
			List<Result> completed, List<SpecialResult> specialResults) {}

	/** Owns the processor and inputs whose lifetimes span the selected major intervals. */
	private static final class ReplaySession {
		private final File run;
		private final TtdThreadContextReader.ThreadContext entry;
		private final Language language;
		private final TtdRecordedEntryArchitecture architecture;
		private final TaskMonitor monitor;
		private final ReplayOptions options;
		private final AddressSpace memory;
		private final List<Integer> lockElisions = new ArrayList<>();
		private final List<Step> steps = new ArrayList<>();
		private TtdExecutionPacketReader.EntryStart start;
		private TtdExecutionPacketReader.EntryCache cache;
		private TtdPageFileReader.MemoryCapture tebCapture;
		private Set<String> zeroVectors = Set.of();
		private Continuation continuation;
		private TimedInputs timed;
		private PcodeEmulator emulator;
		private PcodeThread<byte[]> thread;
		private long selectedMajor;
		private long selectedMarkerOffset;
		private Long preludeOffset;
		private int remainingSteps;
		private boolean entryInstalled;
		private int lockMarkers;
		private int pendingLockMarkers;
		private int currentStep;
		private byte[] instructionBytes;
		private long flags;

		ReplaySession(File run, TtdThreadContextReader.ThreadContext entry, Language language,
				TtdRecordedEntryArchitecture architecture, TaskMonitor monitor,
				ReplayOptions options) {
			this.run = run;
			this.entry = entry;
			this.language = language;
			this.architecture = architecture;
			this.monitor = monitor;
			this.options = options;
			memory = language.getAddressFactory().getDefaultAddressSpace();
			remainingSteps = options.maxSteps();
		}

		Result replay(Continuation continuation) throws IOException, CancelledException {
			this.continuation = continuation;
			selectEntryCache();
			if (cache == null) {
				return missingEntryCache();
			}
			loadInputs();
			initializeProcessor();
			return executeInstructions();
		}

		private void selectEntryCache() throws IOException, CancelledException {
			long pc = architecture.getProgramCounter(entry.registers(), 0);
			long rsp = architecture.getStackPointer(entry.registers());
			start = TtdExecutionPacketReader.readEntryStart(run, entry.streamId(),
				entry.majorCandidate(), monitor);
			selectedMajor = entry.majorCandidate();
			selectedMarkerOffset = start.initialMarkerOffset();
			cache = TtdExecutionPacketReader.readEntryCache(run, entry.streamId(),
				selectedMajor, pc, rsp, monitor);
			if (cache == null && start.followingMajor() != null) {
				var following = TtdExecutionPacketReader.readEntryCache(run, entry.streamId(),
					start.followingMajor(), pc, rsp, monitor);
				if (following != null) {
					selectedMajor = start.followingMajor();
					selectedMarkerOffset = start.followingMarkerOffset();
					preludeOffset = start.preludeOffset();
					cache = following;
				}
			}
		}

		private Result missingEntryCache() {
			return new Result(entry.streamId(), entry.majorCandidate(), selectedMajor,
				entry.packetOffset(), start.initialMarkerOffset(), selectedMarkerOffset,
				null, 0, null, 0, List.of(), StopReason.MISSING_ENTRY_CACHE,
				architecture.getProgramCounter(entry.registers(), 0), null,
				start.followingMajor() == null
						? "No matching entry code and stack lines under the initial marker"
						: "No matching entry code and stack lines under the initial or framed " +
							"prelude marker",
				List.of(), null, List.of(), Map.of());
		}

		private void loadInputs() throws IOException, CancelledException {
			timed = new TimedInputs(
				TtdExecutionPacketReader.readMajorInterval(run, entry.streamId(), selectedMajor,
					monitor),
				architecture, monitor);
			if (continuation != null) {
				timed.load(timed.interval, monitor, true);
			}
			loadRecordedThreadState();
		}

		private void loadRecordedThreadState() throws IOException {
			try (TtdPageFileReader pages = new TtdPageFileReader(run)) {
				tebCapture = pages.readThreadTebCapture(entry.streamId(), entry.processId(),
					entry.threadId());
				var entryPacket = pages.readRegisterDataCandidate(entry.packetOffset());
				if (entryPacket == null || entryPacket.streamId() != entry.streamId()) {
					throw new IOException(
						"Missing entry RegisterData packet for stream " + entry.streamId());
				}
				zeroVectors = TtdThreadContextReader.decodeZeroVectorRegisters(entryPacket);
			}
			if (tebCapture == null) {
				throw new IOException(
					"Missing validated TTD thread TEB capture for stream " + entry.streamId());
			}
		}

		private final class ReplayCallbacks implements PcodeEmulationCallbacks<byte[]> {
			@Override
			public void beforeExecuteInstruction(PcodeThread<byte[]> thread,
					ghidra.program.model.listing.Instruction instruction, PcodeProgram program) {
				long address = instruction.getAddress().getOffset();
				for (int i = 0; i < instruction.getLength(); i++) {
					if (!timed.known.containsKey(address + i)) {
						throw new MissingInputException(
							"Instruction requires unscheduled code byte", address + i);
					}
				}
				try {
					instructionBytes = instruction.getBytes();
				}
				catch (ghidra.program.model.mem.MemoryAccessException e) {
					throw new MissingInputException("Cannot capture decoded opcode",
						instruction.getAddress().getOffset());
				}
			}

			@Override
			public void afterStore(PcodeThread<byte[]> thread, PcodeOp op, AddressSpace space,
					byte[] offset, int size, byte[] value) {
				if (space.equals(memory)) {
					long address = LittleEndianDataConverter.INSTANCE.getValue(
						Arrays.copyOf(offset, Long.BYTES), Long.BYTES);
					timed.remember(address, Arrays.copyOf(value, size));
				}
			}

			@Override
			public boolean handleMissingUserop(PcodeThread<byte[]> thread, PcodeOp op,
					PcodeFrame frame, String opName, PcodeUseropLibrary<byte[]> library) {
				// x86 SLEIGH brackets a locked instruction as LOCK(); <semantics>; UNLOCK().
				// The markers carry no architectural state effect; the instruction's own p-code
				// (e.g. CMPXCHG's compare, exchange, and flags) execute unmodified.  Eliding the
				// markers is exact for one thread.  Cross-thread atomicity is NOT modeled: in the
				// counter-timed mode every guest read comes from recorder, conflict-checked cache
				// inputs, so an interleaving this would falsify fails closed as MISSING_INPUT or
				// INPUT_CONFLICT rather than silently diverging.
				if (architecture.isLockMarker(opName)) {
					pendingLockMarkers++;
					return true;
				}
				// Remaining userops (rdtsc, cpuid, rdrand, syscall, ...) are genuinely
				// nondeterministic or unmodeled; stop with the op name instead of a raw
				// emulator exception so the loader can report and re-anchor precisely,
				throw new UnsupportedUseropException(opName);
			}

			@Override
			public <A, U> int readUninitialized(PcodeThread<byte[]> thread,
					PcodeExecutorStatePiece<A, U> piece, AddressSpace space, A offset, int length,
					Reason reason) {
				if (reason == Reason.EXECUTE_DECODE) {
					// Decoder lookahead can exceed the instruction.
					// Verify its actual bytes separately.
					return 0;
				}
				if (space.equals(memory) ||
					(entryInstalled && space.isRegisterSpace())) {
					Long address = null;
					try {
						address = piece.getAddressArithmetic()
								.toLong(offset,
									ghidra.pcode.exec.PcodeArithmetic.Purpose.LOAD);
					}
					catch (RuntimeException e) {
						// Keep the space and length even when the offset is not concrete.
					}
					throw new MissingInputException("Unrecorded " + space + " read of " +
						length + " bytes", address);
				}
				return 0;
			}

			@Override
			public <A, U> AddressSetView readUninitialized(PcodeThread<byte[]> thread,
					PcodeExecutorStatePiece<A, U> piece, AddressSetView set, Reason reason) {
				if (reason == Reason.EXECUTE_DECODE) {
					return set;
				}
				if (set.getMinAddress() != null &&
					(set.getMinAddress().getAddressSpace().equals(memory) ||
						(entryInstalled &&
							set.getMinAddress().getAddressSpace().isRegisterSpace()))) {
					throw new MissingInputException("Unrecorded guest state read: " + set,
						set.getMinAddress().getOffset());
				}
				return set;
			}
		}

		private void initializeProcessor() throws IOException {
			emulator = new PcodeEmulator(language, new ReplayCallbacks()) {
				@Override
				protected PcodeUseropLibrary<byte[]> createUseropLibrary() {
					// Do not discover the default x86 library: even defined operations such as
					// rdtsc must pass the replay policy. Thread-internal built-ins remain intact.
					return PcodeUseropLibrary.nil();
				}
			};
			seedMemory();
			thread = emulator.newThread();
			architecture.seedState(thread, entry.registers(), zeroVectors, tebCapture.address());
			flags = architecture.getFlags(entry.registers(), 0);
			thread.overrideCounter(memory.getAddress(
				architecture.getProgramCounter(entry.registers(), 0)));
			thread.overrideContextWithDefault();
			// newThread() reads PC before the recorded RIP can be installed.
			entryInstalled = true;
			thread.reInitialize();
		}

		private void seedMemory() {
			if (tebCapture != null) {
				emulator.getSharedState()
						.setVar(memory, tebCapture.address(), tebCapture.bytes().length,
							true, tebCapture.bytes());
				timed.remember(tebCapture.address(), tebCapture.bytes());
			}
		}

		private Result executeInstructions() throws IOException, CancelledException {
			for (int i = 0; i < remainingSteps; i++) {
				monitor.checkCancelled();
				if ((i & PROGRESS_STEP_MASK) == 0) {
					monitor.setMessage("Replaying TTD stream " + entry.streamId() + " major 0x" +
						Long.toHexString(selectedMajor) + ": 0x" + Integer.toHexString(i) +
						" instructions");
				}
				currentStep = i;
				pendingLockMarkers = 0;
				instructionBytes = null;
				long before = thread.getCounter().getOffset();
				Map<String, Long> registers = new LinkedHashMap<>();
				try {
					registers.putAll(architecture.readRegisters(thread, before, flags));
					if (canContinue(i)) {
						advanceInterval(registers, before);
						i = -1;
						continue;
					}
					executeInstruction(i, before);
				}
				catch (RuntimeException e) {
					return stoppedResult(e, registers, before);
				}
				steps.add(new Step(i, before, Map.copyOf(registers), instructionBytes.clone()));
				// Count actual executed marker userops, but publish only completed instructions.
				if (pendingLockMarkers != 0) {
					lockMarkers += pendingLockMarkers;
					lockElisions.add(i);
				}
			}
			return createResult(new Stop(StopReason.BUDGET, thread.getCounter().getOffset(), null,
				"Budget exhausted; later code/cache inputs and the schedule are not decoded", null),
				Map.of());
		}

		private boolean canContinue(int minor) {
			if (continuation == null || !timed.complete || minor != timed.stopMinor) {
				return false;
			}
			Long nextMajor = timed.interval.nextMajor();
			return nextMajor != null && nextMajor == selectedMajor + 1 &&
				continuation.intervals().containsKey(nextMajor);
		}

		private void advanceInterval(Map<String, Long> registers, long pc)
				throws IOException, CancelledException {
			var next = continuation.intervals().get(timed.interval.nextMajor());
			if (!Objects.equals(timed.interval.nextMarkerOffset(), next.markerOffset())) {
				throw new IOException("Persistent TTD sequence marker mismatch");
			}
			// Boundary cache records still belong to the old interval and can supply
			// memory about to be used by the following special operation.
			timed.supplyLines(emulator, memory, currentStep);
			continuation.completed()
					.add(createResult(new Stop(StopReason.MAJOR_COMPLETE,
						pc, null, "Persistent cursor crossed adjacent stream marker", null),
						registers));
			remainingSteps -= steps.size(); // One budget for the complete sequence.
			selectedMajor = next.major();
			selectedMarkerOffset = next.markerOffset();
			timed.load(next, monitor, true);
			steps.clear();
			lockElisions.clear();
			lockMarkers = 0;
		}

		private void executeInstruction(int minor, long pc) {
			timed.supply(emulator, memory, minor);
			if (continuation == null ||
				!timed.applySpecial(thread, minor, continuation.specialResults())) {
				thread.stepInstruction();
				return;
			}
			var applied = timed.specials.get((long) minor);
			instructionBytes = new byte[applied.instruction().parameter()];
			for (int b = 0; b < instructionBytes.length; b++) {
				instructionBytes[b] = timed.known.get(pc + b);
			}
			flags = architecture.getFlags(applied.values(), flags);
		}

		private Result stoppedResult(RuntimeException e, Map<String, Long> registers, long pc) {
			CounterInputException counterError =
				e instanceof CounterInputException error ? error : null;
			if (counterError != null) {
				return createResult(new Stop(counterError.reason, pc, counterError.address,
					e.toString(), counterError.packetOffset), registers);
			}
			MissingInputException missing = findMissing(e);
			if (missing != null) {
				return createResult(new Stop(StopReason.MISSING_INPUT, pc, missing.address,
					missing.getMessage(), null), registers);
			}
			UnsupportedUseropException userop = findUnsupportedUserop(e);
			if (userop != null) {
				return createResult(new Stop(StopReason.UNSUPPORTED_USEROP, pc, null,
					userop.getMessage(), null), registers);
			}
			return createResult(new Stop(StopReason.EMULATION_ERROR, pc, null,
				e.toString(), null), registers);
		}

		private Result createResult(Stop stop, Map<String, Long> registers) {
			return new Result(entry.streamId(), entry.majorCandidate(), selectedMajor,
				entry.packetOffset(), start.initialMarkerOffset(), selectedMarkerOffset,
				preludeOffset, timed.codeCount(), cache.stack().fileOffset(),
				lockMarkers, List.copyOf(steps), stop.reason(), stop.pc(), stop.missingAddress(),
				stop.detail(), List.copyOf(timed.used), stop.packetOffset(),
				List.copyOf(lockElisions), Map.copyOf(registers));
		}
	}

	private record Stop(StopReason reason, long pc, Long missingAddress, String detail,
			Long packetOffset) {}

	private static MissingInputException findMissing(Throwable error) {
		for (Throwable cause = error; cause != null; cause = cause.getCause()) {
			if (cause instanceof MissingInputException missing) {
				return missing;
			}
		}
		return null;
	}

	private static UnsupportedUseropException findUnsupportedUserop(Throwable error) {
		for (Throwable cause = error; cause != null; cause = cause.getCause()) {
			if (cause instanceof UnsupportedUseropException userop) {
				return userop;
			}
		}
		return null;
	}

}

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
import static ghidra.app.util.opinion.TtdTraceMetadata.*;

import java.io.File;
import java.io.IOException;
import java.math.BigInteger;
import java.util.*;

import db.Transaction;
import ghidra.app.util.Option;
import ghidra.app.util.bin.ByteProvider;
import ghidra.framework.model.DomainObject;
import ghidra.program.model.address.*;
import ghidra.program.model.lang.*;
import ghidra.program.model.listing.Program;
import ghidra.trace.database.target.DBTraceObjectManager;
import ghidra.trace.model.Lifespan;
import ghidra.trace.model.Trace;
import ghidra.trace.model.memory.TraceMemoryFlag;
import ghidra.trace.model.memory.TraceMemoryState;
import ghidra.trace.model.target.TraceObject;
import ghidra.trace.model.target.TraceObjectManager;
import ghidra.trace.model.thread.TraceThread;
import ghidra.trace.model.time.TraceSnapshot;
import ghidra.trace.model.target.TraceObject.ConflictResolution;
import ghidra.trace.model.target.path.KeyPath;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.VersionException;
import ghidra.util.task.TaskMonitor;

/**
 * Deliberately speculative .run-only schedule view. Walked major markers suggest a stream and
 * minor zero. Default loading uses recorded contexts and counter-derived register updates only.
 * An opt-in, fail-stopping entry cursor supplies diagnostic emulated state. Unsupported counter
 * forms, unwalked majors, and the global thread schedule remain unresolved.
 */
public class TtdTraceLoader implements Loader {
	private static final int MAX_MAJORS = 2048;
	private static final int MAX_ENTRY_STEPS = 4096;
	private static final int MAX_ENTRY_SEQUENCE_MAJORS = 7;
	// Candidate counter-position encoding, never a packet or file byte offset.
	private static final int SNAPSHOT_MAJOR_SHIFT = 16;
	private static final int SNAPSHOT_MINOR_MASK = (1 << SNAPSHOT_MAJOR_SHIFT) - 1;
	static final String EMULATE_ENTRY_OPTION = "Emulate counter-timed entry prefix (diagnostic)";
	static final String MAJOR_LIMIT_OPTION = "Maximum indexed majors (0 = all)";
	static final String FULL_MAJOR_STATES_OPTION = "Show only fully recovered major states";
	private static final List<String> CORE_REGISTERS = List.of("RAX", "RBX", "RCX", "RDX",
		"RSI", "RDI", "RBP", "RSP", "R8", "R9", "R10", "R11", "R12", "R13", "R14", "R15", "RIP",
		"rflags");

	@Override
	public List<Option> getDefaultOptions(ByteProvider provider, LoadSpec loadSpec,
			DomainObject domainObject, boolean loadIntoProgram, boolean mirrorFsLayout) {
		return List.of(Option.newBoolean(EMULATE_ENTRY_OPTION)
				.value(false)
				.commandLineArgument(createArg("-emulateEntry"))
				.description(
					"Bounded diagnostic emulation; failures omit state/time entries until a " +
						"recorded RIP re-anchor. Disable for recorded-only loading.")
				.build(),
			Option.newInteger(MAJOR_LIMIT_OPTION)
					.value(MAX_MAJORS)
					.commandLineArgument(createArg("-maxMajors"))
					.description(
						"Maximum number of lowest numeric major markers to index; " +
							"zero selects every walked major.")
					.build(),
			Option.newBoolean(FULL_MAJOR_STATES_OPTION)
					.value(false)
					.commandLineArgument(createArg("-fullMajorStatesOnly"))
					.description(
						"Display only major:0 snapshots with all 16 GPRs, RIP, and RFLAGS known. " +
							"Memory and vector coverage remain separate.")
					.build());
	}

	@Override
	public String validateOptions(ByteProvider provider, LoadSpec loadSpec, List<Option> options,
			Program program) {
		Set<String> seen = new HashSet<>();
		if (options != null) {
			for (Option option : options) {
				boolean valid = switch (option.getName()) {
					case EMULATE_ENTRY_OPTION -> option.getValue() instanceof Boolean;
					case FULL_MAJOR_STATES_OPTION -> option.getValue() instanceof Boolean;
					case MAJOR_LIMIT_OPTION -> option.getValue() instanceof Integer value &&
						value >= 0;
					default -> false;
				};
				if (!valid || !seen.add(option.getName())) {
					return "Invalid or duplicate TTD loader option: " + option.getName();
				}
			}
		}
		return null;
	}

	/** Experimental snapshot encoding, independent of Ghidra's p-code schedule format. */
	static long snapshotKey(long major, int minor) {
		if (major <= 0 || major > (Long.MAX_VALUE >>> SNAPSHOT_MAJOR_SHIFT) || minor < 0 ||
			minor > SNAPSHOT_MINOR_MASK) {
			throw new IllegalArgumentException(
				"TTD position exceeds experimental snapshot encoding");
		}
		return (major << SNAPSHOT_MAJOR_SHIFT) | minor;
	}

	private static final class Markers {
		final List<Long> offsets = new ArrayList<>();
		final List<Integer> streams = new ArrayList<>();
		TtdExecutionPacketReader.RegisterPacket registerPacket;

		void add(TtdExecutionPacketReader.SequenceMarker marker) {
			offsets.add(marker.fileOffset());
			streams.add(marker.streamId());
		}

		int ownerGuess() {
			int first = streams.get(0);
			return streams.stream().allMatch(id -> id == first) ? first : -1;
		}
	}

	/** Install only values supported by this checkpoint hypothesis, never stale carry-forward. */
	private static void writeCheckpoint(Trace trace, long snap, int streamId,
			Map<String, Long> values, AddressRange registerRange) throws Exception {
		var thread = trace.getThreadManager()
				.getThreadsByPath("Threads[stream-" + streamId + "]")
				.stream()
				.findFirst()
				.orElseThrow(() -> new IOException("Missing checkpoint thread"));
		// Experimental UI selection only: OwnerKnown remains false on the checkpoint object.
		trace.getTimeManager().getSnapshot(snap, true).setEventThread(thread);
		var frame = trace.getStackManager()
				.getStack(thread, snap, true)
				.getFrame(snap, 0, true);
		var registers = trace.getMemoryManager().getMemoryRegisterSpace(frame, true);
		if (registers == null) {
			trace.getObjectManager()
					.createObject(frame.getObject().getCanonicalPath().extend("Registers"))
					.insert(Lifespan.ALL, ConflictResolution.DENY);
			registers = trace.getMemoryManager().getMemoryRegisterSpace(frame, true);
		}
		var language = trace.getBaseLanguage();
		registers.setState(snap, registerRange, TraceMemoryState.UNKNOWN);
		if (snap < Long.MAX_VALUE && trace.getTimeManager().getSnapshot(snap + 1, false) == null) {
			// Prevent Ghidra's view from carrying checkpoint bytes forward as known state.
			registers.setState(snap + 1, registerRange, TraceMemoryState.UNKNOWN);
		}
		for (var value : values.entrySet()) {
			Register reg = language.getRegister(value.getKey().equals("RFLAGS")
					? "rflags"
					: value.getKey());
			if (reg != null) {
				registers.setValue(snap, new RegisterValue(reg,
					new BigInteger(Long.toUnsignedString(value.getValue()))));
			}
		}
		if (values.containsKey("RFLAGS")) {
			for (var bit : TtdThreadContextReader.FLAG_BITS.entrySet()) {
				Register reg = language.getRegister(bit.getKey());
				if (reg != null) {
					registers.setValue(snap, new RegisterValue(reg,
						BigInteger.valueOf((values.get("RFLAGS") >>> bit.getValue()) & 1)));
				}
			}
		}
		Long rip = values.get("RIP");
		if (rip != null) {
			frame.setProgramCounter(Lifespan.at(snap),
				trace.getBaseAddressFactory().getDefaultAddressSpace().getAddress(rip));
		}
	}

	/** Consecutive emulator states are complete; let the trace coalesce unchanged values. */
	private static void writeEmulatedState(Trace trace, long snap, int streamId,
			Map<String, Long> values) throws Exception {
		var thread = trace.getThreadManager()
				.getThreadsByPath("Threads[stream-" + streamId + "]")
				.stream()
				.findFirst()
				.orElseThrow(() -> new IOException("Missing emulation thread"));
		trace.getTimeManager().getSnapshot(snap, true).setEventThread(thread);
		var frame = trace.getStackManager().getStack(thread, snap, true).getFrame(snap, 0, true);
		var registers = trace.getMemoryManager().getMemoryRegisterSpace(frame, true);
		if (registers == null) {
			trace.getObjectManager()
					.createObject(frame.getObject().getCanonicalPath().extend("Registers"))
					.insert(Lifespan.ALL, ConflictResolution.DENY);
			registers = trace.getMemoryManager().getMemoryRegisterSpace(frame, true);
		}
		for (var value : values.entrySet()) {
			Register register = trace.getBaseLanguage()
					.getRegister(
						value.getKey().equals("RFLAGS") ? "rflags" : value.getKey());
			if (register != null) {
				registers.setValue(snap, new RegisterValue(register,
					new BigInteger(Long.toUnsignedString(value.getValue()))));
			}
		}
		if (values.containsKey("RFLAGS")) {
			for (var bit : TtdThreadContextReader.FLAG_BITS.entrySet()) {
				Register reg = trace.getBaseLanguage().getRegister(bit.getKey());
				if (reg != null) {
					registers.setValue(snap, new RegisterValue(reg,
						BigInteger.valueOf((values.get("RFLAGS") >>> bit.getValue()) & 1)));
				}
			}
		}
		Long rip = values.get("RIP");
		if (rip != null) {
			frame.setProgramCounter(Lifespan.at(snap),
				trace.getBaseAddressFactory().getDefaultAddressSpace().getAddress(rip));
		}
	}

	private static void importCheckpoints(Trace trace, NavigableMap<Long, Markers> majors,
			List<TtdThreadContextReader.ThreadContext> contexts, TaskMonitor monitor)
			throws Exception {
		Map<Integer, TtdThreadContextReader.ThreadContext> entries = new HashMap<>();
		AddressRange registerRange = registerRange(trace);
		for (var context : contexts) {
			entries.put(context.streamId(), context);
		}
		try (Transaction tx =
			trace.openTransaction("Install experimental major register checkpoints")) {
			for (var item : majors.entrySet()) {
				monitor.checkCancelled();
				var markers = item.getValue();
				new MajorCheckpoint(trace, item.getKey(), markers,
					entries.get(markers.ownerGuess()),
					registerRange).install();
			}
		}
	}

	private static final class MajorCheckpoint {
		private final Trace trace;
		private final long major;
		private final long snap;
		private final Markers markers;
		private final int owner;
		private final TtdThreadContextReader.ThreadContext entry;
		private final AddressRange registerRange;
		private final TraceObject object;
		private Map<String, Long> values = Map.of();
		private String status = "UNRESOLVED_NO_ADJACENT_REGISTER_PACKET";
		private String detail =
			"Replay has not established this boundary; absent registers are unknown.";
		private String rule = "NONE";
		private String provenance = "UNKNOWN";
		private Long source;

		MajorCheckpoint(Trace trace, long major, Markers markers,
				TtdThreadContextReader.ThreadContext entry, AddressRange registerRange) {
			this.trace = trace;
			this.major = major;
			this.markers = markers;
			this.entry = entry;
			this.registerRange = registerRange;
			snap = snapshotKey(major, 0);
			owner = markers.ownerGuess();
			object = trace.getObjectManager()
					.getObjectByCanonicalPath(KeyPath.parse(
						"Replay.Majors[" + Long.toHexString(major) + "]"));
		}

		void install() throws Exception {
			selectState();
			if (owner >= 0 && entry != null && markers.offsets.size() == 1) {
				writeCheckpoint(trace, snap, owner, values, registerRange);
				object.setValue(Lifespan.ALL, "ThreadIdGuess", entry.threadId());
			}
			writeMetadata();
		}

		private void selectState() {
			if (owner < 0 || markers.offsets.size() != 1) {
				status = "UNRESOLVED_AMBIGUOUS_MARKERS";
			}
			else if (entry == null) {
				status = "UNRESOLVED_NO_DECODED_THREAD_CONTEXT";
			}
			else if (entry.majorCandidate() == major) {
				selectEntry();
			}
			else if (markers.registerPacket != null) {
				decodeRegisterPacket();
			}
		}

		private void selectEntry() {
			values = entry.registers();
			source = entry.packetOffset();
			status = "RECORDED_ENTRY_CANDIDATE";
			provenance = "RECORDED_VALUES_CANDIDATE_TIME";
			rule = "ENTRY_CONTEXT_AT_INITIAL_MARKER";
			detail =
				"Recorded entry registers at their initial marker candidate; schedule unverified.";
		}

		private void decodeRegisterPacket() {
			source = markers.registerPacket.fileOffset();
			rule = "ADJACENT_0x23_APPLIED_BEFORE_FOLLOWING_MAJOR";
			try {
				var decoded =
					TtdThreadContextReader.decodePartial(markers.registerPacket.data());
				if (decoded == null) {
					status = "UNRESOLVED_INVALID_REGISTER_IDS";
				}
				else {
					values = decoded;
					status = values.isEmpty() ? "UNRESOLVED_NO_NAMED_REGISTERS"
							: "SPECULATIVE_PARTIAL_REGISTER_DELTA";
					provenance = "RECORDED_VALUES_GUESSED_TIME";
					detail =
						"x64 entry descriptor used for named IDs; unnamed IDs omitted. " +
							"No emulation connects this delta to the previous checkpoint.";
				}
			}
			catch (IOException e) {
				status = "UNRESOLVED_REGISTER_WIDTH";
				detail = e.getMessage();
			}
		}

		private void writeMetadata() {
			var ordered = new TreeMap<>(values);
			object.setValue(Lifespan.ALL, "StateStatus", status);
			object.setValue(Lifespan.ALL, "BoundaryRule", rule);
			object.setValue(Lifespan.ALL, "RegisterProvenance", provenance);
			object.setValue(Lifespan.ALL, "StateDetail", detail);
			// Empty unresolved state is already explicit in status, rule, and provenance.
			// Keep source evidence, but do not store two redundant empty attribute values.
			if (!ordered.isEmpty()) {
				object.setValue(Lifespan.ALL, "RegisterNames", String.join(",", ordered.keySet()));
				object.setValue(Lifespan.ALL, "RegisterValues",
					ordered.values().stream().mapToLong(Long::longValue).toArray());
			}
			if (source != null) {
				object.setValue(Lifespan.ALL, "RegisterPacketOffset", source);
			}
			trace.getTimeManager()
					.getSnapshot(snap, false)
					.setDescription(
						"TTD " + Long.toHexString(major).toUpperCase(Locale.ROOT) + ":0 " +
							status +
							" (thread/position guessed)");
		}
	}

	private static AddressRange registerRange(Trace trace) {
		AddressSet addresses = new AddressSet();
		for (Register register : trace.getBaseLanguage().getRegisters()) {
			if (register.getAddress().isRegisterAddress()) {
				addresses.add(register.getAddress(), register.getAddress()
						.add(register.getMinimumByteSize() - 1));
			}
		}
		return new AddressRangeImpl(addresses.getMinAddress(), addresses.getMaxAddress());
	}

	private static void importEntryResumes(Trace trace, File run,
			List<TtdThreadContextReader.ThreadContext> contexts, NavigableMap<Long, Markers> majors,
			TaskMonitor monitor) throws Exception {
		AddressRange range = registerRange(trace);
		try (Transaction tx = trace.openTransaction("Normalize recorded entry preludes")) {
			for (var entry : contexts) {
				monitor.checkCancelled();
				var start = findEntryResume(run, entry, majors, monitor);
				if (start != null) {
					writeEntryResume(trace, entry, start, range);
				}
			}
		}
	}

	private static TtdExecutionPacketReader.EntryStart findEntryResume(File run,
			TtdThreadContextReader.ThreadContext entry, NavigableMap<Long, Markers> majors,
			TaskMonitor monitor) throws IOException, CancelledException {
		var start = TtdExecutionPacketReader.readEntryStart(run, entry.streamId(),
			entry.majorCandidate(), monitor);
		if (start.followingMajor() == null) {
			return null;
		}
		var markers = majors.get(start.followingMajor());
		if (markers == null || markers.offsets.size() != 1 ||
			markers.ownerGuess() != entry.streamId() ||
			!markers.offsets.get(0).equals(start.followingMarkerOffset())) {
			return null;
		}
		var cache = TtdExecutionPacketReader.readEntryCache(run, entry.streamId(),
			start.followingMajor(),
			entry.registers().get("RIP"), entry.registers().get("RSP"), monitor);
		return cache == null ? null : start;
	}

	private static void writeEntryResume(Trace trace, TtdThreadContextReader.ThreadContext entry,
			TtdExecutionPacketReader.EntryStart start, AddressRange range) throws Exception {
		var object = trace.getObjectManager()
				.getObjectByCanonicalPath(KeyPath.parse(
					"Replay.Majors[" + Long.toHexString(start.followingMajor()) +
						"]"));
		if (!object.getValue(0, "StateStatus")
				.getValue()
				.toString()
				.startsWith("UNRESOLVED_")) {
			return;
		}
		long snap = snapshotKey(start.followingMajor(), 0);
		writeCheckpoint(trace, snap, entry.streamId(), entry.registers(), range);
		var values = new TreeMap<>(entry.registers());
		object.setValue(Lifespan.ALL, "StateStatus", "RECORDED_ENTRY_RESUME");
		object.setValue(Lifespan.ALL, "BoundaryRule", "ZERO_LENGTH_ENTRY_PRELUDE");
		object.setValue(Lifespan.ALL, "RegisterProvenance",
			"RECORDED_ENTRY_CONTEXT_RESUME");
		object.setValue(Lifespan.ALL, "StateDetail",
			"Zero-instruction 2d/05 prelude; entry code and stack match following marker.");
		object.setValue(Lifespan.ALL, "RegisterPacketOffset", entry.packetOffset());
		object.setValue(Lifespan.ALL, "RegisterNames", String.join(",", values.keySet()));
		object.setValue(Lifespan.ALL, "RegisterValues",
			values.values().stream().mapToLong(Long::longValue).toArray());
		trace.getTimeManager()
				.getSnapshot(snap, false)
				.setDescription("TTD " +
					Long.toHexString(start.followingMajor()).toUpperCase(Locale.ROOT) +
					":0 RECORDED entry resume");
	}

	/**
	 * Exposes bytes at a recorded RIP covered by earlier counter-positioned code.
	 */
	private static void importInstructionAnchors(Trace trace,
			TtdExecutionPacketReader.MajorInterval interval,
			TtdMinorCounter.Result result, TaskMonitor monitor) throws Exception {
		new InstructionAnchorImporter(trace, interval, result).importAnchors(monitor);
	}

	/** Resolves a recorded PC against code inputs available at its candidate counter. */
	private static final class InstructionAnchorImporter {
		private final Trace trace;
		private final TtdExecutionPacketReader.MajorInterval interval;
		private final TraceThread thread;
		private final List<TtdMinorCounter.PositionedPacket> code;
		private final Register ripRegister;
		private final Register csRegister;

		InstructionAnchorImporter(Trace trace, TtdExecutionPacketReader.MajorInterval interval,
				TtdMinorCounter.Result result) {
			this.trace = trace;
			this.interval = interval;
			thread = trace.getThreadManager()
					.getThreadsByPath("Threads[stream-" + interval.streamId() + "]")
					.stream()
					.findFirst()
					.orElse(null);
			code = result.packets()
					.stream()
					.filter(p -> p.packet().type() == TYPE_CODE_CACHE)
					.toList();
			ripRegister = trace.getBaseLanguage().getRegister("RIP");
			csRegister = trace.getBaseLanguage().getRegister("CS");
		}

		void importAnchors(TaskMonitor monitor) throws Exception {
			if (thread == null) {
				return;
			}
			var snapshots = new ArrayList<>(trace.getTimeManager()
					.getSnapshots(
						snapshotKey(interval.major(), 0), true,
						snapshotKey(interval.major(), SNAPSHOT_MINOR_MASK),
						true));
			snapshots.sort(Comparator.comparingLong(ghidra.trace.model.time.TraceSnapshot::getKey));
			for (var snapshot : snapshots) {
				monitor.checkCancelled();
				importSnapshot(snapshot);
			}
		}

		private void importSnapshot(TraceSnapshot snapshot) throws Exception {
			long snap = snapshot.getKey();
			if (snap == 0 || (snap >>> SNAPSHOT_MAJOR_SHIFT) != interval.major() ||
				!thread.equals(snapshot.getEventThread())) {
				return;
			}
			if (snapshot.getDescription().contains("SPECULATIVE entry registers")) {
				return; // The cursor already exported exact executed opcode bytes.
			}
			Long rip = getRecordedRip(snap);
			if (rip == null) {
				return;
			}
			int minor = (int) (snap & SNAPSHOT_MINOR_MASK);
			var decoded = TtdRecordedInstruction.decode(trace.getBaseLanguage(), rip,
				findCoveringCode(minor, rip));
			if (decoded != null) {
				writeInstruction(snap, rip, decoded);
			}
		}

		private Long getRecordedRip(long snap) {
			var stack = trace.getStackManager().getStack(thread, snap, false);
			if (stack == null) {
				return null;
			}
			var frame = stack.getFrame(snap, 0, false);
			if (frame == null) {
				return null;
			}
			var registers = trace.getMemoryManager().getMemoryRegisterSpace(frame, false);
			if (registers == null ||
				registers.getState(snap, ripRegister) != TraceMemoryState.KNOWN) {
				return null;
			}
			boolean csKnown = registers.getState(snap, csRegister) == TraceMemoryState.KNOWN;
			if (!csKnown ||
				registers.getViewValue(snap, csRegister).getUnsignedValue().intValue() != 0x33) {
				return null;
			}
			return registers.getViewValue(snap, ripRegister).getUnsignedValue().longValue();
		}

		private List<TtdExecutionPacketReader.MajorPacket> findCoveringCode(int minor, long rip) {
			// Cache lines are counter-positioned inputs and can be fetched ahead of the
			// instruction that first uses them. Keep the newest version of each line that
			// is available by this candidate minor, then match it to the current RIP.
			Map<Long, TtdExecutionPacketReader.MajorPacket> available = new TreeMap<>();
			for (var candidate : code) {
				if (candidate.minor() > minor || candidate.packet().guestAddress() == null) {
					continue;
				}
				long lineAddress = candidate.packet().guestAddress();
				if (lineAddress < rip + 15 && lineAddress + CACHE_LINE_SIZE > rip) {
					available.put(lineAddress, candidate.packet());
				}
			}
			return available.values().stream().toList();
		}

		private void writeInstruction(long snap, long rip, TtdRecordedInstruction.Decoded decoded)
				throws Exception {
			int minor = (int) (snap & SNAPSHOT_MINOR_MASK);
			String key =
				"stream-" + interval.streamId() + "-" + Long.toHexString(interval.major()) +
					"-" + Long.toHexString(minor);
			writeMetadata(key, snap, rip, decoded);
			writeMemory(key, snap, rip, decoded.bytes());
		}

		private void writeMetadata(String key, long snap, long rip,
				TtdRecordedInstruction.Decoded decoded) {
			var object = trace.getObjectManager()
					.createObject(KeyPath.parse("Replay.Instructions[" + key + "]"));
			object.insert(Lifespan.ALL, ConflictResolution.DENY);
			object.setValue(Lifespan.ALL, "Snapshot", snap);
			object.setValue(Lifespan.ALL, "Major", interval.major());
			object.setValue(Lifespan.ALL, "Minor", snap & SNAPSHOT_MINOR_MASK);
			object.setValue(Lifespan.ALL, "PC", rip);
			object.setValue(Lifespan.ALL, "Bytes", decoded.bytes());
			object.setValue(Lifespan.ALL, "Disassembly", decoded.text());
			object.setValue(Lifespan.ALL, "FlowType", decoded.flowType());
			object.setValue(Lifespan.ALL, "CodePacketOffsets", decoded.packetOffsets());
			object.setValue(Lifespan.ALL, "PositionKnown", false);
		}

		private void writeMemory(String key, long snap, long rip, byte[] bytes) throws Exception {
			var address = trace.getBaseAddressFactory().getDefaultAddressSpace().getAddress(rip);
			var range = new AddressRangeImpl(address, bytes.length);
			trace.getMemoryManager()
					.putBytes(snap, address, java.nio.ByteBuffer.wrap(bytes));
			if (trace.getTimeManager().getSnapshot(snap + 1, false) == null) {
				trace.getMemoryManager().setState(snap + 1, range, TraceMemoryState.UNKNOWN);
			}
			if (trace.getMemoryManager()
					.getRegionsIntersecting(Lifespan.at(snap), range)
					.isEmpty()) {
				var region = trace.getMemoryManager()
						.addRegion("Memory[code-" + key + "]", Lifespan.at(snap),
							range, TraceMemoryFlag.READ, TraceMemoryFlag.EXECUTE);
				region.getObject().setValue(Lifespan.ALL, "TimingKnown", false);
				region.getObject().setValue(Lifespan.ALL, "PermissionsKnown", false);
			}
		}
	}

	private static final class CounterState {
		final Map<String, Long> values = new TreeMap<>();
		final Map<String, byte[]> vectors = new TreeMap<>();
		final List<Long> offsets = new ArrayList<>();
		String error;
		final Set<String> encodings = new TreeSet<>();
		Long timestampBase;

		void merge(Map<String, Long> incoming) {
			for (var value : incoming.entrySet()) {
				Long old = values.putIfAbsent(value.getKey(), value.getValue());
				if (old != null && !old.equals(value.getValue())) {
					error = "CONFLICTING_SAME_MINOR_REGISTER_VALUES";
				}
			}
		}

		void add(TtdExecutionPacketReader.MajorPacket packet, int streamId) {
			offsets.add(packet.fileOffset());
			encodings.add("REGISTER_DATA");
			byte[] bytes = packet.bytes();
			int length = packet.parameter();
			if (bytes.length < REGISTER_DATA_PREFIX_SIZE ||
				REGISTER_DATA_PREFIX_SIZE + length > bytes.length) {
				error = "INVALID_REGISTER_PACKET";
				return;
			}
			int zeroed = Byte.toUnsignedInt(bytes[4]);
			int nonzero = Byte.toUnsignedInt(bytes[5]);
			if (zeroed + nonzero > length) {
				error = "INVALID_REGISTER_IDS";
				return;
			}
			try {
				var data =
					new TtdPageFileReader.RegisterDataCandidate(packet.fileOffset(), streamId,
						Arrays.copyOfRange(bytes, REGISTER_DATA_PREFIX_SIZE,
							REGISTER_DATA_PREFIX_SIZE + zeroed),
						Arrays.copyOfRange(bytes, REGISTER_DATA_PREFIX_SIZE + zeroed,
							REGISTER_DATA_PREFIX_SIZE + zeroed + nonzero),
						Arrays.copyOfRange(bytes, REGISTER_DATA_PREFIX_SIZE + zeroed + nonzero,
							REGISTER_DATA_PREFIX_SIZE + length));
				var decoded = TtdThreadContextReader.decodeCheckpointScalars(data);
				if (decoded == null) {
					error = "INVALID_REGISTER_IDS";
					return;
				}
				merge(decoded);
				for (var vector : TtdThreadContextReader.decodeVectors(data).entrySet()) {
					byte[] old = vectors.putIfAbsent(vector.getKey(), vector.getValue());
					if (old != null && !Arrays.equals(old, vector.getValue())) {
						error = "CONFLICTING_SAME_MINOR_VECTOR_VALUES";
					}
				}
			}
			catch (IOException e) {
				error = "UNSUPPORTED_REGISTER_ENCODING: " + e.getMessage();
			}
		}
	}

	private static void writeCounterState(Trace trace, long snap, int streamId,
			CounterState state, AddressRange range) throws Exception {
		writeCheckpoint(trace, snap, streamId, state.values, range);
		var thread = trace.getThreadManager()
				.getThreadsByPath("Threads[stream-" + streamId + "]")
				.iterator()
				.next();
		var frame = trace.getStackManager().getStack(thread, snap, false).getFrame(snap, 0, false);
		var registers = trace.getMemoryManager().getMemoryRegisterSpace(frame, false);
		for (var vector : state.vectors.entrySet()) {
			Register reg = trace.getBaseLanguage().getRegister(vector.getKey());
			if (reg != null && reg.getMinimumByteSize() == vector.getValue().length) {
				registers.putBytes(snap, reg, java.nio.ByteBuffer.wrap(vector.getValue()));
			}
		}
	}

	private static void progress(TaskMonitor monitor, long value, String message)
			throws CancelledException {
		monitor.checkCancelled();
		monitor.setProgress(value);
		monitor.setMessage(message);
	}

	private static long portion(long start, long length, long done, long total) {
		return total <= 0 ? start : start + Math.min(length, length * done / total);
	}

	private static Map<String, Long> readCoreState(Trace trace, long snap, int streamId) {
		var thread = trace.getThreadManager()
				.getThreadsByPath("Threads[stream-" + streamId + "]")
				.stream()
				.findFirst()
				.orElse(null);
		if (thread == null) {
			return null;
		}
		var stack = trace.getStackManager().getStack(thread, snap, false);
		var frame = stack == null ? null : stack.getFrame(snap, 0, false);
		var registers =
			frame == null ? null : trace.getMemoryManager().getMemoryRegisterSpace(frame, false);
		if (registers == null) {
			return null;
		}
		Map<String, Long> result = new TreeMap<>();
		for (String name : CORE_REGISTERS) {
			Register register = trace.getBaseLanguage().getRegister(name);
			if (register == null || registers.getState(snap, register) != TraceMemoryState.KNOWN) {
				return null;
			}
			result.put(name.equals("rflags") ? "RFLAGS" : name,
				registers.getViewValue(snap, register).getUnsignedValue().longValue());
		}
		return result;
	}

	/** Apply an adjacent recorded result to a complete pre-special-instruction state. */
	private static void importBoundarySpecialResult(Trace trace,
			TtdExecutionPacketReader.MajorInterval interval, TtdMinorCounter.Result result,
			AddressRange range) throws Exception {
		if (!result.complete() || interval.nextMajor() == null || result.progress() != 1 ||
			result.packets().size() != 3) {
			return;
		}
		var existing =
			trace.getTimeManager().getSnapshot(snapshotKey(interval.nextMajor(), 0), false);
		if (existing != null && existing.getDescription().contains("SPECULATIVE entry registers")) {
			return;
		}
		if (!hasAdjacentSpecialOutput(result)) {
			return;
		}
		Map<String, Long> after = computeSpecialBoundaryState(trace, interval, result);
		if (after != null) {
			long snap = snapshotKey(interval.nextMajor(), 0);
			writeCheckpoint(trace, snap, interval.streamId(), after, range);
			writeSpecialBoundaryMetadata(trace, interval,
				result.packets().get(2).packet().fileOffset());
		}
	}

	private static boolean hasAdjacentSpecialOutput(TtdMinorCounter.Result result) {
		var instruction = result.packets().get(1);
		var output = result.packets().get(2);
		return instruction.packet().type() == TYPE_2E && instruction.minor() == 0 &&
			instruction.followingMinor() == 1 && output.packet().type() == TYPE_REGISTER_DATA &&
			output.minor() == 1;
	}

	private static Map<String, Long> computeSpecialBoundaryState(Trace trace,
			TtdExecutionPacketReader.MajorInterval interval, TtdMinorCounter.Result result) {
		var instruction = result.packets().get(1);
		var output = result.packets().get(2);
		Map<String, Long> before = readCoreState(trace, snapshotKey(interval.major(), 0),
			interval.streamId());
		if (before == null) {
			return null;
		}
		var state = new CounterState();
		state.add(output.packet(), interval.streamId());
		if (state.error != null) {
			return null;
		}
		Map<String, Long> after = new TreeMap<>(before);
		after.putAll(state.values);
		after.putIfAbsent("RIP",
			Math.addExact(before.get("RIP"), instruction.packet().parameter()));
		if (!state.values.containsKey("RIP")) {
			after.put("RIP", Math.addExact(before.get("RIP"), instruction.packet().parameter()));
		}
		return after;
	}

	private static void writeSpecialBoundaryMetadata(Trace trace,
			TtdExecutionPacketReader.MajorInterval interval, long outputOffset) {
		long snap = snapshotKey(interval.nextMajor(), 0);
		var major = trace.getObjectManager()
				.getObjectByCanonicalPath(KeyPath.parse(
					"Replay.Majors[" + Long.toHexString(interval.nextMajor()) + "]"));
		if (major != null) {
			major.setValue(Lifespan.ALL, "StateStatus",
				"RECORDED_SPECIAL_RESULT_FROM_COMPLETE_INPUT");
			major.setValue(Lifespan.ALL, "BoundaryRule",
				"START_INSTRUCTION_PLUS_ADJACENT_REGISTER_RESULT");
			major.setValue(Lifespan.ALL, "RegisterProvenance",
				"RECORDED_RESULT_WITH_INFERRED_FALLTHROUGH_RIP");
			major.setValue(Lifespan.ALL, "RegisterPacketOffset", outputOffset);
			major.setValue(Lifespan.ALL, "StateDetail",
				"Complete prior core state plus sparse recorded special-instruction result; " +
					"RIP advances by recorded instruction length when absent.");
		}
		trace.getTimeManager()
				.getSnapshot(snap, false)
				.setDescription("TTD " +
					Long.toHexString(interval.nextMajor()).toUpperCase(Locale.ROOT) +
					":0 RECORDED special-instruction result from complete prior state");
	}

	static void importHardCheckpoint(Trace trace,
			TtdExecutionPacketReader.MajorInterval interval,
			TtdMinorCounter.HardCheckpoint checkpoint, AddressRange range) throws Exception {
		new HardCheckpointImporter(trace, interval, checkpoint, range).install();
	}

	private static final class HardCheckpointImporter {
		private final Trace trace;
		private final TtdExecutionPacketReader.MajorInterval interval;
		private final TtdMinorCounter.HardCheckpoint checkpoint;
		private final AddressRange range;
		private final TraceObjectManager objects;
		private final CounterState state = new CounterState();
		private final TraceObject resume;
		private TraceObject object;

		HardCheckpointImporter(Trace trace, TtdExecutionPacketReader.MajorInterval interval,
				TtdMinorCounter.HardCheckpoint checkpoint, AddressRange range) {
			this.trace = trace;
			this.interval = interval;
			this.checkpoint = checkpoint;
			this.range = range;
			objects = trace.getObjectManager();
			resume = objects.getObjectByCanonicalPath(KeyPath.parse(
				"Replay.Majors[" + Long.toHexString(checkpoint.resumeMajor()) + "]"));
		}

		void install() throws Exception {
			state.add(checkpoint.registers(), interval.streamId());
			createEvidence();
			String status = validateResume();
			if (status == null) {
				writeResume();
			}
			object.setValue(Lifespan.ALL, "StateInstalled", status == null);
			object.setValue(Lifespan.ALL, "Status", status == null ? "INSTALLED" : status);
		}

		private void createEvidence() {
			object = objects.createObject(KeyPath.parse("Replay.HardCheckpoints[stream-" +
				interval.streamId() + "-" + Long.toHexString(checkpoint.hardMajor()) + "]"));
			object.insert(Lifespan.ALL, ConflictResolution.DENY);
			object.setValue(Lifespan.ALL, "SourceMajor", interval.major());
			object.setValue(Lifespan.ALL, "SourceMinor", checkpoint.sourceMinor());
			object.setValue(Lifespan.ALL, "HardMajor", checkpoint.hardMajor());
			object.setValue(Lifespan.ALL, "ResumeMajor", checkpoint.resumeMajor());
			object.setValue(Lifespan.ALL, "StreamId", interval.streamId());
			object.setValue(Lifespan.ALL, "RegisterPacketOffset",
				checkpoint.registers().fileOffset());
			object.setValue(Lifespan.ALL, "HardMarkerOffset", checkpoint.marker().fileOffset());
			object.setValue(Lifespan.ALL, "ResumeMarkerOffset", interval.nextMarkerOffset());
			object.setValue(Lifespan.ALL, "RegisterNames", String.join(",", state.values.keySet()));
			object.setValue(Lifespan.ALL, "RegisterValues",
				state.values.values().stream().mapToLong(Long::longValue).toArray());
			for (var vector : state.vectors.entrySet()) {
				object.setValue(Lifespan.ALL, vector.getKey(), vector.getValue());
			}
			object.setValue(Lifespan.ALL, "StateProvenance", "RECORDED_HARD_CHECKPOINT_RESUME");
			object.setValue(Lifespan.ALL, "PositionKnown", false);
		}

		private String validateResume() {
			if (state.error != null) {
				return state.error;
			}
			if (resume == null) {
				return "RESUME_OUTSIDE_SELECTED_MAJORS";
			}
			if (state.values.isEmpty()) {
				return "NO_NAMED_REGISTERS";
			}
			if (trace.getThreadManager()
					.getThreadsByPath(
						"Threads[stream-" + interval.streamId() + "]")
					.isEmpty()) {
				return "NO_THREAD_ID";
			}
			var previous = resume.getValue(0, "StateStatus");
			if (previous == null || !previous.getValue().toString().startsWith("UNRESOLVED_") ||
				!Integer.valueOf(interval.streamId())
						.equals(resume.getValue(0, "OwnerStreamGuess").getValue())) {
				return "CONFLICTING_RESUME_CHECKPOINT";
			}
			return null;
		}

		private void writeResume() throws Exception {
			long snap = snapshotKey(checkpoint.resumeMajor(), 0);
			writeCounterState(trace, snap, interval.streamId(), state, range);
			object.setValue(Lifespan.ALL, "Snapshot", snap);
			resume.setValue(Lifespan.ALL, "StateStatus", "RECORDED_HARD_CHECKPOINT");
			resume.setValue(Lifespan.ALL, "StateDetail",
				"Recorded context before hard marker; mapped to following soft major.");
			resume.setValue(Lifespan.ALL, "BoundaryRule", "HARD_CHECKPOINT_RESUME_ALIAS");
			resume.setValue(Lifespan.ALL, "RegisterProvenance", "RECORDED_HARD_CHECKPOINT_RESUME");
			resume.setValue(Lifespan.ALL, "RegisterPacketOffset",
				checkpoint.registers().fileOffset());
			resume.setValue(Lifespan.ALL, "RegisterNames", String.join(",", state.values.keySet()));
			resume.setValue(Lifespan.ALL, "RegisterValues",
				state.values.values().stream().mapToLong(Long::longValue).toArray());
			trace.getTimeManager()
					.getSnapshot(snap, false)
					.setDescription("TTD " +
						Long.toHexString(checkpoint.resumeMajor()).toUpperCase(Locale.ROOT) +
						":0 RECORDED hard-checkpoint registers (resume alias)");
		}
	}

	private static void importCounterInterval(Trace trace,
			TtdExecutionPacketReader.MajorInterval interval, AddressRange range,
			TtdTimestampState timestamps, Map<Long, TtdEmulationGap.Span> spans,
			TaskMonitor monitor)
			throws IOException, CancelledException {
		try {
			var importer = new CounterIntervalImporter(trace, interval, range, timestamps, monitor);
			var result = importer.result;
			spans.put(interval.major(),
				new TtdEmulationGap.Span(interval.streamId(), interval.markerOffset(),
					result.progress(), interval.nextMajor(), interval.nextMarkerOffset(),
					result.complete()));
			importer.importInterval();
		}
		catch (CancelledException e) {
			throw e;
		}
		catch (Exception e) {
			throw new IOException("Could not import counted major 0x" +
				Long.toHexString(interval.major()), e);
		}
	}

	/** Collects sparse outputs without overwriting an existing emulated checkpoint. */
	private static final class CounterIntervalImporter {
		private final Trace trace;
		private final TtdExecutionPacketReader.MajorInterval interval;
		private final AddressRange range;
		private final TtdTimestampState timestamps;
		private final TaskMonitor monitor;
		private final TraceObjectManager objects;
		private final TtdMinorCounter.Result result;
		private final NavigableMap<Long, CounterState> states = new TreeMap<>();
		private final Set<Long> memoryOnlyMinors = new HashSet<>();
		private TtdMinorCounter.PositionedPacket previous;
		private TtdMinorCounter.PositionedPacket specialInstruction;

		CounterIntervalImporter(Trace trace, TtdExecutionPacketReader.MajorInterval interval,
				AddressRange range, TtdTimestampState timestamps, TaskMonitor monitor)
				throws CancelledException {
			this.trace = trace;
			this.interval = interval;
			this.range = range;
			this.timestamps = timestamps;
			this.monitor = monitor;
			objects = trace.getObjectManager();
			result = TtdMinorCounter.analyze(interval, monitor);
		}

		void importInterval() throws Exception {
			timestamps.begin(interval);
			importCounterMetadata();
			readStates();
			timestamps.finish(result);
			for (var item : states.entrySet()) {
				monitor.checkCancelled();
				importState(item.getKey(), item.getValue());
			}
			importBoundarySpecialResult(trace, interval, result, range);
			importInstructionAnchors(trace, interval, result, monitor);
		}

		private void importCounterMetadata() throws Exception {
			var majorObject = objects.getObjectByCanonicalPath(KeyPath.parse(
				"Replay.Majors[" + Long.toHexString(interval.major()) + "]"));
			majorObject.setValue(Lifespan.ALL, "CounterComplete", result.complete());
			majorObject.setValue(Lifespan.ALL, "CounterStatus", result.status());
			majorObject.setValue(Lifespan.ALL, "CounterProgress", result.progress());
			if (result.nextMajor() != null) {
				majorObject.setValue(Lifespan.ALL, "CounterNextMajor", result.nextMajor());
			}
			if (result.stopOffset() != null) {
				majorObject.setValue(Lifespan.ALL, "CounterStopOffset", result.stopOffset());
			}
			if (result.checkpoint() != null) {
				importHardCheckpoint(trace, interval, result.checkpoint(), range);
			}
		}

		private void readStates() throws Exception {
			for (var positioned : result.packets()) {
				readSyntheticWrite(positioned);
				var prior = previous;
				previous = positioned;
				switch (positioned.packet().type()) {
					case TYPE_TIMESTAMP -> readTimestamp(positioned);
					case TYPE_34 -> readTimestampAuxiliary(positioned, prior);
					case TYPE_REGISTER_DATA -> readRegisters(positioned);
					default -> {
						// Cache and control packets contribute timing, not scalar output.
					}
				}
			}
		}

		private boolean isAtFollowingMajor(long minor) {
			return result.complete() && interval.nextMajor() != null && minor >= result.progress();
		}

		private void readSyntheticWrite(TtdMinorCounter.PositionedPacket positioned)
				throws Exception {
			var packet = positioned.packet();
			if (packet.type() == TYPE_EXIT || packet.type() == TYPE_2F) {
				specialInstruction = null;
			}
			if (packet.type() == TYPE_2E) {
				specialInstruction = positioned;
			}
			if (packet.type() == TYPE_SYNTHETIC_WRITE && specialInstruction != null &&
				specialInstruction.followingMinor() == positioned.minor() &&
				!isAtFollowingMajor(positioned.minor())) {
				if (importSyntheticWrite(trace, interval, positioned,
					specialInstruction.packet().fileOffset())) {
					memoryOnlyMinors.add(positioned.minor());
				}
			}
		}

		private void readTimestamp(TtdMinorCounter.PositionedPacket positioned) {
			var packet = positioned.packet();
			var decoded = timestamps.decode(packet);
			long outputMinor = Math.addExact(positioned.minor(), 1);
			var state = states.computeIfAbsent(outputMinor, ignored -> new CounterState());
			state.offsets.add(packet.fileOffset());
			state.encodings.add(decoded.encoding());
			state.timestampBase = decoded.basePacketOffset();
			state.merge(decoded.values());
			if (decoded.error() != null) {
				state.error = decoded.error();
			}
			if (isAtFollowingMajor(outputMinor)) {
				state.error = "TIMESTAMP_RESULT_AT_INTERVAL_BOUNDARY";
			}
		}

		private void readTimestampAuxiliary(TtdMinorCounter.PositionedPacket positioned,
				TtdMinorCounter.PositionedPacket prior) {
			var packet = positioned.packet();
			if (prior != null && prior.packet().type() == TYPE_TIMESTAMP &&
				prior.minor() == positioned.minor()) {
				var state = states.get(Math.addExact(positioned.minor(), 1));
				state.offsets.add(packet.fileOffset());
				state.encodings.add("RDTSCP_AUXILIARY");
				state.merge(Map.of("RCX",
					Integer.toUnsignedLong(java.nio.ByteBuffer.wrap(packet.bytes(), 4, 4)
							.order(java.nio.ByteOrder.LITTLE_ENDIAN)
							.getInt())));
			}
		}

		private void readRegisters(TtdMinorCounter.PositionedPacket positioned) {
			var packet = positioned.packet();
			if (result.checkpoint() != null &&
				packet.fileOffset() == result.checkpoint().registers().fileOffset()) {
				return; // The hard-checkpoint state is installed at its resume alias, not twice.
			}
			// Adjacent boundary deltas already belong to the following major's checkpoint.
			// Do not create a second, unnormalized old-major:end snapshot for that packet.
			if (interval.nextMajor() != null &&
				packet.fileOffset() == interval.packets().getLast().fileOffset()) {
				return;
			}
			states.computeIfAbsent(positioned.minor(), ignored -> new CounterState())
					.add(packet, interval.streamId());
		}

		private void importState(long minor, CounterState state) throws Exception {
			TraceObject object = createStateObject(minor, state);
			String status = validateState(minor, state);
			if (status == null) {
				status = installState(object, minor, state);
			}
			object.setValue(Lifespan.ALL, "StateInstalled", status == null);
			object.setValue(Lifespan.ALL, "Status", status == null ? "INSTALLED" : status);
		}

		private TraceObject createStateObject(long minor, CounterState state) {
			var object =
				objects.createObject(KeyPath.parse("Replay.CounterUpdates[stream-" +
					interval.streamId() + "-" + Long.toHexString(interval.major()) + "-" +
					Long.toHexString(minor) + "]"));
			object.insert(Lifespan.ALL, ConflictResolution.DENY);
			object.setValue(Lifespan.ALL, "Major", interval.major());
			object.setValue(Lifespan.ALL, "Minor", minor);
			object.setValue(Lifespan.ALL, "StreamId", interval.streamId());
			object.setValue(Lifespan.ALL, "PacketOffsets",
				state.offsets.stream().mapToLong(Long::longValue).toArray());
			object.setValue(Lifespan.ALL, "RegisterNames",
				String.join(",", state.values.keySet()));
			object.setValue(Lifespan.ALL, "RegisterValues",
				state.values.values().stream().mapToLong(Long::longValue).toArray());
			for (var vector : state.vectors.entrySet()) {
				object.setValue(Lifespan.ALL, vector.getKey(), vector.getValue());
			}
			object.setValue(Lifespan.ALL, "StateProvenance",
				"RECORDED_VALUES_COUNTER_DERIVED_TIME");
			object.setValue(Lifespan.ALL, "DataEncoding", String.join(",", state.encodings));
			if (state.timestampBase != null) {
				object.setValue(Lifespan.ALL, "TimestampBasePacketOffset", state.timestampBase);
			}
			object.setValue(Lifespan.ALL, "PositionKnown", false);
			return object;
		}

		private String validateState(long minor, CounterState state) {
			if (state.error != null) {
				return state.error;
			}
			if (state.values.isEmpty() && state.vectors.isEmpty()) {
				return "NO_NAMED_REGISTERS";
			}
			if (minor > SNAPSHOT_MINOR_MASK) {
				return "MINOR_EXCEEDS_SNAPSHOT_ENCODING";
			}
			if (trace.getThreadManager()
					.getThreadsByPath("Threads[stream-" + interval.streamId() + "]")
					.isEmpty()) {
				return "NO_THREAD_ID";
			}
			return null;
		}

		private String installState(TraceObject object, long minor, CounterState state)
				throws Exception {
			long snap = snapshotKey(interval.major(), (int) minor);
			object.setValue(Lifespan.ALL, "Snapshot", snap);
			if (trace.getTimeManager().getSnapshot(snap, false) != null &&
				!memoryOnlyMinors.contains(minor)) {
				return "COLLISION_WITH_EXISTING_CHECKPOINT";
			}
			writeCounterState(trace, snap, interval.streamId(), state, range);
			trace.getTimeManager()
					.getSnapshot(snap, false)
					.setDescription(
						"TTD " +
							Long.toHexString(interval.major())
									.toUpperCase(Locale.ROOT) +
							":" +
							Long.toHexString(minor).toUpperCase(Locale.ROOT) +
							" RECORDED partial registers / counter-derived time (stream " +
							interval.streamId() + ")");
			return null;
		}
	}

	/**
	 * Imports the corroborated 28-byte SyntheticWrite envelope without guessing capture timing.
	 */
	private static boolean importSyntheticWrite(Trace trace,
			TtdExecutionPacketReader.MajorInterval interval,
			TtdMinorCounter.PositionedPacket positioned, long instructionPacketOffset)
			throws Exception {
		var packet = positioned.packet();
		byte[] bytes = decodeSyntheticWrite(positioned);
		if (bytes == null) {
			return false;
		}
		writeSyntheticEvidence(trace, interval, positioned, instructionPacketOffset, bytes);
		return publishSyntheticWrite(trace, interval, positioned, bytes);
	}

	/** Returns the corroborated 28-byte environment, or null for another synthetic-write form. */
	static byte[] decodeSyntheticWrite(TtdMinorCounter.PositionedPacket positioned) {
		var packet = positioned.packet();
		byte[] raw = packet.bytes();
		boolean supported = packet.subType() == 0 && packet.parameter() == 0 &&
			raw.length == CACHE_PACKET_SIZE && raw[CACHE_BYTES_OFFSET] == 0x1b &&
			raw[41] == 0 && raw[42] == 0 && raw[43] == 0 &&
			packet.guestAddress() != null && positioned.minor() <= SNAPSHOT_MINOR_MASK;
		return supported ? Arrays.copyOfRange(raw, 13, 41) : null;
	}

	private static void writeSyntheticEvidence(Trace trace,
			TtdExecutionPacketReader.MajorInterval interval,
			TtdMinorCounter.PositionedPacket positioned, long instructionPacketOffset,
			byte[] bytes) {
		var packet = positioned.packet();
		long snap = snapshotKey(interval.major(), (int) positioned.minor());
		var objects = trace.getObjectManager();
		var object = objects.createObject(KeyPath.parse(
			"Replay.MemoryOutputs[" + Long.toHexString(packet.fileOffset()) + "]"));
		object.insert(Lifespan.ALL, ConflictResolution.DENY);
		object.setValue(Lifespan.ALL, "Major", interval.major());
		object.setValue(Lifespan.ALL, "Minor", positioned.minor());
		object.setValue(Lifespan.ALL, "Snapshot", snap);
		object.setValue(Lifespan.ALL, "PacketOffset", packet.fileOffset());
		object.setValue(Lifespan.ALL, "InstructionPacketOffset", instructionPacketOffset);
		object.setValue(Lifespan.ALL, "Address", packet.guestAddress());
		object.setValue(Lifespan.ALL, "Bytes", bytes);
		object.setValue(Lifespan.ALL, "PositionKnown", false);
	}

	private static boolean publishSyntheticWrite(Trace trace,
			TtdExecutionPacketReader.MajorInterval interval,
			TtdMinorCounter.PositionedPacket positioned, byte[] bytes) throws Exception {
		long snap = snapshotKey(interval.major(), (int) positioned.minor());
		var snapshot = trace.getTimeManager().getSnapshot(snap, false);
		boolean createdSnapshot = snapshot == null;
		if (snapshot == null) {
			snapshot = trace.getTimeManager().getSnapshot(snap, true);
			snapshot.setDescription(
				"TTD " + Long.toHexString(interval.major()).toUpperCase(Locale.ROOT) + ":" +
					Long.toHexString(positioned.minor()).toUpperCase(Locale.ROOT) +
					" RECORDED synthetic memory output");
		}
		var thread = trace.getThreadManager()
				.getThreadsByPath("Threads[stream-" + interval.streamId() + "]")
				.stream()
				.findFirst()
				.orElse(null);
		if (thread != null) {
			snapshot.setEventThread(thread);
		}
		writeSyntheticMemory(trace, positioned.packet(), snap, bytes);
		return createdSnapshot;
	}

	private static void writeSyntheticMemory(Trace trace,
			TtdExecutionPacketReader.MajorPacket packet, long snap, byte[] bytes) throws Exception {
		var address = trace.getBaseAddressFactory()
				.getDefaultAddressSpace()
				.getAddress(packet.guestAddress());
		var range = new AddressRangeImpl(address, bytes.length);
		trace.getMemoryManager().putBytes(snap, address, java.nio.ByteBuffer.wrap(bytes));
		if (trace.getTimeManager().getSnapshot(snap + 1, false) == null) {
			trace.getMemoryManager().setState(snap + 1, range, TraceMemoryState.UNKNOWN);
		}
		if (trace.getMemoryManager().getRegionsIntersecting(Lifespan.at(snap), range).isEmpty()) {
			var region = trace.getMemoryManager()
					.addRegion("Memory[synthetic-" + Long.toHexString(packet.fileOffset()) + "]",
						Lifespan.at(snap), range, TraceMemoryFlag.READ, TraceMemoryFlag.WRITE);
			region.getObject().setValue(Lifespan.ALL, "TimingKnown", false);
			region.getObject().setValue(Lifespan.ALL, "PermissionsKnown", false);
		}
	}

	private static void suppressEmulationGaps(Trace trace,
			List<TtdRecordedEntryCursor.Result> stopped,
			Map<Long, TtdEmulationGap.Span> spans, TaskMonitor monitor) throws Exception {
		if (stopped.isEmpty()) {
			return;
		}
		new GapSuppressor(trace, spans, monitor).suppress(stopped);
	}

	/** Removes speculative observations while retaining separately recorded memory evidence. */
	private static final class GapSuppressor {
		private final Trace trace;
		private final Map<Long, TtdEmulationGap.Span> spans;
		private final TaskMonitor monitor;
		private final AddressRange registerRange;
		private final Set<Long> suppressed = new HashSet<>();
		private final Set<Long> recordedMemorySnapshots = new HashSet<>();

		GapSuppressor(Trace trace, Map<Long, TtdEmulationGap.Span> spans, TaskMonitor monitor) {
			this.trace = trace;
			this.spans = spans;
			this.monitor = monitor;
			registerRange = registerRange(trace);
		}

		void suppress(List<TtdRecordedEntryCursor.Result> stopped) throws Exception {
			findRecordedMemory();
			try (Transaction tx = trace.openTransaction("Suppress unanchored emulation gaps")) {
				for (var stop : stopped) {
					monitor.checkCancelled();
					new Gap(stop).suppress();
				}
				markSuppressedEvidence();
			}
		}

		private void findRecordedMemory() {
			for (var evidence : trace.getObjectManager().getAllObjects().toList()) {
				if (evidence.getCanonicalPath()
						.toString()
						.startsWith("Replay.MemoryOutputs[")) {
					var value = evidence.getValue(0, "Snapshot");
					if (value != null && value.getValue() instanceof Long snap) {
						recordedMemorySnapshots.add(snap);
					}
				}
			}
		}

		private void markSuppressedEvidence() {
			for (var object : trace.getObjectManager().getAllObjects().toList()) {
				if (!object.getCanonicalPath().toString().startsWith("Replay.")) {
					continue;
				}
				var value = object.getValue(0, "Snapshot");
				if (value != null && value.getValue() instanceof Long snap &&
					suppressed.contains(snap)) {
					object.setValue(Lifespan.ALL, "Snapshot", null);
					object.setValue(Lifespan.ALL, "TimelineSuppressed", true);
					object.setValue(Lifespan.ALL, "StateInstalled", false);
				}
			}
		}

		private final class Gap {
			private final TtdRecordedEntryCursor.Result stop;
			private final long start;
			private final TraceThread thread;
			private final List<TraceSnapshot> snapshots;
			private Long resume;
			private TtdEmulationGap.Count count;
			private TraceObject object;

			Gap(TtdRecordedEntryCursor.Result stop) {
				this.stop = stop;
				start = snapshotKey(stop.entryMajor(), stop.steps().size());
				thread = trace.getThreadManager()
						.getThreadsByPath("Threads[stream-" + stop.streamId() + "]")
						.stream()
						.findFirst()
						.orElse(null);
				snapshots = new ArrayList<>(trace.getTimeManager().getAllSnapshots());
				snapshots.sort(
					Comparator.comparingLong(ghidra.trace.model.time.TraceSnapshot::getKey));
			}

			void suppress() throws Exception {
				if (thread == null) {
					return;
				}
				resume = findResume();
				count =
					TtdEmulationGap.count(stop.streamId(), stop.entryMajor(), stop.steps().size(),
						resume == null ? null : resume >>> SNAPSHOT_MAJOR_SHIFT,
						resume == null ? 0 : resume & SNAPSHOT_MINOR_MASK,
						spans);
				createGapObject();
				markResume();
				markLastInstruction();
				suppressSnapshots();
				clearRetainedState();
			}

			private Long findResume() {
				Register rip = trace.getBaseLanguage().getRegister("RIP");
				for (var snapshot : snapshots) {
					if (snapshot.getKey() <= start || !thread.equals(snapshot.getEventThread())) {
						continue;
					}
					var stack = trace.getStackManager().getStack(thread, snapshot.getKey(), false);
					var frame = stack == null ? null : stack.getFrame(snapshot.getKey(), 0, false);
					var registers = frame == null ? null
							: trace.getMemoryManager().getMemoryRegisterSpace(frame, false);
					if (registers != null &&
						registers.getState(snapshot.getKey(), rip) == TraceMemoryState.KNOWN) {
						return snapshot.getKey();
					}
				}
				return null;
			}

			private void createGapObject() {
				String key =
					"stream-" + stop.streamId() + "-" + Long.toHexString(stop.entryMajor()) + "-" +
						Integer.toHexString(stop.steps().size());
				object = trace.getObjectManager()
						.createObject(KeyPath.parse("Replay.EmulationGaps[" + key + "]"));
				object.insert(Lifespan.ALL, ConflictResolution.DENY);
				object.setValue(Lifespan.ALL, "StreamId", stop.streamId());
				object.setValue(Lifespan.ALL, "StartMajor", stop.entryMajor());
				object.setValue(Lifespan.ALL, "StartMinor", stop.steps().size());
				object.setValue(Lifespan.ALL, "FailurePC", stop.nextPc());
				object.setValue(Lifespan.ALL, "Reason", stop.reason().name());
				object.setValue(Lifespan.ALL, "Detail", stop.detail());
				object.setValue(Lifespan.ALL, "MissedTicksKnown", count.known());
				object.setValue(Lifespan.ALL, "CountedMissingTicks", count.ticks());
				object.setValue(Lifespan.ALL, "CountStatus", count.status());
				object.setValue(Lifespan.ALL, "ResumeFound", resume != null);
				if (count.known()) {
					object.setValue(Lifespan.ALL, "MissedMinorTicks", count.ticks());
				}
			}

			private void markResume() {
				if (resume != null) {
					object.setValue(Lifespan.ALL, "ResumeSnapshot", resume);
					object.setValue(Lifespan.ALL, "ResumeMajor", resume >>> SNAPSHOT_MAJOR_SHIFT);
					object.setValue(Lifespan.ALL, "ResumeMinor", resume & SNAPSHOT_MINOR_MASK);
					var anchor = trace.getTimeManager().getSnapshot(resume, false);
					anchor.setDescription("RESYNC after gap (" +
						(count.known() ? count.ticks() + " candidate minor ticks missed"
								: "missed ticks unknown") +
						"): " + anchor.getDescription());
				}
			}

			private void markLastInstruction() {
				if (!stop.steps().isEmpty()) {
					var last = trace.getTimeManager().getSnapshot(start - 1, false);
					if (last != null) {
						last.setDescription(last.getDescription() + "; EMULATION STOP at " +
							Long.toHexString(stop.entryMajor()).toUpperCase(Locale.ROOT) + ":" +
							Integer.toHexString(stop.steps().size()).toUpperCase(Locale.ROOT) +
							"; " + (count.known() ? count.ticks() + " candidate minor ticks omitted"
									: "gap length unknown"));
					}
				}
			}

			private void suppressSnapshots() throws CancelledException {
				int removed = 0;
				int memoryRetained = 0;
				for (var snapshot : snapshots) {
					monitor.checkCancelled();
					long snap = snapshot.getKey();
					if (snap < start || (resume != null && snap >= resume) ||
						!thread.equals(snapshot.getEventThread())) {
						continue;
					}
					clearSnapshotRegisters(snap);
					if (recordedMemorySnapshots.contains(snap)) {
						// Recorded memory remains evidence even without a coherent processor state.
						snapshot.setDescription("RECORDED memory output inside emulation gap; " +
							"register/PC state unknown: " + snapshot.getDescription());
						memoryRetained++;
					}
					else {
						removeSnapshot(snapshot);
						removed++;
					}
				}
				object.setValue(Lifespan.ALL, "SuppressedSnapshots", removed);
				object.setValue(Lifespan.ALL, "RecordedMemorySnapshotsRetained", memoryRetained);
			}

			private void clearSnapshotRegisters(long snap) {
				var stack = trace.getStackManager().getStack(thread, snap, false);
				var frame = stack == null ? null : stack.getFrame(snap, 0, false);
				if (frame != null) {
					var registers =
						trace.getMemoryManager().getMemoryRegisterSpace(frame, false);
					if (registers != null) {
						registers.removeBytes(snap, registers.getAddressSpace()
								.getAddress(
									registerRange.getMinAddress().getOffset()),
							Math.toIntExact(registerRange.getLength()));
						registers.setState(snap, registerRange, TraceMemoryState.UNKNOWN);
					}
					frame.setProgramCounter(Lifespan.at(snap), null);
				}
			}

			private void removeSnapshot(TraceSnapshot snapshot) {
				long snap = snapshot.getKey();
				var memory = trace.getMemoryManager();
				var known = new AddressSet(memory.getAddressesWithState(snap,
					state -> state == TraceMemoryState.KNOWN));
				for (var range : known) {
					memory.removeBytes(snap, range.getMinAddress(),
						Math.toIntExact(range.getLength()));
				}
				snapshot.delete();
				suppressed.add(snap);
			}

			private void clearRetainedState() {
				// Clear retained PC display through the omitted range, not just the time markers.
				long lastGood = start - 1;
				var stack = trace.getStackManager().getStack(thread, lastGood, false);
				var frame = stack == null ? null : stack.getFrame(lastGood, 0, false);
				if (frame != null) {
					frame.setProgramCounter(
						Lifespan.span(start, resume == null ? Long.MAX_VALUE : resume - 1), null);
					var registers = trace.getMemoryManager().getMemoryRegisterSpace(frame, false);
					if (registers != null) {
						registers.setState(start, registerRange, TraceMemoryState.UNKNOWN);
					}
				}
			}
		}
	}

	@Override
	public String getName() {
		return "WinDbg TTD Recording";
	}

	private static void filterMajorStates(Trace trace, TaskMonitor monitor) throws Exception {
		try (Transaction tx =
			trace.openTransaction("Display complete core-register major states")) {
			long visible = 0;
			for (var snapshot : new ArrayList<>(trace.getTimeManager().getAllSnapshots())) {
				monitor.checkCancelled();
				long snap = snapshot.getKey();
				if (snap == 0) {
					continue;
				} // Catalogue metadata is always accessible.
				boolean complete = hasCompleteMajorState(trace, snapshot);
				writeMajorVisibility(trace, snap, complete);
				if (complete) {
					visible++;
				}
				else {
					snapshot.delete();
				} // Display filter: retain recovered data/evidence for inspection.
			}
			trace.getObjectManager()
					.getRootObject()
					.setValue(Lifespan.ALL, "RecoveredMajorCount", visible);
			trace.getObjectManager()
					.getRootObject()
					.setValue(Lifespan.ALL, "MajorStateFilter",
						"Complete GPRs/RIP/RFLAGS at major:0 only; " +
							"not a completeness claim for memory or vectors");
		}
	}

	private static boolean hasCompleteMajorState(Trace trace, TraceSnapshot snapshot) {
		long snap = snapshot.getKey();
		if ((snap & SNAPSHOT_MINOR_MASK) != 0 || snapshot.getEventThread() == null) {
			return false;
		}
		var stack = trace.getStackManager().getStack(snapshot.getEventThread(), snap, false);
		var frame = stack == null ? null : stack.getFrame(snap, 0, false);
		var registers = frame == null ? null
				: trace.getMemoryManager().getMemoryRegisterSpace(frame, false);
		if (registers == null) {
			return false;
		}
		for (String name : CORE_REGISTERS) {
			Register register = trace.getBaseLanguage().getRegister(name);
			if (register == null || registers.getState(snap, register) != TraceMemoryState.KNOWN) {
				return false;
			}
		}
		return true;
	}

	private static void writeMajorVisibility(Trace trace, long snap, boolean complete) {
		if ((snap & SNAPSHOT_MINOR_MASK) != 0) {
			return;
		}
		var major = trace.getObjectManager()
				.getObjectByCanonicalPath(KeyPath.parse(
					"Replay.Majors[" + Long.toHexString(snap >>> SNAPSHOT_MAJOR_SHIFT) + "]"));
		if (major != null) {
			major.setValue(Lifespan.ALL, "CoreRegistersComplete", complete);
			major.setValue(Lifespan.ALL, "SummaryVisible", complete);
		}
	}

	@Override
	public LoaderTier getTier() {
		return LoaderTier.GENERIC_TARGET_LOADER;
	}

	@Override
	public int getTierPriority() {
		return 0;
	}

	private static File findRun(ByteProvider provider) {
		File run = provider.getFile();
		if (run != null && run.getName().toLowerCase(Locale.ROOT).endsWith(".idx")) {
			Recording recording = findRecording(provider);
			return recording == null ? null : recording.run();
		}
		if (run == null || !run.isFile() ||
			!run.getName().toLowerCase(Locale.ROOT).endsWith(".run")) {
			return null;
		}
		try (TtdPageFileReader pages = new TtdPageFileReader(run)) {
			if (!hasSupportedRunHeader(run)) {
				return null;
			}
			var streams = pages.readStreams();
			return streams.isEmpty() ? null : run;
		}
		catch (IOException e) {
			return null;
		}
	}

	@Override
	public Collection<LoadSpec> findSupportedLoadSpecs(ByteProvider provider) {
		return findRun(provider) == null ? List.of()
				: List.of(new LoadSpec(this, 0,
					new LanguageCompilerSpecPair("x86:LE:64:default", "windows"), true));
	}

	@Override
	public String getPreferredFileName(ByteProvider provider) {
		File run = findRun(provider);
		if (run == null) {
			return Loader.super.getPreferredFileName(provider);
		}
		return run.getName().substring(0, run.getName().length() - 4);
	}

	@Override
	public LoadResults<? extends DomainObject> load(ImporterSettings settings)
			throws IOException, CancelledException, VersionException, LoadException {
		String optionError =
			validateOptions(settings.provider(), settings.loadSpec(), settings.options(), null);
		if (optionError != null) {
			throw new LoadException(optionError);
		}
		return new ImportSession(settings).load();
	}

	/** Keeps one import's state together while its phases update the same trace. */
	private final class ImportSession {
		private final ImporterSettings settings;
		private final TaskMonitor monitor;
		private final File run;
		private final boolean emulateEntry;
		private final boolean fullMajorsOnly;
		private final int majorLimit;
		private final NavigableMap<Long, Markers> majors = new TreeMap<>();
		private final List<TtdRecordedEntryCursor.Result> stopped = new ArrayList<>();
		private final Map<Long, TtdEmulationGap.Span> counterSpans = new HashMap<>();
		private List<TtdThreadContextReader.ThreadContext> contexts;
		private Trace trace;
		private Language language;
		private boolean truncated;
		private long contextOrdinal;
		private int contextCount;

		ImportSession(ImporterSettings settings) throws LoadException {
			this.settings = settings;
			monitor = settings.monitor();
			run = findRun(settings.provider());
			if (run == null) {
				throw new LoadException(
					"Select a readable TTD .run file with complete page chains");
			}
			emulateEntry = isOptionEnabled(EMULATE_ENTRY_OPTION);
			fullMajorsOnly = isOptionEnabled(FULL_MAJOR_STATES_OPTION);
			majorLimit = getMajorLimit();
		}

		private boolean isOptionEnabled(String name) {
			return settings.options() != null && settings.options()
					.stream()
					.anyMatch(option -> name.equals(option.getName()) &&
						Boolean.TRUE.equals(option.getValue()));
		}

		private int getMajorLimit() {
			return settings.options() == null ? MAX_MAJORS
					: settings.options()
							.stream()
							.filter(option -> MAJOR_LIMIT_OPTION.equals(option.getName()))
							.map(option -> (Integer) option.getValue())
							.findFirst()
							.orElse(MAX_MAJORS);
		}

		LoadResults<? extends DomainObject> load() throws IOException, CancelledException,
				VersionException, LoadException {
			monitor.initialize(1000, "Validating TTD recording");
			Recording pair = findRecording(settings.provider());
			progress(monitor, 40, "Importing TTD catalogues and recorded capture evidence");
			trace = importStreamInformation(run, pair == null ? null : pair.index(),
				settings.importName(), settings.consumer(), monitor);
			language = trace.getBaseLanguage();
			try {
				importState();
				finishImport();
				return new LoadResults<>(new Loaded<>(trace, settings));
			}
			catch (Exception e) {
				trace.release(settings.consumer());
				if (e instanceof CancelledException cancelled) {
					throw cancelled;
				}
				throw new LoadException("Could not import experimental TTD schedule: " +
					e.getMessage(), e);
			}
		}

		private void importState() throws Exception {
			progress(monitor, 300, "Reading TTD thread entry contexts");
			contexts = TtdThreadContextReader.read(run, monitor);
			readMajors();
			importTimeline();
			importInitialState();
			importEntryRuns();
			importCounterIntervals();
			progress(monitor, 945, "Resolving TTD emulation gaps");
			suppressEmulationGaps(trace, stopped, counterSpans, monitor);
			if (fullMajorsOnly) {
				progress(monitor, 970, "Filtering complete TTD major states");
				filterMajorStates(trace, monitor);
			}
		}

		private void readMajors() throws IOException, CancelledException {
			progress(monitor, 350, "Walking TTD major markers");
			// Keep only the lowest numeric major candidates. Process all streams even if the
			// view is truncated, so a late malformed packet still fails the entire walk.
			TtdExecutionPacketReader.forEachWalkedMarker(run, this::addMarker, monitor);
			progress(monitor, 430, "Correlating TTD register boundaries");
			TtdExecutionPacketReader.forEachRegisterBoundary(run, (marker, packet) -> {
				Markers selected = majors.get(marker.major());
				if (selected != null && selected.offsets.size() == 1 &&
					selected.offsets.get(0) == marker.fileOffset()) {
					selected.registerPacket = packet;
				}
			}, monitor);
		}

		private void addMarker(TtdExecutionPacketReader.SequenceMarker marker) {
			long major = marker.major();
			if (major <= 0) {
				return; // Snapshot 0 is catalogue metadata, not an execution position.
			}
			Markers observed = majors.get(major);
			if (observed == null) {
				if (majorLimit > 0 && majors.size() == majorLimit) {
					truncated = true;
					if (major >= majors.lastKey()) {
						return;
					}
					// The Markers value owns its offsets, so removing it also removes the
					// selection input used by later register-boundary and counter passes.
					majors.pollLastEntry();
				}
				observed = new Markers();
				majors.put(major, observed);
			}
			observed.add(marker);
		}

		private void importTimeline() throws CancelledException {
			progress(monitor, 480, "Creating TTD major timeline");
			try (Transaction tx = trace.openTransaction("Import .run-only schedule guesses")) {
				var objects = trace.getObjectManager();
				initializeSchedule(objects);
				long majorOrdinal = 0;
				for (var entry : majors.entrySet()) {
					monitor.checkCancelled();
					monitor.setProgress(portion(480, 90, majorOrdinal++, majors.size()));
					importMajor(entry.getKey(), entry.getValue());
				}
			}
		}

		private void initializeSchedule(TraceObjectManager objects) {
			TraceObject root = objects.getRootObject();
			root.setValue(Lifespan.ALL, "RunFile", run.getAbsolutePath());
			root.setValue(Lifespan.ALL, "ReplayMode", "EXPERIMENTAL_RUN_ONLY_SCHEDULE_GUESS");
			root.setValue(Lifespan.ALL, "EmulatorUsed", emulateEntry && !contexts.isEmpty());
			root.setValue(Lifespan.ALL, "TimelineStatus",
				"GUESS ONLY: numeric major markers are sorted, unique marker streams " +
					"are candidate owners, and bounded entry instructions are guessed minors. " +
					"Walked 0x23 values are placed at supported counter-derived minors " +
					"or adjacent " +
					"major checkpoints. Hard resumes and timestamp results use recorded state. " +
					"Event threads remain candidates; " +
					"ordinary instruction/state gaps are unknown.");
			root.setValue(Lifespan.ALL, "MemoryTimeline",
				"Only matched recorded-PC opcode bytes and supported synthetic-write outputs are " +
					"installed at counter candidate snapshots. " +
					"Other memory, lifetimes, and permissions remain unknown.");
			TraceObject schedule = objects.createObject(KeyPath.parse("Replay"));
			schedule.insert(Lifespan.ALL, ConflictResolution.DENY);
			schedule.setValue(Lifespan.ALL, "MajorLimit", majorLimit);
			schedule.setValue(Lifespan.ALL, "IndexedMajors", majors.size());
			schedule.setValue(Lifespan.ALL, "Truncated", truncated);
			schedule.setValue(Lifespan.ALL, "SnapshotEncoding",
				"snap = (major << 16) | minor; 0 = catalogue");
			schedule.setValue(Lifespan.ALL, "Description",
				"GUESS: one stream per walked 04 01 major if unambiguous; minor 0 " +
					"is assumed. Supported cache/exit/timestamp deltas and explicit instruction " +
					"steps locate partial register updates. Omitted registers are unknown; " +
					"unsupported counter forms stop that interval. " +
					"Entry replay is separately labeled.");
			objects.createObject(KeyPath.parse("Replay.Majors"))
					.insert(Lifespan.ALL, ConflictResolution.DENY);
			objects.createObject(KeyPath.parse("Replay.EntryRuns"))
					.insert(Lifespan.ALL, ConflictResolution.DENY);
			objects.createObject(KeyPath.parse("Replay.EmulationFailures"))
					.insert(Lifespan.ALL, ConflictResolution.DENY);
			objects.createObject(KeyPath.parse("Replay.EmulationGaps"))
					.insert(Lifespan.ALL, ConflictResolution.DENY);
			objects.createObject(KeyPath.parse("Replay.CounterUpdates"))
					.insert(Lifespan.ALL, ConflictResolution.DENY);
			objects.createObject(KeyPath.parse("Replay.HardCheckpoints"))
					.insert(Lifespan.ALL, ConflictResolution.DENY);
			objects.createObject(KeyPath.parse("Replay.Instructions"))
					.insert(Lifespan.ALL, ConflictResolution.DENY);
			objects.createObject(KeyPath.parse("Replay.MemoryOutputs"))
					.insert(Lifespan.ALL, ConflictResolution.DENY);
		}

		private void importMajor(long major, Markers markers) {
			var objects = trace.getObjectManager();
			trace.getTimeManager()
					.getSnapshot(snapshotKey(major, 0), true)
					.setDescription(
						"GUESS: walked .run major " + Long.toHexString(major) +
							"; minor count and owner unverified");
			TraceObject object = objects.createObject(KeyPath.parse(
				"Replay.Majors[" + Long.toHexString(major) + "]"));
			object.insert(Lifespan.ALL, ConflictResolution.DENY);
			object.setValue(Lifespan.ALL, "Major", major);
			object.setValue(Lifespan.ALL, "Snapshot", snapshotKey(major, 0));
			object.setValue(Lifespan.ALL, "MarkerOffsets",
				markers.offsets.stream().mapToLong(Long::longValue).toArray());
			object.setValue(Lifespan.ALL, "StreamIds",
				markers.streams.stream().mapToInt(Integer::intValue).toArray());
			object.setValue(Lifespan.ALL, "OwnerStreamGuess", markers.ownerGuess());
			object.setValue(Lifespan.ALL, "OwnerKnown", false);
			object.setValue(Lifespan.ALL, "MinorZeroAssumed", true);
			object.setValue(Lifespan.ALL, "MinorCountKnown", false);
		}

		private void importInitialState() throws Exception {
			progress(monitor, 570, "Installing TTD recorded entry and boundary state");
			// These are recorded entry contexts, not state for every marker snapshot.
			importRecordedThreadContexts(trace, contexts, monitor, major -> snapshotKey(major, 0));
			importCheckpoints(trace, majors, contexts, monitor);
			importEntryResumes(trace, run, contexts, majors, monitor);
		}

		private void importEntryRuns() throws Exception {
			try (Transaction tx = trace.openTransaction("Import bounded entry minor guesses")) {
				List<TtdThreadContextReader.ThreadContext> emulatedContexts =
					emulateEntry ? contexts
							: List.<TtdThreadContextReader.ThreadContext> of();
				contextCount = emulatedContexts.size();
				for (var context : emulatedContexts) {
					monitor.checkCancelled();
					monitor.setProgress(
						portion(570, 180, contextOrdinal++, emulatedContexts.size()));
					importContext(context);
				}
			}
		}

		private Set<Long> selectSequenceMarkers(TtdThreadContextReader.ThreadContext context) {
			Set<Long> sequenceMarkers = new HashSet<>();
			for (var markers : majors.tailMap(context.majorCandidate(), true).values()) {
				if (markers.offsets.size() != 1 || markers.ownerGuess() != context.streamId()) {
					break;
				}
				sequenceMarkers.add(markers.offsets.get(0));
				if (sequenceMarkers.size() == MAX_ENTRY_SEQUENCE_MAJORS) {
					break;
				}
			}
			return sequenceMarkers;
		}

		private void importContext(TtdThreadContextReader.ThreadContext context) throws Exception {
			monitor.setMessage("Emulating bounded TTD entry sequence for stream " +
				context.streamId());
			Set<Long> sequenceMarkers = selectSequenceMarkers(context);
			if (sequenceMarkers.isEmpty()) {
				return;
			}
			var sequence = TtdRecordedEntryCursor.replaySequence(run, context, language,
				MAX_ENTRY_STEPS, sequenceMarkers, monitor);
			boolean initialInterval = true;
			for (var result : sequence.intervals()) {
				long keyMajor = initialInterval ? context.majorCandidate() : result.entryMajor();
				initialInterval = false;
				new EntryRunImporter(context, sequence, result).importResult(keyMajor);
			}
		}

		/** Writes one interval's state and evidence inside the entry-import transaction. */
		private final class EntryRunImporter {
			private final TtdThreadContextReader.ThreadContext context;
			private final TtdRecordedEntryCursor.Sequence sequence;
			private final TtdRecordedEntryCursor.Result result;
			private final TraceObjectManager objects = trace.getObjectManager();
			private final boolean completedInterval;
			private final boolean stepsEncodable;
			private final boolean install;
			private TraceObject entry;

			EntryRunImporter(TtdThreadContextReader.ThreadContext context,
					TtdRecordedEntryCursor.Sequence sequence,
					TtdRecordedEntryCursor.Result result) {
				this.context = context;
				this.sequence = sequence;
				this.result = result;
				completedInterval =
					result.reason() == TtdRecordedEntryCursor.StopReason.MAJOR_COMPLETE;
				stepsEncodable = result.steps()
						.stream()
						.allMatch(step -> step.inferredOrdinal() >= 0 &&
							step.inferredOrdinal() <= SNAPSHOT_MINOR_MASK);
				Markers candidate = majors.get(result.entryMajor());
				install = stepsEncodable && candidate != null && candidate.offsets.size() == 1 &&
					candidate.ownerGuess() == context.streamId() &&
					candidate.offsets.get(0) == result.selectedMarkerOffset();
			}

			void importResult(long keyMajor) throws Exception {
				importBoundary();
				createEntry(keyMajor);
				writeSpecialResults();
				writeStop();
				writeInputs();
				writeInstalledState();
				importPersistentMajor();
				importSteps();
			}

			private void importBoundary() throws Exception {
				if (result.reason() == TtdRecordedEntryCursor.StopReason.TIMING_BOUNDARY &&
					!result.stopRegisters().isEmpty()) {
					var interval =
						TtdExecutionPacketReader.readMajorInterval(run, context.streamId(),
							result.entryMajor(), monitor);
					var counter = TtdMinorCounter.analyze(interval, monitor);
					if (counter.complete() && counter.nextMajor() != null &&
						counter.progress() == result.steps().size()) {
						var boundary = new TreeMap<>(context.registers());
						boundary.putAll(result.stopRegisters());
						long snap = snapshotKey(counter.nextMajor(), 0);
						writeCheckpoint(trace, snap, context.streamId(), boundary,
							registerRange(trace));
						var majorObject = objects.getObjectByCanonicalPath(KeyPath.parse(
							"Replay.Majors[" + Long.toHexString(counter.nextMajor()) +
								"]"));
						if (majorObject != null) {
							majorObject.setValue(Lifespan.ALL, "StateStatus",
								"EMULATED_TO_RECORDED_BOUNDARY");
							majorObject.setValue(Lifespan.ALL, "BoundaryRule",
								"COUNTER_NORMALIZED_NEXT_MAJOR");
							majorObject.setValue(Lifespan.ALL, "RegisterProvenance",
								"EMULATED_FROM_RECORDED_INPUTS");
							majorObject.setValue(Lifespan.ALL, "StateDetail",
								"State after the final ordinary instruction, " +
									"before the recorded control event.");
						}
						trace.getTimeManager()
								.getSnapshot(snap, false)
								.setDescription("TTD " +
									Long.toHexString(counter.nextMajor())
											.toUpperCase(Locale.ROOT) +
									":0 EMULATED state at recorded control boundary");
					}
				}
			}

			private void createEntry(long keyMajor) {
				String key = "stream-" + context.streamId() + "-" + Long.toHexString(keyMajor);
				entry = objects.createObject(KeyPath.parse(
					"Replay.EntryRuns[" + key + "]"));
				entry.insert(Lifespan.ALL, ConflictResolution.DENY);
				entry.setValue(Lifespan.ALL, "StreamId", context.streamId());
				entry.setValue(Lifespan.ALL, "InitialMajor", context.majorCandidate());
				entry.setValue(Lifespan.ALL, "SelectedMajor", result.entryMajor());
				entry.setValue(Lifespan.ALL, "SelectedMarkerOffset",
					result.selectedMarkerOffset());
				entry.setValue(Lifespan.ALL, "EntryPacketOffset", context.packetOffset());
				entry.setValue(Lifespan.ALL, "StepCount", result.steps().size());
				entry.setValue(Lifespan.ALL, "PersistentFromMajor",
					context.majorCandidate());
				entry.setValue(Lifespan.ALL, "IntervalComplete",
					result.reason() == TtdRecordedEntryCursor.StopReason.MAJOR_COMPLETE);
			}

			private void writeSpecialResults() {
				var specialResults = sequence.specialResults()
						.stream()
						.filter(s -> s.major() == result.entryMajor())
						.toList();
				entry.setValue(Lifespan.ALL, "SpecialInstructionOffsets",
					specialResults.stream()
							.mapToLong(
								TtdRecordedEntryCursor.SpecialResult::instructionOffset)
							.toArray());
				entry.setValue(Lifespan.ALL, "SpecialResultOffsets", specialResults.stream()
						.mapToLong(TtdRecordedEntryCursor.SpecialResult::registerOffset)
						.toArray());
				entry.setValue(Lifespan.ALL, "SpecialMinors", specialResults.stream()
						.mapToInt(TtdRecordedEntryCursor.SpecialResult::minor)
						.toArray());
				entry.setValue(Lifespan.ALL, "SpecialKinds", specialResults.stream()
						.map(TtdRecordedEntryCursor.SpecialResult::kind)
						.collect(java.util.stream.Collectors.joining(",")));
			}

			private void writeStop() {
				entry.setValue(Lifespan.ALL, "StepLimit", MAX_ENTRY_STEPS);
				entry.setValue(Lifespan.ALL, "CodeLineCount", result.codeLines());
				if (result.stackLineOffset() != null) {
					entry.setValue(Lifespan.ALL, "StackLineOffset",
						result.stackLineOffset());
				}
				entry.setValue(Lifespan.ALL, "StopReason", result.reason().name());
				entry.setValue(Lifespan.ALL, "StopDetail", stepsEncodable ? result.detail()
						: "Recovered minor exceeds the snapshot encoding; interval not installed");
				entry.setValue(Lifespan.ALL, "EmulationFailureCount",
					completedInterval ||
						result.reason() == TtdRecordedEntryCursor.StopReason.BUDGET ? 0
								: 1);
				if (!completedInterval) {
					var stoppedAt = objects.createObject(
						KeyPath.parse("Replay.EmulationFailures[stream-" +
							context.streamId() + "-" +
							Long.toHexString(result.entryMajor()) + "-" +
							Integer.toHexString(result.steps().size()) + "]"));
					stoppedAt.insert(Lifespan.ALL, ConflictResolution.DENY);
					stoppedAt.setValue(Lifespan.ALL, "Major", result.entryMajor());
					stoppedAt.setValue(Lifespan.ALL, "Minor", result.steps().size());
					stoppedAt.setValue(Lifespan.ALL, "StreamId", context.streamId());
					stoppedAt.setValue(Lifespan.ALL, "PC", result.nextPc());
					stoppedAt.setValue(Lifespan.ALL, "Action",
						"STOP_RECORDING_UNTIL_RECORDED_RIP");
					stoppedAt.setValue(Lifespan.ALL, "Detail", result.detail());
				}
			}

			private void writeInputs() {
				entry.setValue(Lifespan.ALL, "InputPolicy", "COUNTER_TIMED_CACHE_INPUTS");
				// Bus-lock markers elide at these minors; the locked instructions' own
				// p-code executed. Single-thread semantics only, not atomic ordering proof.
				entry.setValue(Lifespan.ALL, "LockMarkerCount",
					result.lockMarkerCount());
				entry.setValue(Lifespan.ALL, "LockElideMinors",
					result.lockElisions()
							.stream()
							.mapToLong(Integer::longValue)
							.toArray());
				entry.setValue(Lifespan.ALL, "CounterInputOffsets",
					result.counterInputs()
							.stream()
							.mapToLong(TtdRecordedEntryCursor.CounterInput::fileOffset)
							.toArray());
				entry.setValue(Lifespan.ALL, "CounterInputMinors",
					result.counterInputs()
							.stream()
							.mapToLong(TtdRecordedEntryCursor.CounterInput::minor)
							.toArray());
				entry.setValue(Lifespan.ALL, "CounterInputTypes",
					result.counterInputs()
							.stream()
							.mapToInt(TtdRecordedEntryCursor.CounterInput::type)
							.toArray());
				entry.setValue(Lifespan.ALL, "CounterInputAddresses",
					result.counterInputs()
							.stream()
							.mapToLong(TtdRecordedEntryCursor.CounterInput::address)
							.toArray());
				if (result.stopPacketOffset() != null) {
					entry.setValue(Lifespan.ALL, "StopPacketOffset",
						result.stopPacketOffset());
				}
				entry.setValue(Lifespan.ALL, "NextPC", result.nextPc());
				if (result.missingAddress() != null) {
					entry.setValue(Lifespan.ALL, "MissingAddress", result.missingAddress());
				}
			}

			private void writeInstalledState() {
				if (install && !completedInterval) {
					stopped.add(result);
				}
				entry.setValue(Lifespan.ALL, "StateInstalled",
					install && !result.steps().isEmpty());
				entry.setValue(Lifespan.ALL, "StepPCs",
					result.steps()
							.stream()
							.mapToLong(TtdRecordedEntryCursor.Step::pc)
							.toArray());
				// Keep the published candidate keys as provenance: continuations reset minors,
				// and later display filtering/gap suppression can remove their time entries.
				entry.setValue(Lifespan.ALL, "StepSnapshots", install
						? result.steps()
								.stream()
								.mapToLong(step -> snapshotKey(result.entryMajor(),
									step.inferredOrdinal()))
								.toArray()
						: new long[0]);
				entry.setValue(Lifespan.ALL, "StateProvenance",
					"EMULATED_WITH_COUNTER_TIMED_CACHE_INPUTS");
			}

			private void importPersistentMajor() {
				if (install && !result.steps().isEmpty() &&
					result.entryMajor() != context.majorCandidate() &&
					!"RECORDED_ENTRY_RESUME".equals(objects
							.getObjectByCanonicalPath(KeyPath.parse(
								"Replay.Majors[" +
									Long.toHexString(result.entryMajor()) +
									"]"))
							.getValue(0, "StateStatus")
							.getValue())) {
					var majorObject = objects.getObjectByCanonicalPath(KeyPath.parse(
						"Replay.Majors[" + Long.toHexString(result.entryMajor()) +
							"]"));
					var seed = new TreeMap<>(result.steps().getFirst().registers());
					majorObject.setValue(Lifespan.ALL, "StateStatus",
						"PERSISTENT_EMULATED_MAJOR_STATE");
					majorObject.setValue(Lifespan.ALL, "BoundaryRule",
						"PERSISTENT_THREAD_STATE_ACROSS_ADJACENT_MARKERS");
					majorObject.setValue(Lifespan.ALL, "RegisterPacketOffset",
						context.packetOffset());
					majorObject.setValue(Lifespan.ALL, "RegisterProvenance",
						"EMULATED_WITH_RECORDED_SPECIAL_RESULTS");
					majorObject.setValue(Lifespan.ALL, "StateDetail",
						"Continuous processor and cache state; " +
							"validated sparse special results applied at counter positions.");
					majorObject.setValue(Lifespan.ALL, "RegisterNames",
						String.join(",", seed.keySet()));
					majorObject.setValue(Lifespan.ALL, "RegisterValues",
						seed.values().stream().mapToLong(Long::longValue).toArray());
				}
			}

			private void importSteps() throws Exception {
				long stepOrdinal = 0;
				for (var step : result.steps()) {
					updateProgress(stepOrdinal++);
					if (install) {
						importStep(step);
					}
				}
			}

			private void updateProgress(long stepOrdinal) {
				if ((stepOrdinal & 0x3f) == 0) {
					long completedBefore = contextOrdinal - 1;
					long scaled = completedBefore * 1024 +
						(result.steps().isEmpty() ? 1024
								: 1024 * stepOrdinal / result.steps().size());
					monitor.setProgress(portion(570, 180, scaled,
						Math.max(1, (long) contextCount * 1024)));
				}
			}

			private void importStep(TtdRecordedEntryCursor.Step step) throws Exception {
				var values = new TreeMap<>(step.registers());
				long snap =
					snapshotKey(result.entryMajor(), step.inferredOrdinal());
				// Minor zero is the seed. Preserve its recorded segments when available.
				if (step.inferredOrdinal() == 0) {
					Map<String, Long> seed = new TreeMap<>(context.registers());
					seed.putAll(values);
					writeEmulatedState(trace, snap, context.streamId(), seed);
				}
				else {
					writeEmulatedState(trace, snap, context.streamId(), values);
				}
				writeOpcode(step, snap);
				trace.getTimeManager()
						.getSnapshot(snap, false)
						.setDescription(stepDescription(step));
			}

			private void writeOpcode(TtdRecordedEntryCursor.Step step, long snap)
					throws AddressOverflowException {
				byte[] opcode = step.instructionBytes();
				var address = trace.getBaseAddressFactory()
						.getDefaultAddressSpace()
						.getAddress(step.pc());
				trace.getMemoryManager()
						.putBytes(snap, address, java.nio.ByteBuffer.wrap(opcode));
				if (step.inferredOrdinal() == result.steps().size() - 1) {
					trace.getMemoryManager()
							.setState(snap + 1,
								new AddressRangeImpl(address, opcode.length),
								TraceMemoryState.UNKNOWN);
				}
			}

			private String stepDescription(TtdRecordedEntryCursor.Step step) {
				boolean lockElided = result.lockElisions().contains(step.inferredOrdinal());
				return "TTD " +
					Long.toHexString(result.entryMajor())
							.toUpperCase(Locale.ROOT) +
					":" +
					Integer.toHexString(step.inferredOrdinal())
							.toUpperCase(Locale.ROOT) +
					(lockElided
							? " LOCK markers elided (single-thread semantics);"
							: "") +
					" SPECULATIVE entry registers before instruction (stream " +
					context.streamId() + ")";
			}
		}

		private void importCounterIntervals() throws Exception {
			progress(monitor, 750, "Importing counter-derived TTD state and instruction bytes");
			Set<Long> selected = new HashSet<>();
			for (var markers : majors.values()) {
				if (markers.offsets.size() == 1 && markers.ownerGuess() >= 0) {
					selected.add(markers.offsets.get(0));
				}
			}
			try (Transaction tx =
				trace.openTransaction("Import counter-derived register updates")) {
				AddressRange range = registerRange(trace);
				Map<Integer, TtdTimestampState> timestamps = new HashMap<>();
				long[] intervalOrdinal = { 0 };
				TtdExecutionPacketReader.forEachMajorInterval(run, selected,
					interval -> {
						monitor.setProgress(
							portion(750, 190, intervalOrdinal[0]++, selected.size()));
						monitor.setMessage(
							"Importing TTD major 0x" + Long.toHexString(interval.major()) +
								" (stream " + interval.streamId() + ")");
						importCounterInterval(trace, interval, range,
							timestamps.computeIfAbsent(interval.streamId(),
								ignored -> new TtdTimestampState()),
							counterSpans, monitor);
					},
					monitor);
			}
		}

		private void finishImport() throws CancelledException {
			progress(monitor, 990, "Finalizing TTD trace");
			((DBTraceObjectManager) trace.getObjectManager()).flushWbCaches();
			if (settings.log() != null) {
				settings.log()
						.appendMsg("TTD structural summary for " + run.getName() + ": " +
							majors.size() + " indexed major markers; " +
							trace.getTimeManager().getSnapshotCount() +
							" visible snapshots; " +
							(fullMajorsOnly ? "complete core-register majors only"
									: "all recovered events"));
			}
			progress(monitor, 1000, "TTD trace import complete");
		}
	}

	@Override
	public void loadInto(Program program, ImporterSettings settings)
			throws IOException, LoadException, CancelledException {
		throw new LoadException("Cannot add a TTD recording to a program");
	}
}

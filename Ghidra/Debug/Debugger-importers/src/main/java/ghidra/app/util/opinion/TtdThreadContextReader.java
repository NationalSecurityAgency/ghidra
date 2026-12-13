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

import java.io.*;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.*;

import ghidra.util.LittleEndianDataConverter;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Decodes the observed x64 RegisterData packet adjoining each thread stream's first hard sequence.
 * These ID/width assignments do not identify an arbitrary recording's CPU; no header CPU
 * discriminator or alternate-architecture layout is established. The GPR,
 * RIP, RFLAGS, and selector ID assignments are checked against WinDbg contexts for multiple
 * notepad threads. Partial later packets reuse those name/width assignments; callers must
 * establish their application positions separately. IDs 0, 4, 0x21, and 0x73 have observed widths,
 * but no invented architectural names. The sequence major remains a candidate until the schedule
 * is decoded. See
 * ttd/packet-layouts.md for the observed field assignments and their evidence limits.
 */
final class TtdThreadContextReader {
	static final int FIRST_GPR_ID = 0x06;
	static final int RIP_ID = 0x16;
	static final int RFLAGS_ID = 0x17;
	private static final int FIRST_SELECTOR_ID = 0x18;
	private static final int LAST_SELECTOR_ID = 0x1d;
	private static final int FPU_CONTROL_ID = 0x20;
	private static final int MXCSR_ID = 0x22;
	private static final int LAST_FLOAT_CONTROL_ID = MXCSR_ID;
	static final int RECORDER_PRIVATE_ID = 0x73;
	private static final int FIRST_XMM_ID = 0x2c;
	private static final int LAST_CHECKED_LOW_XMM_ID = 0x33;
	private static final int CHECKED_XMM9_ID = 0x35;
	private static final int LAST_ZERO_XMM_ID = 0x3b;
	private static final int FIRST_YMM_HIGH_ID = 0x3c;
	private static final int LAST_ZERO_YMM_HIGH_ID = 0x4b;
	private static final int VECTOR_REGISTER_BYTES = 16;
	private static final long RFLAGS_RESERVED_ONE_MASK = 1L << 1;
	private static final long FPU_CONTROL_WORD_MASK = 0xffff;
	// Candidate entry-context bounds corroborated by the samples, not all x64 address modes.
	private static final long MIN_ENTRY_PC = 0x10000;
	private static final long ENTRY_PC_LIMIT = 0x800000000000L;
	/** x64 RFLAGS bit positions; independent of the standalone emulation experiments. */
	static final Map<String, Integer> FLAG_BITS = Map.of(
		"CF", 0, "PF", 2, "AF", 4, "ZF", 6, "SF", 7,
		"TF", 8, "IF", 9, "DF", 10, "OF", 11);
	private static final String[] GPRS = { "RAX", "RCX", "RDX", "RBX", "RSP", "RBP",
		"RSI", "RDI", "R8", "R9", "R10", "R11", "R12", "R13", "R14", "R15" };
	private static final String[] SEGMENTS = { "SS", "CS", "DS", "ES", "FS", "GS" };

	record ThreadContext(int streamId, long processId, long threadId, long majorCandidate,
			long packetOffset, Map<String, Long> registers) {}

	private TtdThreadContextReader() {
	}

	static List<ThreadContext> read(File run, TaskMonitor monitor)
			throws IOException, CancelledException {
		try (TtdPageFileReader pages = new TtdPageFileReader(run);
				RandomAccessFile file = new RandomAccessFile(run, "r")) {
			Map<Integer, TtdPageFileReader.SequenceBoundary> firstBoundary = new HashMap<>();
			pages.forEachSequenceBoundary(boundary -> firstBoundary.merge(boundary.streamId(),
				boundary, (a, b) -> a.fileOffset() < b.fileOffset() ? a : b));
			List<ThreadContext> result = new ArrayList<>();
			for (TtdPageFileReader.ThreadStream stream : pages.readThreadStreams()) {
				monitor.checkCancelled();
				TtdPageFileReader.SequenceBoundary boundary = firstBoundary.get(stream.streamId());
				if (boundary == null) {
					continue;
				}
				ThreadContext context = readEntryContext(pages, file, stream, boundary);
				if (context != null) {
					result.add(context);
				}
			}
			return List.copyOf(result);
		}
	}

	private static ThreadContext readEntryContext(TtdPageFileReader pages, RandomAccessFile file,
			TtdPageFileReader.ThreadStream stream, TtdPageFileReader.SequenceBoundary boundary)
			throws IOException {
		long pageIndex = boundary.fileOffset() / pages.pageSize();
		int end = (int) (boundary.fileOffset() % pages.pageSize());
		byte[] bytes = new byte[end];
		file.seek(pageIndex * pages.pageSize());
		file.readFully(bytes);
		ByteBuffer data = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
		ThreadContext context = null;
		for (int pos = TtdPageFileReader.PAGE_HEADER_SIZE; pos +
			REGISTER_DATA_PREFIX_SIZE <= end; pos++) {
			if (bytes[pos] != TYPE_REGISTER_DATA || bytes[pos + 1] != 0) {
				continue;
			}
			int length = Short.toUnsignedInt(data.getShort(pos + PACKET_PARAMETER_OFFSET));
			long alignedSize = (REGISTER_DATA_PREFIX_SIZE + (long) length + PACKET_ALIGNMENT - 1) &
				-(long) PACKET_ALIGNMENT;
			if (pos + alignedSize != end) {
				continue;
			}
			long fileOffset = pageIndex * pages.pageSize() + pos;
			TtdPageFileReader.RegisterDataCandidate packet =
				pages.readRegisterDataCandidate(fileOffset);
			if (packet == null || packet.streamId() != stream.streamId()) {
				continue;
			}
			Map<String, Long> registers = decode(packet);
			if (registers == null) {
				continue;
			}
			if (context != null) {
				throw new IOException("Ambiguous TTD entry context for stream " +
					stream.streamId());
			}
			context = new ThreadContext(stream.streamId(), stream.processId(),
				stream.threadId(), boundary.nextMajor(), fileOffset, Map.copyOf(registers));
		}
		return context;
	}

	static Map<String, Long> decode(TtdPageFileReader.RegisterDataCandidate packet)
			throws IOException {
		Map<String, Long> values = decodePartial(packet);
		Long flags = values == null ? null : values.get("RFLAGS");
		Long rip = values == null ? null : values.get("RIP");
		if (values == null || values.size() != GPRS.length + SEGMENTS.length + 2 ||
			flags == null || rip == null || (flags & RFLAGS_RESERVED_ONE_MASK) == 0 ||
			rip < MIN_ENTRY_PC || rip >= ENTRY_PC_LIMIT) {
			return null;
		}
		return values;
	}

	/**
	 * Decode named fields of a partial 0x23 using the x64 entry register descriptor widths.
	 * Unnamed IDs retain no invented meaning; this does not assign an application step.
	 */
	static Map<String, Long> decodePartial(TtdPageFileReader.RegisterDataCandidate packet)
			throws IOException {
		Map<String, Long> values = new LinkedHashMap<>();
		Set<Integer> ids = new HashSet<>();
		for (byte raw : packet.zeroedIds()) {
			int id = Byte.toUnsignedInt(raw);
			if (!ids.add(id)) {
				return null;
			}
			String name = name(id);
			if (name != null) {
				values.put(name, 0L);
			}
		}
		for (TtdPageFileReader.IndexedRegisterValue value : packet
				.decodeValues(TtdThreadContextReader::width)) {
			if (!ids.add(value.id())) {
				return null;
			}
			String name = name(value.id());
			if (name != null) {
				long decoded = LittleEndianDataConverter.INSTANCE.getValue(value.bytes(),
					value.bytes().length);
				values.put(name, decoded);
			}
		}
		return Map.copyOf(values);
	}

	private static String name(int id) {
		if (id >= FIRST_GPR_ID && id < FIRST_GPR_ID + GPRS.length) {
			return GPRS[id - FIRST_GPR_ID];
		}
		if (id == RIP_ID) {
			return "RIP";
		}
		if (id == RFLAGS_ID) {
			return "RFLAGS";
		}
		return id >= FIRST_SELECTOR_ID && id < FIRST_SELECTOR_ID + SEGMENTS.length
				? SEGMENTS[id - FIRST_SELECTOR_ID]
				: null;
	}

	/** Core fields plus checked floating-point controls; preserves entry-only API behavior. */
	static Map<String, Long> decodeCheckpointScalars(TtdPageFileReader.RegisterDataCandidate packet)
			throws IOException {
		Map<String, Long> core = decodePartial(packet);
		if (core == null) {
			return null;
		}
		Map<String, Long> result = new LinkedHashMap<>(core);
		for (byte id : packet.zeroedIds()) {
			if (Byte.toUnsignedInt(id) == FPU_CONTROL_ID) {
				result.put("FPUControlWord", 0L);
			}
			if (Byte.toUnsignedInt(id) == MXCSR_ID) {
				result.put("MXCSR", 0L);
			}
		}
		for (var value : packet.decodeValues(TtdThreadContextReader::width)) {
			if (value.id() == FPU_CONTROL_ID) {
				long control = Integer.toUnsignedLong(
					LittleEndianDataConverter.INSTANCE.getInt(value.bytes()));
				if ((control & ~FPU_CONTROL_WORD_MASK) != 0) {
					throw new IOException("Unsupported high bits in FPU control field");
				}
				result.put("FPUControlWord", control);
			}
			if (value.id() == MXCSR_ID) {
				result.put("MXCSR", Integer.toUnsignedLong(
					LittleEndianDataConverter.INSTANCE.getInt(value.bytes())));
			}
		}
		return Map.copyOf(result);
	}

	/** Verified vector IDs in hard and exception contexts; unverified vector IDs stay unnamed. */
	static Map<String, byte[]> decodeVectors(TtdPageFileReader.RegisterDataCandidate packet)
			throws IOException {
		if (decodePartial(packet) == null) {
			throw new IOException("Invalid TTD register IDs");
		}
		Map<String, byte[]> vectors = new LinkedHashMap<>();
		for (byte raw : packet.zeroedIds()) {
			int id = Byte.toUnsignedInt(raw);
			if (isKnownVector(id)) {
				vectors.put("XMM" + (id - FIRST_XMM_ID), new byte[VECTOR_REGISTER_BYTES]);
			}
		}
		for (var value : packet.decodeValues(TtdThreadContextReader::width)) {
			if (isKnownVector(value.id())) {
				vectors.put("XMM" + (value.id() - FIRST_XMM_ID), value.bytes());
			}
		}
		return Map.copyOf(vectors);
	}

	/** Vector fields explicitly listed in the entry packet's zero-ID set. */
	static Set<String> decodeZeroVectorRegisters(TtdPageFileReader.RegisterDataCandidate packet) {
		Set<String> result = new LinkedHashSet<>();
		for (byte raw : packet.zeroedIds()) {
			int id = Byte.toUnsignedInt(raw);
			if (id >= FIRST_XMM_ID && id <= LAST_ZERO_XMM_ID) {
				result.add("XMM" + (id - FIRST_XMM_ID));
			}
			else if (id >= FIRST_YMM_HIGH_ID && id <= LAST_ZERO_YMM_HIGH_ID) {
				result.add("YMM" + (id - FIRST_YMM_HIGH_ID) + "_H");
			}
		}
		return Set.copyOf(result);
	}

	private static int width(int id) {
		if (isKnownVector(id)) {
			return VECTOR_REGISTER_BYTES;
		}
		if (id <= RFLAGS_ID || id == RECORDER_PRIVATE_ID) {
			return Long.BYTES;
		}
		if (id <= LAST_SELECTOR_ID) {
			return Short.BYTES;
		}
		return id >= FPU_CONTROL_ID && id <= LAST_FLOAT_CONTROL_ID ? Integer.BYTES : 0;
	}

	private static boolean isKnownVector(int id) {
		// XMM0..7 and XMM9: byte-count constraints and independent WinDbg comparisons.
		return (id >= FIRST_XMM_ID && id <= LAST_CHECKED_LOW_XMM_ID) || id == CHECKED_XMM9_ID;
	}
}

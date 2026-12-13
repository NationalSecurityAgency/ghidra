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

import java.util.ArrayList;
import java.util.List;
import java.util.Set;

import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Candidate instruction counter for a walked major interval, without guest emulation.
 * Cache and supported Exit parameters advance the counter; accepted 0x2e/0x2f forms add one.
 * This models selected expCreateThreadExit01/ls01/cmd01 windows, not every packet form or global
 * scheduling. Only expCreateThreadExit01 is shipped; ls01 and cmd01 are private evidence.
 * See ttd/packet-layouts.md and ttd/differential-timing.md for the limited interpretation.
 */
enum TtdMinorCounter {
	;
	/** Raw Exit control subtypes; these names do not assign an unverified guest operation. */
	public static final int EXIT_SUBTYPE_01 = 0x01;
	public static final int EXIT_SUBTYPE_02 = 0x02;
	public static final int EXIT_SUBTYPE_03 = 0x03;
	public static final int EXIT_SUBTYPE_05 = 0x05;
	public static final int EXIT_SUBTYPE_06 = 0x06;
	public static final int EXIT_SUBTYPE_0B = 0x0b;
	public static final int EXIT_SUBTYPE_0C = 0x0c;
	public static final int EXIT_SUBTYPE_0D = 0x0d;
	public static final int EXIT_SUBTYPE_13 = 0x13;
	/** Accepted raw control forms; the counter does not infer the guest operation from these. */
	public static final int TYPE_2E_SUBTYPE_01 = 0x01;
	public static final int TYPE_2F_SUBTYPE_01 = 0x01;
	// 02 is admitted only as part of the exact checkpoint suffix below, never generally counted.
	private static final Set<Integer> COUNTED_EXIT_SUBTYPES =
		Set.of(EXIT_SUBTYPE_01, EXIT_SUBTYPE_03, EXIT_SUBTYPE_05, EXIT_SUBTYPE_06,
			EXIT_SUBTYPE_0B, EXIT_SUBTYPE_0C, EXIT_SUBTYPE_0D, EXIT_SUBTYPE_13);

	/**
	 * Counter coordinates, not a universal packet-application time. In particular, cache or
	 * synthetic memory records within a special instruction may be inputs rather than outputs.
	 */
	record PositionedPacket(TtdExecutionPacketReader.MajorPacket packet, long minor,
			long followingMinor) {}

	/** A structural hard-major alias and the recorded context at the following soft marker. */
	record HardCheckpoint(long hardMajor, long resumeMajor, long sourceMinor,
			TtdExecutionPacketReader.MajorPacket registers,
			TtdExecutionPacketReader.MajorPacket marker) {}

	record Result(long major, List<PositionedPacket> packets, long progress,
			Long nextMajor, Long stopOffset, String status, HardCheckpoint checkpoint) {
		boolean complete() {
			return stopOffset == null;
		}

		PositionedPacket packetAt(long offset) {
			return packets.stream()
					.filter(p -> p.packet().fileOffset() == offset)
					.findFirst()
					.orElse(null);
		}
	}

	static Result analyze(TtdExecutionPacketReader.MajorInterval interval, TaskMonitor monitor)
			throws CancelledException {
		List<PositionedPacket> positions = new ArrayList<>();
		long minor = 0;
		boolean first = true;
		CheckpointSuffix checkpoint = findCheckpoint(interval);
		for (var packet : interval.packets()) {
			monitor.checkCancelled();
			if (!isSupported(packet, interval, first, checkpoint)) {
				return new Result(interval.major(), List.copyOf(positions), minor,
					interval.nextMajor(), packet.fileOffset(), "Unsupported counter packet 0x" +
						Integer.toHexString(packet.type()) + "/0x" +
						Integer.toHexString(packet.subType()),
					null);
			}
			minor = Math.addExact(minor, countBefore(packet));
			long following = packet.type() == TYPE_2E || packet.type() == TYPE_2F
					? Math.addExact(minor, 1)
					: minor;
			positions.add(new PositionedPacket(packet, minor, following));
			minor = following;
			first = false;
		}
		HardCheckpoint hard = checkpoint == null ? null
				: new HardCheckpoint(checkpoint.major(),
					interval.nextMajor(), minor, checkpoint.registers(), checkpoint.marker());
		return new Result(interval.major(), List.copyOf(positions), minor, interval.nextMajor(),
			null, completionStatus(interval, hard), hard);
	}

	private record CheckpointSuffix(TtdExecutionPacketReader.MajorPacket exit,
			TtdExecutionPacketReader.MajorPacket registers,
			TtdExecutionPacketReader.MajorPacket marker, long major) {}

	private static CheckpointSuffix findCheckpoint(
			TtdExecutionPacketReader.MajorInterval interval) {
		var packets = interval.packets();
		if (packets.size() >= 4 && interval.nextMajor() != null &&
			interval.nextMarkerOffset() != null) {
			var exit = packets.get(packets.size() - 3);
			var registers = packets.get(packets.size() - 2);
			var marker = packets.getLast();
			byte[] bytes = marker.bytes();
			if (exit.type() == TYPE_EXIT && exit.subType() == EXIT_SUBTYPE_02 &&
				registers.type() == TYPE_REGISTER_DATA && registers.subType() == 0 &&
				marker.type() == TYPE_SEQUENCE && marker.subType() == SEQUENCE_HARD &&
				marker.parameter() == 0 && bytes.length == 24 && bytes[20] == TYPE_EXIT &&
				bytes[21] == EXIT_SUBTYPE_05 && bytes[22] == 0 && bytes[23] == 0) {
				long hardMajor = java.nio.ByteBuffer.wrap(bytes, 4, 8)
						.order(java.nio.ByteOrder.LITTLE_ENDIAN)
						.getLong();
				if (hardMajor > interval.major() && interval.nextMajor() > hardMajor) {
					return new CheckpointSuffix(exit, registers, marker, hardMajor);
				}
			}
		}
		return null;
	}

	/**
	 * Keeps the corroborated type/subtype whitelist together for comparison to the wire format.
	 */
	private static boolean isSupported(TtdExecutionPacketReader.MajorPacket packet,
			TtdExecutionPacketReader.MajorInterval interval, boolean first,
			CheckpointSuffix checkpoint) {
		int type = packet.type();
		int subtype = packet.subType();
		return switch (type) {
			case TYPE_SEQUENCE -> (first && subtype == SEQUENCE_SOFT &&
				packet.fileOffset() == interval.markerOffset()) ||
				(checkpoint != null && packet == checkpoint.marker());
			case TYPE_DATA_CACHE, TYPE_CODE_CACHE, TYPE_REGISTER_DATA, TYPE_SYNTHETIC_READ, TYPE_SYNTHETIC_WRITE -> subtype == 0;
			case TYPE_0E, TYPE_MEMORY_CAPTURE, TYPE_12, TYPE_CUSTOM_EVENT -> subtype == 0;
			case TYPE_TIMESTAMP -> subtype == 1 || subtype == 2;
			case TYPE_34 -> subtype == 0 && packet.parameter() == 0;
			case TYPE_EXIT -> (checkpoint != null && packet == checkpoint.exit()) ||
				COUNTED_EXIT_SUBTYPES.contains(subtype);
			case TYPE_2E -> subtype == TYPE_2E_SUBTYPE_01 && packet.parameter() > 0 &&
				packet.parameter() <= 15;
			case TYPE_2F -> subtype == TYPE_2F_SUBTYPE_01 && packet.parameter() == 0;
			default -> false;
		};
	}

	private static long countBefore(TtdExecutionPacketReader.MajorPacket packet) {
		return switch (packet.type()) {
			case TYPE_DATA_CACHE, TYPE_CODE_CACHE, TYPE_EXIT, TYPE_TIMESTAMP -> packet.parameter();
			default -> 0;
		};
	}

	private static String completionStatus(TtdExecutionPacketReader.MajorInterval interval,
			HardCheckpoint hard) {
		if (interval.nextMajor() == null) {
			return "COUNTED_SUFFIX_WITHOUT_NEXT_MARKER";
		}
		return hard == null ? "COUNTED_TO_NEXT_STREAM_MARKER" : "COUNTED_TO_HARD_CHECKPOINT_RESUME";
	}
}

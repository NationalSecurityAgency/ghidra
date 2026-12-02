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

import static ghidra.app.util.opinion.TtdExecutionPacketReader.TYPE_TIMESTAMP;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Map;

/**
 * Decodes recorded timestamps per stream; missing intervals/checkpoints invalidate the baseline.
 */
final class TtdTimestampState {
	private static final int DELTA_32 = 1;
	private static final int ABSOLUTE_64 = 2;
	private static final int PAYLOAD_OFFSET = 4;

	record Decoded(Map<String, Long> values, Long basePacketOffset, String encoding,
			String error) {}

	private Long timestamp;
	private Long sourceOffset;
	private Long expectedMarker;

	void begin(TtdExecutionPacketReader.MajorInterval interval) {
		if (expectedMarker == null || expectedMarker != interval.markerOffset()) {
			timestamp = null;
			sourceOffset = null;
		}
		expectedMarker = interval.nextMarkerOffset();
	}

	void finish(TtdMinorCounter.Result counter) {
		if (!counter.complete() || counter.checkpoint() != null) {
			timestamp = null;
			sourceOffset = null;
			expectedMarker = null;
		}
	}

	Decoded decode(TtdExecutionPacketReader.MajorPacket packet) {
		if (packet.type() != TYPE_TIMESTAMP ||
			(packet.subType() != DELTA_32 && packet.subType() != ABSOLUTE_64) ||
			packet.bytes().length != 4 + 4 * packet.subType()) {
			throw new IllegalArgumentException("Expected a complete walked timestamp packet");
		}
		ByteBuffer data = ByteBuffer.wrap(packet.bytes()).order(ByteOrder.LITTLE_ENDIAN);
		Long base = null;
		String encoding;
		if (packet.subType() == ABSOLUTE_64) {
			timestamp = data.getLong(PAYLOAD_OFFSET); // Preserve all 64 raw bits, including bit 63.
			encoding = "TIMESTAMP_ABSOLUTE_64";
		}
		else {
			encoding = "TIMESTAMP_DELTA_32";
			if (timestamp == null) {
				return new Decoded(Map.of(), null, encoding, "MISSING_TIMESTAMP_BASE");
			}
			base = sourceOffset;
			timestamp += Integer.toUnsignedLong(data.getInt(PAYLOAD_OFFSET)); // Wrap at 64 bits.
		}
		sourceOffset = packet.fileOffset();
		return new Decoded(Map.of("RAX", timestamp & 0xffffffffL, "RDX", timestamp >>> 32),
			base, encoding, null);
	}
}

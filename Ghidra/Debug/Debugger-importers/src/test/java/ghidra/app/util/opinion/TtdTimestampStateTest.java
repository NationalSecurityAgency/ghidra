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

import static org.junit.Assert.*;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.List;

import org.junit.Test;

/** Checks per-stream timestamp baselines, absolute/delta results, and wraparound. */
public class TtdTimestampStateTest {
	private static TtdExecutionPacketReader.MajorPacket packet(long offset, int subtype,
			long value) {
		byte[] bytes = new byte[4 + 4 * subtype];
		ByteBuffer data = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
		data.put(0, (byte) 0x33);
		data.put(1, (byte) subtype);
		if (subtype == 2) {
			data.putLong(4, value);
		}
		else {
			data.putInt(4, (int) value);
		}
		return new TtdExecutionPacketReader.MajorPacket(offset, 0x33, subtype, 0, null, bytes);
	}

	private static TtdExecutionPacketReader.MajorInterval interval(long marker, Long next) {
		return new TtdExecutionPacketReader.MajorInterval(2, marker, marker, next, next, List.of());
	}

	@Test
	public void testTimestampDeltaNeedsContinuousBaselineAndWrapsAt64Bits() {
		var state = new TtdTimestampState();
		state.begin(interval(0x100, 0x200L));
		assertEquals("MISSING_TIMESTAMP_BASE", state.decode(packet(0x110, 1, 0x20)).error());
		state.decode(packet(0x120, 2, -16));
		state.begin(interval(0x200, 0x300L));
		var wrapped = state.decode(packet(0x210, 1, 0x20));
		assertNull(wrapped.error());
		assertEquals(Long.valueOf(0x10), wrapped.values().get("RAX"));
		assertEquals(Long.valueOf(0), wrapped.values().get("RDX"));
		assertEquals(Long.valueOf(0x120), wrapped.basePacketOffset());
		state.begin(interval(0x400, 0x500L)); // The interval at 0x300 was not observed.
		assertEquals("MISSING_TIMESTAMP_BASE", state.decode(packet(0x410, 1, 5)).error());
		state.decode(packet(0x420, 2, 0x2d40b3839c4aL));
		var delta = state.decode(packet(0x430, 1, 0x1a6e266));
		assertEquals(Long.valueOf(0xb52a7eb0L), delta.values().get("RAX"));
		assertEquals(Long.valueOf(0x2d40), delta.values().get("RDX"));
		state.finish(new TtdMinorCounter.Result(1, List.of(), 0, 2L, 0x440L, "UNKNOWN", null));
		assertEquals("MISSING_TIMESTAMP_BASE", state.decode(packet(0x450, 1, 5)).error());
	}

	@Test
	public void testTimestampBaselineIsPrivateToEachStreamTracker() {
		var first = new TtdTimestampState();
		var second = new TtdTimestampState();
		first.decode(packet(0x100, 2, 0x12345678));
		assertEquals("MISSING_TIMESTAMP_BASE", second.decode(packet(0x200, 1, 1)).error());
	}

	@Test
	public void testRaw64AbsoluteAndUnsignedHighBitDelta() {
		var state = new TtdTimestampState();
		var absolute = state.decode(packet(0x100, 2, 0x80000000ffffffffL));
		assertEquals(Long.valueOf(0xffffffffL), absolute.values().get("RAX"));
		assertEquals(Long.valueOf(0x80000000L), absolute.values().get("RDX"));
		var delta = state.decode(packet(0x110, 1, 0x80000001L));
		assertEquals(Long.valueOf(0x80000000L), delta.values().get("RAX"));
		assertEquals(Long.valueOf(0x80000001L), delta.values().get("RDX"));
		assertEquals(Long.valueOf(0x100), delta.basePacketOffset());
	}
}

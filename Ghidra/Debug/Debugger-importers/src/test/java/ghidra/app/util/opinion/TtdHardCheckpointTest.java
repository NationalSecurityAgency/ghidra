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

import java.nio.*;
import java.util.*;

import org.junit.Test;

import ghidra.util.task.TaskMonitor;

/** Verifies deterministic checkpoint suffix and recorded register decoding rules. */
public class TtdHardCheckpointTest {
	@Test
	public void testDeterministicHardCheckpointSuffix() throws Exception {
		var soft = packet(0x100, 4, 1, 0, markerBytes(4, 1, 0x10, false));
		var exit = packet(0x114, 0x2d, 2, 7, new byte[] { 0x2d, 2, 7, 0 });
		var registers = packet(0x118, 0x23, 0, 0, new byte[] { 0x23, 0, 0, 0, 0, 0, 0, 0 });
		var hard = packet(0x120, 4, 2, 0, markerBytes(4, 2, 0x11, true));
		var interval = new TtdExecutionPacketReader.MajorInterval(2, 0x10, 0x100, 0x138L,
			0x12L, List.of(soft, exit, registers, hard));

		var result = TtdMinorCounter.analyze(interval, TaskMonitor.DUMMY);
		assertTrue(result.status(), result.complete());
		assertEquals(7, result.progress());
		assertEquals(0x11, result.checkpoint().hardMajor());
		assertEquals(0x12, result.checkpoint().resumeMajor());

		byte[] invalidBytes = hard.bytes().clone();
		invalidBytes[21] = 6;
		var invalidHard = packet(hard.fileOffset(), 4, 2, 0, invalidBytes);
		var invalid = new TtdExecutionPacketReader.MajorInterval(2, 0x10, 0x100, 0x138L,
			0x12L, List.of(soft, exit, registers, invalidHard));
		assertFalse(TtdMinorCounter.analyze(invalid, TaskMonitor.DUMMY).complete());
	}

	@Test
	public void testDeterministicCheckpointScalarAndVectorFields() throws Exception {
		byte[] ids = { 6, 0x17, 0x20, 0x22, 0x2c };
		byte[] xmm0 = java.util.HexFormat.of().parseHex("00112233445566778899aabbccddeeff");
		ByteBuffer values = ByteBuffer.allocate(40)
				.order(ByteOrder.LITTLE_ENDIAN)
				.putLong(0x1122334455667788L)
				.putLong(0x246)
				.putInt(0x37f)
				.putInt(0x1f80)
				.put(xmm0);
		var data = new TtdPageFileReader.RegisterDataCandidate(0x200, 2, new byte[0], ids,
			values.array());
		var scalars = TtdThreadContextReader.decodeCheckpointScalars(data);
		assertEquals(Long.valueOf(0x1122334455667788L), scalars.get("RAX"));
		assertEquals(Long.valueOf(0x246), scalars.get("RFLAGS"));
		assertEquals(Long.valueOf(0x37f), scalars.get("FPUControlWord"));
		assertEquals(Long.valueOf(0x1f80), scalars.get("MXCSR"));
		assertArrayEquals(xmm0, TtdThreadContextReader.decodeVectors(data).get("XMM0"));
	}

	private static TtdExecutionPacketReader.MajorPacket packet(long offset, int type,
			int subtype, int parameter, byte[] bytes) {
		return new TtdExecutionPacketReader.MajorPacket(offset, type, subtype, parameter, null,
			bytes);
	}

	private static byte[] markerBytes(int type, int subtype, long major, boolean checkpointSuffix) {
		ByteBuffer marker = ByteBuffer.allocate(subtype == 2 ? 24 : 20)
				.order(ByteOrder.LITTLE_ENDIAN);
		marker.put((byte) type).put((byte) subtype).putShort((short) 0).putLong(major).putLong(0);
		if (checkpointSuffix) {
			marker.put(new byte[] { 0x2d, 5, 0, 0 });
		}
		return marker.array();
	}
}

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
import java.util.Map;

import org.junit.Test;

/** Checks that sparse register packets contain absolute replacements rather than deltas. */
public class TtdRegisterEncodingTest {
	@Test
	public void testDeterministicRdrandResultUsesAbsoluteFields() throws Exception {
		Map<String, Long> values = decode(new byte[] { 8, 0x17 }, 0x89abcdefL, 0x203);
		assertEquals(Long.valueOf(0x89abcdefL), values.get("RDX"));
		assertEquals(Long.valueOf(0x203), values.get("RFLAGS"));
		assertAbsoluteNotDelta(values.get("RDX"), 0x10203040L, 0x89abcdefL, 32);
	}

	@Test
	public void testDeterministicCpuidResultUsesFourAbsoluteFields() throws Exception {
		Map<String, Long> values = decode(new byte[] { 6, 9, 7, 8 },
			0x50657, 0x4100800, 0xfffa3203L, 0x1f8bfbff);
		assertEquals(Map.of("RAX", 0x50657L, "RBX", 0x4100800L, "RCX", 0xfffa3203L,
			"RDX", 0x1f8bfbffL), values);
	}

	@Test
	public void testZeroIdListReplacesRatherThanModifiesPriorValue() throws Exception {
		var packet = new TtdPageFileReader.RegisterDataCandidate(0, 2, new byte[] { 6 },
			new byte[0], new byte[0]);
		assertEquals(Map.of("RAX", 0L), TtdThreadContextReader.decodePartial(packet));
	}

	private static Map<String, Long> decode(byte[] ids, long... values) throws Exception {
		ByteBuffer bytes = ByteBuffer.allocate(values.length * Long.BYTES)
				.order(ByteOrder.LITTLE_ENDIAN);
		for (long value : values) {
			bytes.putLong(value);
		}
		var packet = new TtdPageFileReader.RegisterDataCandidate(0, 2, new byte[0], ids,
			bytes.array());
		return TtdThreadContextReader.decodePartial(packet);
	}

	private static void assertAbsoluteNotDelta(long stored, long before, long after, int width) {
		long mask = width == 64 ? -1L : 0xffffffffL;
		assertEquals("Absolute replacement must match the expected result", after, stored);
		assertNotEquals("Stored field is not an additive delta", after, (before + stored) & mask);
		assertNotEquals("Stored field is not an XOR delta", after, (before ^ stored) & mask);
	}
}

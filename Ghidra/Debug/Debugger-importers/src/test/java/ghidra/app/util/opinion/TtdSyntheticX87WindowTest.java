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

import org.junit.Test;

/** Checks the narrow, deterministic x87 synthetic-write envelope. */
public class TtdSyntheticX87WindowTest {
	@Test
	public void testDeterministicEnvironmentEnvelope() {
		byte[] environment = java.util.HexFormat.of()
				.parseHex("4203ffff0000ffffffffffff0000000000000000000000000000ffff");
		byte[] raw = new byte[44];
		raw[0] = 0x27;
		raw[12] = 0x1b;
		System.arraycopy(environment, 0, raw, 13, environment.length);
		var packet = new TtdExecutionPacketReader.MajorPacket(0x100, 0x27, 0, 0,
			0x180002000L, raw);
		var positioned = new TtdMinorCounter.PositionedPacket(packet, 0x46, 0x46);
		assertArrayEquals(environment, TtdTraceLoader.decodeSyntheticWrite(positioned));

		byte[] invalid = raw.clone();
		invalid[41] = 1;
		var invalidPacket = new TtdExecutionPacketReader.MajorPacket(0x100, 0x27, 0, 0,
			0x180002000L, invalid);
		assertNull(TtdTraceLoader.decodeSyntheticWrite(
			new TtdMinorCounter.PositionedPacket(invalidPacket, 0x46, 0x46)));
	}
}

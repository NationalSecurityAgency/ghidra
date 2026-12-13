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

import java.io.File;
import java.util.List;

import org.junit.Test;

import ghidra.test.AbstractGhidraHeadlessIntegrationTest;

import ghidra.util.task.TaskMonitor;

/** External oracle positions are expected results only, never counter inputs. No emulator used. */
public class TtdMinorCounterTest extends AbstractGhidraHeadlessIntegrationTest {
	@Test
	public void testOnlyCorroboratedExitSubtypesAdvanceUnsignedParameter() throws Exception {
		for (int subtype = 0; subtype <= 0x14; subtype++) {
			var marker = new TtdExecutionPacketReader.MajorPacket(0x100, 4, 1, 0,
				null, new byte[20]);
			byte[] raw = { 0x2d, (byte) subtype, (byte) 0xff, (byte) 0xff };
			var exit = new TtdExecutionPacketReader.MajorPacket(0x114, 0x2d, subtype, 65535,
				null, raw);
			var interval = new TtdExecutionPacketReader.MajorInterval(2, 1, 0x100,
				0x200L, 2L, List.of(marker, exit));
			var result = TtdMinorCounter.analyze(interval, TaskMonitor.DUMMY);
			boolean counted = switch (subtype) {
				case 1, 3, 5, 6, 0xb, 0xc, 0xd, 0x13 -> true;
				default -> false;
			};
			assertEquals("Raw exit subtype " + subtype, counted, result.complete());
			assertEquals(counted ? 65535 : 0, result.progress());
		}
	}

	private static File sample(String name) {
		return TtdTestResources.get(name);
	}

	private static TtdMinorCounter.Result count(File run, long major) throws Exception {
		var interval = TtdExecutionPacketReader.readMajorInterval(run, 2, major, TaskMonitor.DUMMY);
		assertNotNull(interval);
		return TtdMinorCounter.analyze(interval, TaskMonitor.DUMMY);
	}

	@Test
	public void testFixtureEntryCacheCountersMatchGuestAccessMinors() throws Exception {
		File run = sample("expCreateThreadExit01.run");
		var result = count(run, 0xb);
		assertTrue(result.status(), result.complete());
		for (long[] expected : new long[][] {
			{ 0xe025ac, 0 }, { 0xe025d8, 0 }, { 0xe02604, 3 }, { 0xe02630, 4 },
			{ 0xe0265c, 4 }, { 0xe02688, 6 }, { 0xe026b4, 7 },
			{ 0xe026e0, 0xb }, { 0xe0270c, 0xb }, { 0xe02738, 0xb },
			{ 0xe02764, 0xd }, { 0xe02790, 0xe }, { 0xe027bc, 0xe },
			{ 0xe027e8, 0x13 }, { 0xe02814, 0x14 }
		}) {
			assertEquals(expected[1], result.packetAt(expected[0]).minor());
		}
		assertEquals(0x9f7, result.progress());
		assertEquals(Long.valueOf(0xc), result.nextMajor());
	}

	@Test
	public void testFixtureMajorLengthsIncludeSpecialInstructionSteps()
			throws Exception {
		File run = sample("expCreateThreadExit01.run");
		for (long[] expected : new long[][] {
			{ 0x29, 0x2710 }, { 0x2c, 0x2710 }, { 0x2f, 0x2710 },
			{ 0x30, 0x2711 }, { 0x31, 0x2712 }
		}) {
			var result = count(run, expected[0]);
			assertTrue(result.status(), result.complete());
			assertEquals(expected[1], result.progress());
			assertEquals(Long.valueOf(expected[0] + 1), result.nextMajor());
		}
		var result = count(run, 0x2f);
		assertEquals(0x2710, result.packetAt(0xe2361c).minor());
	}

	@Test
	public void testPreviouslyUnlocatedFixtureRegisterResults() throws Exception {
		File run = sample("expCreateThreadExit01.run");
		for (long[] expected : new long[][] {
			{ 0x30, 0xe241ec, 0xee0, 0x945fe900L },
			{ 0x31, 0xe25e54, 0xc77, 0xe4a481b3L },
			{ 0x31, 0xe25ecc, 0xca8, 0x995fadc3L }
		}) {
			var result = count(run, expected[0]);
			assertEquals(expected[2], result.packetAt(expected[1]).minor());
			var instruction = result.packetAt(expected[1] - 4);
			assertEquals(0x2e, instruction.packet().type());
			assertEquals(expected[2] - 1, instruction.minor());
			assertEquals(expected[2], instruction.followingMinor());
			var packet = TtdExecutionPacketReader.readRegisterPacketAt(run, 2, expected[1],
				TaskMonitor.DUMMY);
			assertEquals(Long.valueOf(expected[3]),
				TtdThreadContextReader.decodePartial(packet.data()).get("RDX"));
		}
	}

	@Test
	public void testUnknownCounterPacketDoesNotSilentlyPreservePosition() throws Exception {
		var interval = new TtdExecutionPacketReader.MajorInterval(2, 1, 0x100,
			0x200L, 2L, List.of(
				new TtdExecutionPacketReader.MajorPacket(0x100, 4, 1, 0, null, new byte[20]),
				new TtdExecutionPacketReader.MajorPacket(0x114, 0x14, 0, 5, 0x1000L, new byte[44]),
				new TtdExecutionPacketReader.MajorPacket(0x140, 0x2d, 2, 0, null, new byte[4]),
				new TtdExecutionPacketReader.MajorPacket(0x144, 0x23, 0, 0, null, new byte[8])));
		var result = TtdMinorCounter.analyze(interval, TaskMonitor.DUMMY);
		assertFalse(result.complete());
		assertEquals(Long.valueOf(0x140), result.stopOffset());
		assertEquals(5, result.progress());
		assertNull(result.packetAt(0x144));
	}

	@Test
	public void testAdditionalFixtureControlAndMetadataForms() throws Exception {
		File run = sample("expCreateThreadExit01.run");
		// stream, major, end count, next stream major: each endpoint checked against WinDbg.
		for (long[] expected : new long[][] {
			{ 2, 0x11, 0xaed, 0x12 }, // UTF-16 metadata does not add instructions.
			{ 2, 0x18, 1, 0x19 }, // 0x12 range packet within syscall result.
			{ 3, 0x80, 0x19, 0x82 }, // 2d/06 before atomic instruction.
			{ 3, 0xdc, 0x45, 0xdd }, // 2d/13 before exceptional instruction.
			{ 3, 0xdd, 1, 0xdf }, // 2f/01 step plus 0x11 memory capture.
			{ 2, 0x13b, 0x1973, 0x13c } // 2d/03 then 2f/01 terminating syscall.
		}) {
			var interval = TtdExecutionPacketReader.readMajorInterval(run, (int) expected[0],
				expected[1], TaskMonitor.DUMMY);
			assertNotNull(interval);
			var result = TtdMinorCounter.analyze(interval, TaskMonitor.DUMMY);
			assertTrue(result.status(), result.complete());
			assertEquals(expected[2], result.progress());
			assertEquals(Long.valueOf(expected[3]), result.nextMajor());
		}
	}

}

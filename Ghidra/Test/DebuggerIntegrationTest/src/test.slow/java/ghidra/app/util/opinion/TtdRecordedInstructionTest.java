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

import java.util.List;

import org.junit.Test;

import ghidra.program.model.lang.LanguageID;
import ghidra.program.util.DefaultLanguageService;
import ghidra.test.AbstractGhidraHeadlessIntegrationTest;

/** Ensures instructions are decoded only from fully covered, consistent recorded bytes. */
public class TtdRecordedInstructionTest extends AbstractGhidraHeadlessIntegrationTest {
	@Test
	public void testRecordedOpcodeMustBeFullyCoveredAndConsistent() throws Exception {
		var language = DefaultLanguageService.getLanguageService()
				.getLanguage(new LanguageID("x86:LE:64:default"));
		byte[] bytes = new byte[44];
		bytes[42] = 0x48;
		bytes[43] = (byte) 0xb8; // mov rax,imm64 crosses the cache boundary.
		var first = new TtdExecutionPacketReader.MajorPacket(0x100, 0x15, 0, 0, 0x1000L, bytes);
		assertNull(TtdRecordedInstruction.decode(language, 0x101e, List.of(first)));
		var second =
			new TtdExecutionPacketReader.MajorPacket(0x12c, 0x15, 0, 0, 0x1020L, new byte[44]);
		var decoded = TtdRecordedInstruction.decode(language, 0x101e, List.of(first, second));
		assertNotNull(decoded);
		assertEquals(10, decoded.bytes().length);
		assertArrayEquals(new long[] { 0x100, 0x12c }, decoded.packetOffsets());
		byte[] different = bytes.clone();
		different[42] = (byte) 0x90;
		var conflict =
			new TtdExecutionPacketReader.MajorPacket(0x200, 0x15, 0, 0, 0x1000L, different);
		assertNull(
			TtdRecordedInstruction.decode(language, 0x101e, List.of(first, second, conflict)));
	}
}

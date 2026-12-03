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
import java.io.IOException;

import org.junit.Test;

import ghidra.test.AbstractGhidraHeadlessIntegrationTest;

import ghidra.util.task.TaskMonitor;

/** Checks register descriptor validation and recorded scalar/vector context decoding. */
public class TtdThreadContextReaderTest extends AbstractGhidraHeadlessIntegrationTest {
	@Test
	public void testPartialRegisterDecodingRefusesDuplicateAndUnknownWidths() throws Exception {
		var duplicate = new TtdPageFileReader.RegisterDataCandidate(0, 2,
			new byte[] { 6 }, new byte[] { 6 }, new byte[8]);
		assertNull(TtdThreadContextReader.decodePartial(duplicate));
		var unknownWidth = new TtdPageFileReader.RegisterDataCandidate(0, 2,
			new byte[0], new byte[] { 0x34 }, new byte[8]);
		assertThrows(IOException.class,
			() -> TtdThreadContextReader.decodePartial(unknownWidth));
	}

	@Test
	public void testEntryContextRejectsMissingMandatoryRegisters() throws Exception {
		var missing = new TtdPageFileReader.RegisterDataCandidate(0, 2, new byte[0],
			new byte[] { 6 }, new byte[8]);
		assertNull(TtdThreadContextReader.decode(missing));
	}

	@Test
	public void testFixtureEntryRecordsZeroXmmAndYmmState() throws Exception {
		String path = TtdTestResources.get("expCreateThreadExit01.run").getAbsolutePath();
		var context = TtdThreadContextReader.read(new File(path), TaskMonitor.DUMMY)
				.stream()
				.filter(c -> c.streamId() == 2)
				.findFirst()
				.orElseThrow();
		try (TtdPageFileReader pages = new TtdPageFileReader(new File(path))) {
			var packet = pages.readRegisterDataCandidate(context.packetOffset());
			var zeros = TtdThreadContextReader.decodeZeroVectorRegisters(packet);
			for (int i = 0; i < 16; i++) {
				assertTrue(zeros.contains("XMM" + i));
				assertTrue(zeros.contains("YMM" + i + "_H"));
			}
		}
	}
}

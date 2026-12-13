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
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import ghidra.test.AbstractGhidraHeadlessIntegrationTest;

/** Checks optional-index interpretation and bounded searches across buffer boundaries. */
public class TtdIndexReaderTest extends AbstractGhidraHeadlessIntegrationTest {
	@Rule
	public final TemporaryFolder temp = new TemporaryFolder();

	@Test
	public void testFixtureIndexHasNoSerializedSchedule() throws Exception {
		File index = TtdTestResources.get("expCreateThreadExit01.idx");
		assertFalse(TtdIndexReader.hasSerializedSchedule(index));
	}

	@Test
	public void testScheduleSlotAndTruncatedHeader() throws Exception {
		byte[] bytes = new byte[0x300];
		System.arraycopy(new byte[] { 'T', 'T', 'D', 'I', 'd', 'x', 0 }, 0, bytes, 0, 7);
		ByteBuffer header = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
		File index = temp.newFile("schedule.idx");
		header.putInt(0x1cc, -3);
		Files.write(index.toPath(), bytes);
		assertFalse(TtdIndexReader.hasSerializedSchedule(index));
		header.putInt(0x1cc, 1);
		Files.write(index.toPath(), bytes);
		assertTrue(TtdIndexReader.hasSerializedSchedule(index));
		header.putInt(0x1cc, 0x80000000); // A high bit is not the -3 sentinel.
		Files.write(index.toPath(), bytes);
		assertTrue(TtdIndexReader.hasSerializedSchedule(index));
		bytes[6] = 1; // The terminating signature byte is significant.
		Files.write(index.toPath(), bytes);
		assertThrows(java.io.IOException.class, () -> TtdIndexReader.hasSerializedSchedule(index));
		Files.write(index.toPath(), new byte[0x1cc]);
		assertThrows(java.io.IOException.class, () -> TtdIndexReader.hasSerializedSchedule(index));
	}

	@Test
	public void testTruncatedSignatureIsRejected() throws Exception {
		File index = temp.newFile("signature.idx");
		Files.write(index.toPath(), new byte[] { 'T', 'T', 'D', 'I', 'd', 'x' });
		assertThrows(java.io.IOException.class, () -> TtdIndexReader.hasSerializedSchedule(index));
	}
}

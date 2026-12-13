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
import java.io.RandomAccessFile;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import ghidra.test.AbstractGhidraHeadlessIntegrationTest;

/** Checks page-chain validation and bounded structural evidence readers. */
public class TtdPageFileReaderTest extends AbstractGhidraHeadlessIntegrationTest {
	@Rule
	public final TemporaryFolder temp = new TemporaryFolder();

	@Test
	public void testOpenInfoSizeIsUnsignedShortAt1aNot19() throws Exception {
		File run = temp.newFile("open-info.run");
		try (RandomAccessFile file = new RandomAccessFile(run, "rw")) {
			file.setLength(2L << 16);
			file.write(new byte[] { 'T', 'T', 'D', 'L', 'o', 'g', 0 });
			file.seek(0x14);
			file.write(new byte[] { 1, 0, 2, 1, 16, 0, (byte) 0xff, (byte) 0xff });
		}
		// 65535 bytes at +0x1a cannot fit after the 40-byte header in a 65536-byte page.
		// Reading +0x19 instead gives 65280 and incorrectly accepts this malformed file.
		assertThrows(IOException.class, () -> new TtdPageFileReader(run));
		try (RandomAccessFile file = new RandomAccessFile(run, "rw")) {
			file.seek(0x1a);
			file.write(new byte[] { 0x58, 0 });
		}
		try (TtdPageFileReader reader = new TtdPageFileReader(run)) {
			assertEquals(65536, reader.pageSize());
			assertNull(reader.readPage(1)); // Zero marker still short-circuits other fields.
		}
	}

	@Test
	public void testRunSignatureAndTruncatedHeaderAreRejected() throws Exception {
		File run = temp.newFile("signature.run");
		try (RandomAccessFile file = new RandomAccessFile(run, "rw")) {
			file.setLength(2L << 16);
			file.write(new byte[] { 'T', 'T', 'D', 'L', 'o', 'g', 1 });
		}
		assertThrows(IOException.class, () -> new TtdPageFileReader(run));
		try (RandomAccessFile file = new RandomAccessFile(run, "rw")) {
			file.setLength(0);
			file.write(new byte[] { 'T', 'T', 'D', 'L', 'o', 'g', 0 });
			file.setLength(0x27);
		}
		assertThrows(IOException.class, () -> new TtdPageFileReader(run));
	}

	@Test
	public void testRejectsBrokenStreamChain() throws Exception {
		Path run = temp.newFile("broken.run").toPath();
		try (RandomAccessFile file = new RandomAccessFile(run.toFile(), "rw")) {
			file.setLength(3L << 16);
			file.seek(0);
			file.write("TTDLog\0".getBytes(java.nio.charset.StandardCharsets.US_ASCII));
			file.seek(0x14);
			file.write(1); // memory-mapped file type
			file.seek(0x18);
			file.write(16); // page shift
			writePage(file, 1, 1, 0, 1, 2, 4);
			writePage(file, 2, 1, 2, 2, 2, 4); // should be index-in-stream 1
		}
		try (TtdPageFileReader reader = new TtdPageFileReader(run.toFile())) {
			assertEquals(2, reader.readPage(2).indexInStream());
			try {
				reader.readStreams();
				fail("Expected broken stream chain to be rejected");
			}
			catch (IOException expected) {
				assertTrue(expected.getMessage().contains("Broken TTD page chain"));
			}
		}
	}

	private static void writePage(RandomAccessFile file, int filePage, int streamId,
			int indexInStream, int indexInFile, int nextPage, int usedBytes) throws IOException {
		file.seek((long) filePage << 16);
		file.write("Page".getBytes(java.nio.charset.StandardCharsets.US_ASCII));
		file.writeInt(Integer.reverseBytes(streamId));
		file.writeInt(Integer.reverseBytes(indexInStream));
		file.writeInt(Integer.reverseBytes(indexInFile));
		file.writeInt(Integer.reverseBytes(nextPage));
		file.writeInt(Integer.reverseBytes(1)); // packet count
		file.writeInt(Integer.reverseBytes(usedBytes));
	}

	@Test
	public void testSequenceBoundaryCandidate() throws Exception {
		Path run = temp.newFile("sequence.run").toPath();
		try (RandomAccessFile file = new RandomAccessFile(run.toFile(), "rw")) {
			file.setLength(2L << 16);
			file.write("TTDLog\0".getBytes(java.nio.charset.StandardCharsets.US_ASCII));
			file.seek(0x14);
			file.write(1);
			file.seek(0x18);
			file.write(16);
			writePage(file, 1, 2, 0, 1, 1, 44);
			file.seek((1 << 16) + 0x1c);
			file.write(new byte[] { 4, 2, 0, 0 });
			file.writeLong(Long.reverseBytes(0x15));
			file.writeLong(0);
			file.writeInt(Integer.reverseBytes(0x52d));
			file.write(new byte[] { 4, 1, 0, 0 });
			file.writeLong(Long.reverseBytes(0x16));
			file.seek((1 << 16) + 0x100);
			file.write(new byte[] { 4, 2, 0, 0 });
			file.writeLong(Long.reverseBytes(0x20));
			file.writeLong(0);
			file.writeInt(Integer.reverseBytes(0x52d));
			file.write(new byte[] { 4, 1, 0, 0 });
			file.writeLong(Long.reverseBytes(0x21));
		}
		try (TtdPageFileReader reader = new TtdPageFileReader(run.toFile())) {
			List<TtdPageFileReader.SequenceBoundary> boundaries = new ArrayList<>();
			reader.forEachSequenceBoundary(boundaries::add);
			assertEquals(List.of(new TtdPageFileReader.SequenceBoundary(
				(1 << 16) + 0x1c, 2, 0x15, 0x16)), boundaries);
		}
	}

	@Test
	public void testRegisterDataCandidateAndBounds() throws Exception {
		Path run = temp.newFile("registers.run").toPath();
		long offset = (1L << 16) + 0x1c;
		try (RandomAccessFile file = new RandomAccessFile(run.toFile(), "rw")) {
			file.setLength(2L << 16);
			file.write("TTDLog\0".getBytes(java.nio.charset.StandardCharsets.US_ASCII));
			file.seek(0x14);
			file.write(1);
			file.seek(0x18);
			file.write(16);
			writePage(file, 1, 2, 0, 1, 1, 44);
			file.seek(offset);
			file.write(new byte[] { 0x23, 0, 0x12, 0, 0, 2, 8, 0x17 });
			file.writeLong(Long.reverseBytes(0xe3d096dfL));
			file.writeLong(Long.reverseBytes(0x203L));
			file.write(new byte[] { 4, 1, 0, 0 });
			file.writeLong(Long.reverseBytes(0x1d));
			file.seek(offset + 36);
			file.write(new byte[] { 0x23, 0, 9, 0, 0, 1, 6 });
			file.writeLong(Long.reverseBytes(0x1234)); // Valid packet outside used bytes.
		}
		try (TtdPageFileReader reader = new TtdPageFileReader(run.toFile())) {
			TtdPageFileReader.RegisterDataCandidate packet =
				reader.readRegisterDataCandidate(offset);
			assertNotNull(packet);
			assertEquals(2, packet.streamId());
			assertArrayEquals(new byte[0], packet.zeroedIds());
			assertArrayEquals(new byte[] { 8, 0x17 }, packet.nonzeroIds());
			ByteBuffer values = ByteBuffer.wrap(packet.valueBytes()).order(ByteOrder.LITTLE_ENDIAN);
			assertEquals(0xe3d096dfL, values.getLong());
			assertEquals(0x203L, values.getLong());
			List<TtdPageFileReader.IndexedRegisterValue> decoded =
				packet.decodeValues(_id -> 8);
			assertEquals(List.of(8, 0x17), decoded.stream().map(v -> v.id()).toList());
			assertEquals(0xe3d096dfL, ByteBuffer.wrap(decoded.get(0).bytes())
					.order(ByteOrder.LITTLE_ENDIAN)
					.getLong());
			assertEquals(0x203L, ByteBuffer.wrap(decoded.get(1).bytes())
					.order(ByteOrder.LITTLE_ENDIAN)
					.getLong());
			assertThrows(IOException.class, () -> packet.decodeValues(_id -> 4));
			assertNull(reader.readRegisterDataCandidate(offset + 1));
			assertNull(reader.readRegisterDataCandidate(offset + 36));
			assertNull(reader.readRegisterDataCandidate((2L << 16) - 5));
		}
	}

	/** Shipped TestResources recording; not an opt-in private sample. */
	@Test
	public void testFixtureThreadPrologueContainsValidatedTebCapture() throws Exception {
		String path = TtdTestResources.get("expCreateThreadExit01.run").getAbsolutePath();
		try (TtdPageFileReader reader = new TtdPageFileReader(new File(path))) {
			var capture = reader.readThreadTebCapture(2, 0x2390, 0x3a24);
			assertNotNull(capture);
			assertEquals((14L << 20) + 0x74, capture.fileOffset());
			assertEquals(0x66d85c6000L, capture.address());
			assertEquals(0x1840, capture.bytes().length);
			assertEquals(0x66d85c6000L, java.nio.ByteBuffer.wrap(capture.bytes(), 0x30, 8)
					.order(java.nio.ByteOrder.LITTLE_ENDIAN)
					.getLong());
			assertNull(reader.readThreadTebCapture(2, 0x2390, 0x3a25));
		}
	}
}

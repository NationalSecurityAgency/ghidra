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
import java.io.RandomAccessFile;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.util.Arrays;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import ghidra.test.AbstractGhidraHeadlessIntegrationTest;

import ghidra.util.task.TaskMonitor;

/** Verifies process-packet framing, catalogue consistency, and untimed capture provenance. */
public class TtdProcessPacketReaderTest extends AbstractGhidraHeadlessIntegrationTest {
	@Rule
	public final TemporaryFolder temp = new TemporaryFolder();

	@Test
	public void testUnsignedModuleFieldsAndRaw64CaptureAddress() throws Exception {
		File run = TtdSyntheticRunBuilder.createProcess(temp.newFile("unsigned.run").toPath());
		byte[] bytes = Files.readAllBytes(run.toPath());
		ByteBuffer data = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
		// Independent raw packet offsets: the catalogue starts four bytes before 0x10020.
		data.putInt(0x10038, 0x80000001);
		data.putInt(0x1003c, 0xfedcba98);
		data.putInt(0x10040, 0xffffffff);
		int nameCharacters = Short.toUnsignedInt(data.getShort(0x10044));
		int unload = 0x10020 + ((38 + 2 * nameCharacters + 3) & ~3);
		data.putInt(unload + 20, 0x80000002);
		data.putLong(0x20020, 0x8000000012345000L);
		Files.write(run.toPath(), bytes);
		var modules = TtdModuleRecordReader.read(run, TaskMonitor.DUMMY);
		assertEquals(1, modules.size());
		var module = modules.getFirst();
		assertEquals(0x80000001L, module.checksum());
		assertEquals(0xfedcba98L, module.timestamp());
		assertEquals(0xffffffffL, module.auxiliaryId());
		var walk = TtdProcessPacketReader.read(run, modules, TaskMonitor.DUMMY);
		assertEquals(0x80000001L, walk.modules().getFirst().checksum());
		assertEquals(0xfedcba98L, walk.modules().getFirst().timestamp());
		assertEquals(0xffffffffL, walk.modules().getFirst().auxiliaryId());
		assertEquals(0x80000002L, walk.moduleUnloads().getFirst().auxiliaryId());
		var capture = TtdProcessPacketReader.readMemoryPacketAt(run, 0x2001c,
			TaskMonitor.DUMMY);
		assertNotNull(capture);
		assertEquals(0x8000000012345000L, capture.address());
	}

	@Test
	public void testModuleCandidateRequiresFourByteHeaderAndUnsignedNameLength() throws Exception {
		File run = TtdSyntheticRunBuilder.createProcess(temp.newFile("candidate.run").toPath());
		var known = TtdModuleRecordReader.read(run, TaskMonitor.DUMMY);
		try (RandomAccessFile file = new RandomAccessFile(run, "rw")) {
			file.seek(0x10021);
			file.write(1); // 0x0000010c is not the required four-byte 0x0000000c.
		}
		assertTrue(TtdModuleRecordReader.read(run, TaskMonitor.DUMMY).isEmpty());
		try (RandomAccessFile file = new RandomAccessFile(run, "rw")) {
			file.seek(0x10021);
			file.write(0);
			file.seek(0x10044);
			file.write(new byte[] { 0, (byte) 0x80 }); // 32768 UTF-16 characters, not -32768.
		}
		assertTrue(TtdModuleRecordReader.read(run, TaskMonitor.DUMMY).isEmpty());
		assertThrows(java.io.IOException.class,
			() -> TtdProcessPacketReader.read(run, known, TaskMonitor.DUMMY));
	}

	@Test
	public void testSelectedMemoryStillRequiresValidUsedSuffix() throws Exception {
		File run = TtdSyntheticRunBuilder.createProcess(temp.newFile("suffix.run").toPath());
		try (RandomAccessFile file = new RandomAccessFile(run, "rw")) {
			file.seek(0x20018);
			file.write(new byte[] { 0x18, 0x10, 0, 0 }); // Original used 0x1014 plus four.
			file.seek(0x21028);
			file.write(new byte[] { 0x7f, 0, 0, 0 });
		}
		assertThrows(java.io.IOException.class,
			() -> TtdProcessPacketReader.readMemoryPacketAt(run, 0x2001c, TaskMonitor.DUMMY));
	}

	private record EntryStackSample(int streamId, long captureOffset, long captureAddress,
			long entryOffset, long entryAddress, long major, int nonzeroByteOffset) {}

	@Test
	public void testMalformedCapturedPeOffsetsRetainModuleSummary() throws Exception {
		File run = TtdSyntheticRunBuilder.createProcess(temp.newFile("pe-offset.run").toPath());
		var modules = TtdModuleRecordReader.read(run, TaskMonitor.DUMMY);
		byte[] bytes = Files.readAllBytes(run.toPath());
		for (int pe : new int[] { 0x7fffffff, 0x7fffffe0, 0x80000000,
			0x1000 - 91, 0x1000 - 92, 0x40, 0x80 }) {
			byte[] capture = new byte[0x1000];
			ByteBuffer header = ByteBuffer.wrap(capture).order(ByteOrder.LITTLE_ENDIAN);
			header.putShort(0, (short) 0x5a4d);
			header.putInt(0x3c, pe);
			boolean matches = pe == 0x1000 - 92 || pe == 0x40 || pe == 0x80;
			if (matches) {
				// Independent raw PE fields: signature + 20-byte COFF header + 68-byte prefix.
				header.putInt(pe, 0x4550);
				header.putInt(pe + 8, 0x6789abcd);
				header.putShort(pe + 24, (short) 0x20b);
				header.putInt(pe + 24 + 56, 0x3000);
				header.putInt(pe + 24 + 64, 0x1234);
			}
			// The second page's 0x11 payload starts at page header + 12 bytes.
			System.arraycopy(capture, 0, bytes, 0x20028, capture.length);
			Files.write(run.toPath(), bytes);
			var summaries = TtdModuleMemoryReader.read(run, modules, TaskMonitor.DUMMY);
			assertEquals(1, summaries.size());
			var summary = summaries.getFirst();
			assertEquals(modules.getFirst(), summary.module());
			assertEquals(1, summary.captureCount());
			assertEquals(1, summary.uniquePageCount());
			assertEquals(Long.valueOf(0x2001c), summary.baseCaptureOffset());
			assertEquals("e_lfanew 0x" + Integer.toHexString(pe), matches,
				summary.peHeaderMatches());
		}
	}

	@Test
	public void testFixtureProcessCaptureIsNotThreadEntryMemory()
			throws Exception {
		String path = TtdTestResources.get("expCreateThreadExit01.run").getAbsolutePath();
		File run = new File(path);
		var shortHeader = TtdProcessPacketReader.readMemoryPacketAt(run, 0x1019e0,
			TaskMonitor.DUMMY);
		assertNotNull(shortHeader);
		assertEquals(0x7ffb3a1e0000L, shortHeader.address());
		assertEquals(64, shortHeader.bytes().length);
		assertEquals('M', shortHeader.bytes()[0]);
		assertEquals('Z', shortHeader.bytes()[1]);
		for (EntryStackSample sample : new EntryStackSample[] {
			new EntryStackSample(2, 0x1a68fc, 0x66d86ff000L,
				(14L << 20) + 0x25d8, 0x66d86ff440L, 0xb, 0),
			new EntryStackSample(3, 0x1aa92c, 0x66d87ff000L,
				(15L << 20) + 0x212c, 0x66d87ff8c0L, 0x42, 16)
		}) {
			var capture = TtdProcessPacketReader.readMemoryPacketAt(run, sample.captureOffset(),
				TaskMonitor.DUMMY);
			assertNotNull(capture);
			assertEquals(sample.captureAddress(), capture.address());
			assertEquals(4096, capture.bytes().length);
			var entryLine = TtdExecutionPacketReader.readCachePacketAt(run,
				sample.streamId(), sample.entryOffset(), TaskMonitor.DUMMY);
			assertNotNull(entryLine);
			assertEquals(0x14, entryLine.type());
			assertEquals(sample.major(), entryLine.precedingMajor());
			assertEquals(sample.entryAddress(), entryLine.line().address());
			byte[] oldBytes = Arrays.copyOfRange(capture.bytes(),
				(int) (sample.entryAddress() - sample.captureAddress()),
				(int) (sample.entryAddress() - sample.captureAddress()) + 32);
			assertArrayEquals(new byte[32], oldBytes);
			assertFalse(Arrays.equals(oldBytes, entryLine.line().bytes()));
			// WinDbg at B:0 / 42:0 agrees with the entry line's nonzero bytes,
			// not with the untimed 0x11 capture at the same guest addresses.
			assertEquals(0x30, Byte.toUnsignedInt(
				entryLine.line().bytes()[sample.nonzeroByteOffset()]));
		}
		assertNull(TtdProcessPacketReader.readMemoryPacketAt(run, 0x1a68fc + 12,
			TaskMonitor.DUMMY));
	}

	@Test
	public void testReuseModuleCatalogueStillValidatesProcessWalk() throws Exception {
		String path = TtdTestResources.get("expCreateThreadExit01.run").getAbsolutePath();
		File run = new File(path);
		var known = TtdModuleRecordReader.read(run, TaskMonitor.DUMMY);
		var direct = TtdProcessPacketReader.read(run, TaskMonitor.DUMMY);
		assertEquals(direct, TtdProcessPacketReader.read(run, known, TaskMonitor.DUMMY));
		var captures = new java.util.ArrayList<TtdProcessPacketReader.MemoryPacket>();
		TtdProcessPacketReader.forEachMemoryPacket(run, known,
			packet -> {
				if (captures.size() < 2) {
					captures.add(packet);
				}
			}, TaskMonitor.DUMMY);
		assertEquals(2, captures.size());
		for (var packet : captures) {
			var atOffset = TtdProcessPacketReader.readMemoryPacketAt(run,
				packet.fileOffset(), TaskMonitor.DUMMY);
			assertNotNull(atOffset);
			assertEquals(atOffset.address(), packet.address());
			assertArrayEquals(atOffset.bytes(), packet.bytes());
		}
	}

	@Test
	public void testDeterministicModuleCaptureAndUnloadFraming() throws Exception {
		File run = TtdSyntheticRunBuilder.createProcess(temp.newFile("process.run").toPath());
		try (RandomAccessFile file = new RandomAccessFile(run, "rw")) {
			byte[] moduleEnvelope = new byte[112];
			file.seek(0x1001c);
			file.readFully(moduleEnvelope);
			file.seek(0x18000);
			file.write(moduleEnvelope); // Valid-looking module bytes outside the used region.
		}
		var modules = TtdModuleRecordReader.read(run, TaskMonitor.DUMMY);
		assertEquals(1, modules.size());
		var module = modules.getFirst();
		assertEquals(0x180000000L, module.base());
		assertEquals(0x3000L, module.size());
		assertEquals("C:\\synthetic\\fixture.exe", module.path());

		var process = TtdProcessPacketReader.read(run, modules, TaskMonitor.DUMMY);
		assertEquals(1, process.modules().size());
		assertEquals(1, process.moduleUnloads().size());
		assertEquals(0x20L, process.moduleUnloads().getFirst().major());
		assertEquals(module.base(), process.moduleUnloads().getFirst().base());

		var memory = TtdModuleMemoryReader.read(run, modules, TaskMonitor.DUMMY).getFirst();
		assertEquals(1, memory.captureCount());
		assertEquals(1, memory.uniquePageCount());
		assertTrue(memory.peHeaderMatches());
		assertNotNull(memory.baseCaptureOffset());
		var capture = TtdProcessPacketReader.readMemoryPacketAt(run, memory.baseCaptureOffset(),
			TaskMonitor.DUMMY);
		assertEquals(module.base(), capture.address());
		assertEquals(BigInteger.valueOf(0x5a4d),
			new BigInteger(1, new byte[] { capture.bytes()[1], capture.bytes()[0] }));
	}
}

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
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.util.*;

import org.junit.Test;

import ghidra.test.AbstractGhidraHeadlessIntegrationTest;

import ghidra.util.task.TaskMonitor;

/** Cross-checks packet framing and marker provenance against independent trace observations. */
public class TtdExecutionPacketReaderTest extends AbstractGhidraHeadlessIntegrationTest {
	@org.junit.Rule
	public final org.junit.rules.TemporaryFolder temp = new org.junit.rules.TemporaryFolder();

	private File createRawUnsignedPackets(String name) throws Exception {
		byte[] bytes = new byte[3 << 16];
		ByteBuffer data = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
		data.put(new byte[] { 'T', 'T', 'D', 'L', 'o', 'g', 0 });
		data.put(0x14, (byte) 1);
		data.put(0x18, (byte) 16);
		// Raw independent fixture: page header ends at +0x1c; used counts from +0x14.
		data.position(0x10000);
		data.put(new byte[] { 'P', 'a', 'g', 'e' });
		data.putInt(2).putInt(0).putInt(1).putInt(2).putInt(5).putInt(0x8088 - 0x14);
		data.position(0x1001c);
		data.putInt(0x204).putLong(0).putLong(0).putInt(0x52d);
		data.putInt(0x104).putLong(1).putLong(0x8000000000000001L);
		data.putInt(0xffff0014).putLong(0x8000000012345000L);
		byte[] cache = new byte[32];
		Arrays.fill(cache, (byte) 0x6b);
		data.put(cache);
		data.put(new byte[] { 0x23, 0, 0, (byte) 0x80, 0, 0 });
		byte[] values = new byte[0x8000];
		Arrays.fill(values, (byte) 0x5a);
		data.put(values).putShort((short) 0); // Register packet is padded to four bytes.
		data.putInt(0x233).putLong(0xfedcba9876543210L); // Absolute timestamp, raw 64 bits.
		assertEquals(0x18088, data.position());
		data.position(0x20000);
		data.put(new byte[] { 'P', 'a', 'g', 'e' });
		data.putInt(2).putInt(1).putInt(2).putInt(2).putInt(1).putInt(28);
		data.putInt(0x104).putLong(2).putLong(0);
		File run = temp.newFile(name);
		Files.write(run.toPath(), bytes);
		return run;
	}

	@Test
	public void testUnsignedPacketParametersRaw64AndRetainedPageCopies() throws Exception {
		File run = createRawUnsignedPackets("unsigned.run");
		var interval = TtdExecutionPacketReader.readMajorInterval(run, 2, 1, TaskMonitor.DUMMY);
		assertNotNull(interval);
		assertEquals(Long.valueOf(2), interval.nextMajor());
		var cache = interval.packetAt(0x10048);
		assertEquals(65535, cache.parameter());
		assertEquals(Long.valueOf(0x8000000012345000L), cache.guestAddress());
		assertEquals(0x6b, cache.bytes()[12]); // Still page one's bytes after page two was read.
		var registers = interval.packetAt(0x10074);
		assertEquals(32768, registers.parameter());
		assertEquals(32776, registers.bytes().length);
		assertEquals(0x5a, registers.bytes()[6]);
		try (TtdPageFileReader pages = new TtdPageFileReader(run)) {
			var candidate = pages.readRegisterDataCandidate(0x10074);
			assertNotNull(candidate);
			assertEquals(32768, candidate.valueBytes().length);
			assertEquals(0x5a, candidate.valueBytes()[32767]);
		}
		assertEquals(0xfedcba9876543210L, ByteBuffer.wrap(interval.packetAt(0x1807c).bytes())
				.order(ByteOrder.LITTLE_ENDIAN)
				.getLong(4));
		var markers = TtdExecutionPacketReader.readMarkerCandidates(run, 1, 2, TaskMonitor.DUMMY);
		assertEquals(0x8000000000000001L, markers.getFirst().rawAuxiliary());
	}

	@Test
	public void testInitialSuffixRejectsPacketTruncatedByUsedRegion() throws Exception {
		File run = createRawUnsignedPackets("used-region.run");
		byte[] bytes = Files.readAllBytes(run.toPath());
		ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN).putInt(0x10018, 0x8087 - 0x14);
		Files.write(run.toPath(), bytes);
		assertThrows(IOException.class,
			() -> TtdExecutionPacketReader.readMajorInterval(run, 2, 1, TaskMonitor.DUMMY));
	}

	@Test
	public void testFixtureEntryMinorValuesAreNotPerStepRegisterPackets()
			throws Exception {
		String path = TtdTestResources.get("expCreateThreadExit01.run").getAbsolutePath();
		File run = new File(path);
		var interval = TtdExecutionPacketReader.readMajorInterval(run, 2, 0xb, TaskMonitor.DUMMY);
		assertNotNull(interval);
		assertEquals(434, interval.packets().size());
		assertEquals(158, interval.packets().stream().filter(p -> p.type() == 0x14).count());
		assertEquals(274, interval.packets().stream().filter(p -> p.type() == 0x15).count());
		assertEquals(0, interval.packets().stream().filter(p -> p.type() == 0x23).count());
		var stack = interval.packetAt(0xe025d8);
		assertEquals(0x14, stack.type());
		assertEquals(Long.valueOf(0x66d86ff440L), stack.guestAddress());
		// WinDbg RSP at B:1 happens to equal this cache's ADDRESS, not a register assignment.
		var later = TtdExecutionPacketReader.readCachePacketAt(run, 2, 0xe1d12c,
			TaskMonitor.DUMMY);
		assertNotNull(later);
		assertEquals(0x14, later.type());
		assertEquals(0x2b, later.precedingMajor());
		assertEquals(0x174a98907c0L, later.line().address());
		// The literal WinDbg RAX at 30:0 is also a cache ADDRESS in an earlier major.
		// Neither address match locates an instruction or supplies a timed register update.
	}

	@Test
	public void testThreadFixtureMajorMarkersMatchSelectedWinDbgSwitches()
			throws Exception {
		String path = TtdTestResources.get("expCreateThreadExit01.run").getAbsolutePath();
		File run = new File(path);
		try (TtdPageFileReader pages = new TtdPageFileReader(run)) {
			var streams = pages.readThreadStreams();
			assertEquals(0x3a24L, streams.stream()
					.filter(s -> s.streamId() == 2)
					.findFirst()
					.orElseThrow()
					.threadId());
			assertEquals(0x1720L, streams.stream()
					.filter(s -> s.streamId() == 3)
					.findFirst()
					.orElseThrow()
					.threadId());
			assertEquals(0x17bcL, streams.stream()
					.filter(s -> s.streamId() == 4)
					.findFirst()
					.orElseThrow()
					.threadId());
		}
		for (var context : TtdThreadContextReader.read(run, TaskMonitor.DUMMY)) {
			var cache = TtdExecutionPacketReader.readEntryCache(run, context.streamId(),
				context.majorCandidate(), context.registers().get("RIP"),
				context.registers().get("RSP"), TaskMonitor.DUMMY);
			assertNotNull(cache);
			int offset = (int) (context.registers().get("RIP") - cache.code().address());
			assertArrayEquals(new byte[] { 0x40, 0x53 },
				Arrays.copyOfRange(cache.code().bytes(), offset, offset + 2));
			// WinDbg B:0, 42:0, and 85:0 all disassemble ordinary push rbx.
		}
		var first = TtdExecutionPacketReader.readMarkerCandidates(run, 0x38, 0x4b,
			TaskMonitor.DUMMY);
		var allFixtureMarkers = TtdExecutionPacketReader.readMarkerCandidates(run,
			0xb, 0x13c, TaskMonitor.DUMMY);
		assertEquals(300, allFixtureMarkers.size());
		assertEquals(300, allFixtureMarkers.stream()
				.map(TtdExecutionPacketReader.SequenceMarker::major)
				.distinct()
				.count());
		assertEquals(6, (0x13c - 0xb + 1) - allFixtureMarkers.size());
		assertOneMarker(first, 0x3f, 2, (14L << 20) + 0x29f80);
		assertOneMarker(first, 0x42, 3, (15L << 20) + 0x20ec);
		var sameThread43 = assertOneMarker(first, 0x43, 3, (15L << 20) + 0x6c20);
		var sameThread44 = assertOneMarker(first, 0x44, 3, (15L << 20) + 0x6c4c);
		assertEquals(0, sameThread43.rawAuxiliary());
		assertNotEquals(0, sameThread44.rawAuxiliary());
		assertTrue(first.stream().noneMatch(m -> m.major() == 0x40 || m.major() == 0x41));
		// WinDbg: 3F:0 is main TID 0x3a24; 42:0 through 4B:0
		// are worker TID 0x1720. Requests for 40:0/41:0 do not land there.
		var alternating = TtdExecutionPacketReader.readMarkerCandidates(run,
			0x80, 0x8d, TaskMonitor.DUMMY);
		assertOneMarker(alternating, 0x84, 3, (15L << 20) + 0x21f14);
		assertOneMarker(alternating, 0x85, 4, (16L << 20) + 0x24cc);
		assertOneMarker(alternating, 0x86, 3, (15L << 20) + 0x2229c);
		assertOneMarker(alternating, 0x87, 4, (16L << 20) + 0x2904);
		assertOneMarker(alternating, 0x88, 3, (15L << 20) + 0x22390);
		assertOneMarker(alternating, 0x89, 4, (16L << 20) + 0x3810);
		assertTrue(alternating.stream().noneMatch(m -> m.major() == 0x81 || m.major() == 0x83));
		assertEquals(0, assertOneMarker(alternating, 0x85, 4,
			(16L << 20) + 0x24cc).rawAuxiliary());
		assertEquals(0, assertOneMarker(alternating, 0x86, 3,
			(15L << 20) + 0x2229c).rawAuxiliary());
		// WinDbg: 84:0 worker, 85:0 thread 0x17bc, 86:0 worker,
		// 87:0 thread 0x17bc, 88:0 worker, 89:0 thread 0x17bc.
		assertNull(TtdExecutionPacketReader.readMajorInterval(run, 4, 0x86,
			TaskMonitor.DUMMY));
	}

	private static TtdExecutionPacketReader.SequenceMarker assertOneMarker(
			List<TtdExecutionPacketReader.SequenceMarker> candidates, long major,
			int streamId, long offset) {
		var matches = candidates.stream().filter(m -> m.major() == major).toList();
		assertEquals("Selected marker must not have multiple owners", 1, matches.size());
		var marker = matches.get(0);
		assertEquals(streamId, marker.streamId());
		assertEquals(offset, marker.fileOffset());
		return marker;
	}

	@Test
	public void testInitialSequenceMustFramePacketSuffix() throws Exception {
		File run = TtdSyntheticRunBuilder.createMajorSequenceWithFalseStart(
			temp.newFile("false-start.run").toPath());
		List<TtdExecutionPacketReader.SequenceMarker> markers = new ArrayList<>();
		TtdExecutionPacketReader.forEachWalkedMarker(run, markers::add, TaskMonitor.DUMMY);
		assertEquals(List.of(1L, 2L),
			markers.stream().map(TtdExecutionPacketReader.SequenceMarker::major).toList());
	}

	@Test
	public void testSequentialAdjacentMajors() throws Exception {
		String path = TtdTestResources.get("expCreateThreadExit01.run").getAbsolutePath();
		File run = new File(path);
		var before = TtdExecutionPacketReader.readMajorInterval(run, 2, 0x2f,
			TaskMonitor.DUMMY);
		var after = TtdExecutionPacketReader.readMajorInterval(run, 2, 0x30,
			TaskMonitor.DUMMY);
		assertNotNull(before);
		assertNotNull(after);
		assertEquals(Long.valueOf(0x30), before.nextMajor());
		assertEquals(Long.valueOf((14L << 20) + 0x23620),
			before.nextMarkerOffset());
		assertEquals((14L << 20) + 0x23620, after.markerOffset());
		var exit = before.packetAt((14L << 20) + 0x2361c);
		assertEquals(0x2d, exit.type());
		assertEquals(1, exit.subType());
		assertEquals(0x10, exit.parameter());
		var code = TtdExecutionPacketReader.readCachePacketAt(run, 2,
			(14L << 20) + 0x3e40, TaskMonitor.DUMMY);
		assertNotNull(code);
		assertEquals(0xb, code.precedingMajor()); // Earlier cache, not timed at 2F.
		assertEquals(0x7ffb97b9e520L, code.line().address());
		assertArrayEquals(new byte[] { 0x49, (byte) 0x8b, 0x44, 0x24, 0x08,
			0x4c, 0x3b, (byte) 0xe0 }, Arrays.copyOf(code.line().bytes(), 8));
		var oldMemory = TtdExecutionPacketReader.readCachePacketAt(run, 2,
			(14L << 20) + 0x3e6c, TaskMonitor.DUMMY);
		assertNotNull(oldMemory);
		assertEquals(0xb, oldMemory.precedingMajor());
		assertEquals(0x174a9880140L, oldMemory.line().address());
		assertEquals(0x174a988d580L, ByteBuffer.wrap(oldMemory.line().bytes(), 24, 8)
				.order(ByteOrder.LITTLE_ENDIAN)
				.getLong());
		// WinDbg both positions have TID 0x3a24. At 2F:270F RIP is
		// 0x7ffb97b9e520 (mov rax,[r12+8]), with [r12+8]=0x174a98907c0;
		// 2F:2710 lands at 30:0, RIP 0x7ffb97b9e525 (cmp r12,rax),
		// RAX=0x174a98907c0. The earlier 0x14 value differs, so no
		// timed guest memory read is derived from that cache packet.
	}
}

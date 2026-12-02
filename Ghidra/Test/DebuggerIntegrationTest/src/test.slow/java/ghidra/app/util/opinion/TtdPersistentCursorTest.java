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

import static ghidra.app.util.opinion.TtdExecutionPacketReader.*;
import static org.junit.Assert.*;

import java.io.File;
import java.nio.file.*;
import java.util.*;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import ghidra.program.model.lang.LanguageID;
import ghidra.program.util.DefaultLanguageService;
import ghidra.test.AbstractGhidraHeadlessIntegrationTest;
import ghidra.util.task.TaskMonitor;
import ghidra.app.util.Option;
import ghidra.app.util.bin.FileByteProvider;
import ghidra.app.util.importer.MessageLog;
import ghidra.trace.model.Trace;
import ghidra.trace.model.memory.TraceMemoryState;
import ghidra.trace.model.target.path.KeyPath;
import generic.Unique;

/**
 * Checks persistent replay, bounded continuation, recorded special results, and trace publication.
 */
public class TtdPersistentCursorTest extends AbstractGhidraHeadlessIntegrationTest {
	@Rule
	public final TemporaryFolder temp = new TemporaryFolder();

	private static File fixture() {
		String path = TtdTestResources.get("expCreateThreadExit01.run").getAbsolutePath();
		return new File(path);
	}

	private static TtdRecordedEntryCursor.Sequence replay(File run, int budget, boolean omitD)
			throws Exception {
		var language = DefaultLanguageService.getLanguageService()
				.getLanguage(new LanguageID("x86:LE:64:default"));
		var entry = TtdThreadContextReader.read(run, TaskMonitor.DUMMY)
				.stream()
				.filter(c -> c.streamId() == 2)
				.findFirst()
				.orElseThrow();
		Set<Long> markers = new HashSet<>();
		for (var marker : TtdExecutionPacketReader.readMarkerCandidates(run, 0xb, 0x11,
			TaskMonitor.DUMMY)) {
			assertEquals(2, marker.streamId());
			if (!omitD || marker.major() != 0xd) {
				markers.add(marker.fileOffset());
			}
		}
		return TtdRecordedEntryCursor.replaySequence(run, entry, language, budget, markers,
			TaskMonitor.DUMMY);
	}

	private static void check(Map<String, Long> values, long[] expected) {
		String[] names = { "RIP", "RSP", "RAX", "RBX", "RCX", "RDX", "RFLAGS" };
		for (int i = 0; i < names.length; i++) {
			assertEquals(names[i], Long.valueOf(expected[i + 2]), values.get(names[i]));
		}
	}

	// WinDbg observations are expectations only. No oracle states are inputs to replay.
	private static final long[][] ORACLE = {
		{ 0xc, 0, 0x7ffb97c20532L, 0x66d86ff038L, 0xe, 0x7ffb97cf5150L, 0x60, 0, 0x246 },
		{ 0xd, 0, 0x7ffb97c20534L, 0x66d86ff038L, 0, 0x7ffb97cf5150L, 0, 0, 0x246 },
		{ 0xd, 1, 0x7ffb97ba7262L, 0x66d86ff040L, 0, 0x7ffb97cf5150L, 0, 0, 0x246 },
		{ 0xd, 0x11, 0x7ffb97c23c60L, 0x66d86ff118L, 0x1c8, 0, 0, 0, 0x246 },
		{ 0xe, 0, 0x7ffb97c23c62L, 0x66d86ff118L, 0x1c8, 0, 0, 0, 0x246 },
		{ 0xf, 0, 0x7ffb97c23c64L, 0x66d86ff118L, 0, 0, 0, 0, 0x246 },
		{ 0xf, 1, 0x7ffb97bf8a01L, 0x66d86ff120L, 0, 0, 0, 0, 0x246 },
		{ 0xf, 0x22, 0x7ffb97c20bd0L, 0x66d86ff418L, 0x43, 0x66d86ff470L, 0x66d86ff470L, 1, 0x246 },
		{ 0x10, 0, 0x7ffb97c20bd2L, 0x66d86ff418L, 0x43, 0x66d86ff470L, 0x66d86ff470L, 1, 0x246 },
		{ 0x11, 0, 0x7ffb97bfeda0L, 0x66d86ff978L, 0, 0, 0x7ff68ee01464L, 0x66d85c5000L, 0x202 },
		{ 0x11, 1, 0x7ffb97bfeda4L, 0x66d86ff900L, 0, 0, 0x7ff68ee01464L, 0x66d85c5000L, 0x206 },
		{ 0x11, 0x39, 0x7ff68ee0197eL, 0x66d86ff840L, 0xd, 0x756e6547, 0x6c65746e, 0x49656e69,
			0x246 },
		{ 0x11, 0x42, 0x7ff68ee019a0L, 0x66d86ff840L, 0x50657, 0x4100800, 0xfffa3203L, 0x1f8bfbff,
			0x246 },
		{ 0x11, 0x58, 0x7ff68ee01a1cL, 0x66d86ff840L, 0, 0xd19f47abL, 8, 0, 0x246 }
	};

	@Test
	public void testFixtureContinuesAcrossSyscallsAndCpuid() throws Exception {
		var sequence = replay(fixture(), 4096, false);
		assertEquals(7, sequence.intervals().size());
		assertTrue(sequence.intervals().getLast().steps().size() > 0x39);
		assertEquals(113, sequence.intervals().getLast().steps().size());
		assertEquals(0x7ff68ee01ab3L, sequence.intervals().getLast().nextPc());
		for (int i = 0; i < 6; i++) {
			assertEquals(TtdRecordedEntryCursor.StopReason.MAJOR_COMPLETE,
				sequence.intervals().get(i).reason());
		}
		assertEquals(6, sequence.specialResults().size());
		assertEquals(3,
			sequence.specialResults().stream().filter(s -> s.kind().equals("SYSCALL")).count());
		assertEquals(3,
			sequence.specialResults().stream().filter(s -> s.kind().equals("CPUID")).count());
		for (long[] expected : ORACLE) {
			var interval = sequence.intervals()
					.stream()
					.filter(r -> r.entryMajor() == expected[0])
					.findFirst()
					.orElseThrow();
			check(interval.steps().get((int) expected[1]).registers(), expected);
		}
	}

	@Test
	public void testDoesNotCrossUnselectedMajorOrRenewInstructionBudget()
			throws Exception {
		var limited = replay(fixture(), 0x9f9, false);
		assertEquals(0x9f9, limited.intervals().stream().mapToInt(r -> r.steps().size()).sum());
		assertEquals(0xd, limited.intervals().getLast().entryMajor());
		assertEquals(1, limited.intervals().getLast().steps().size());
		assertEquals(TtdRecordedEntryCursor.StopReason.BUDGET,
			limited.intervals().getLast().reason());
		var missing = replay(fixture(), 4096, true);
		assertEquals(2, missing.intervals().size());
		assertEquals(0xc, missing.intervals().getLast().entryMajor());
		assertEquals(TtdRecordedEntryCursor.StopReason.TIMING_BOUNDARY,
			missing.intervals().getLast().reason());
	}

	@Test
	public void testMismatchedSpecialOpcodeDoesNotConsumeRecordedOutput()
			throws Exception {
		File run = new File(temp.newFolder(), "bad-cpuid.run");
		Files.copy(fixture().toPath(), run.toPath());
		try (var file = new java.io.RandomAccessFile(run, "rw")) {
			file.seek(0xe07c80 + 12 + 0x1c); // CPUID at 0x7ff68ee0197c in its framed code line.
			file.write(new byte[] { 0x0f, 0x31 }); // RDTSC is not the recorded CPUID operation.
		}
		var result = replay(run, 4096, false);
		assertEquals(0x38, result.intervals().getLast().steps().size());
		assertEquals(3, result.specialResults().size()); // Only earlier syscalls consumed.
	}

	private enum SpecialResultMutation {
		MISSING, NONADJACENT, MALFORMED
	}

	private File withChangedCpuidResult(SpecialResultMutation mutation) throws Exception {
		File run = new File(temp.newFolder(), "changed-result.run");
		Files.copy(fixture().toPath(), run.toPath());
		List<TtdExecutionPacketReader.MajorPacket> packets =
			TtdExecutionPacketReader.readMajorInterval(run, 2, 0x11, TaskMonitor.DUMMY).packets();
		int instructionIndex = 0;
		while (packets.get(instructionIndex).type() != TYPE_2E) {
			instructionIndex++;
		}
		TtdExecutionPacketReader.MajorPacket output = packets.get(instructionIndex + 1);
		assertEquals(TYPE_REGISTER_DATA, output.type());
		byte[] changed = output.bytes().clone();
		try (java.io.RandomAccessFile file = new java.io.RandomAccessFile(run, "rw")) {
			file.seek(output.fileOffset());
			switch (mutation) {
				case MISSING -> {
					// Replace only this output with same-size, zero-length passive records.
					Arrays.fill(changed, (byte) 0);
					for (int at = 0; at < changed.length; at += PACKET_ALIGNMENT) {
						changed[at] = TYPE_0E;
					}
					file.write(changed);
				}
				case NONADJACENT -> {
					// Swap whole framed records without changing their total extent or payloads.
					TtdExecutionPacketReader.MajorPacket next = packets.get(instructionIndex + 2);
					assertEquals(output.fileOffset() + changed.length, next.fileOffset());
					assertNotEquals(TYPE_REGISTER_DATA, next.type());
					file.write(next.bytes());
					file.write(changed);
				}
				case MALFORMED -> {
					// Duplicate a core ID; retain the framing and original scalar byte count.
					assertTrue(Byte.toUnsignedInt(changed[4]) + Byte.toUnsignedInt(changed[5]) > 1);
					changed[REGISTER_DATA_PREFIX_SIZE + 1] = changed[REGISTER_DATA_PREFIX_SIZE];
					file.write(changed);
				}
			}
		}
		return run;
	}

	@Test
	public void testMissingNonadjacentAndMalformedResultsStopBeforeCpuid() throws Exception {
		for (SpecialResultMutation mutation : SpecialResultMutation.values()) {
			TtdRecordedEntryCursor.Sequence sequence =
				replay(withChangedCpuidResult(mutation), 4096, false);
			TtdRecordedEntryCursor.Result stopped = sequence.intervals().getLast();
			assertEquals(mutation.name(), 0x11, stopped.entryMajor());
			assertEquals(mutation.name(), 0x38, stopped.steps().size());
			assertEquals(mutation.name(), TtdRecordedEntryCursor.StopReason.TIMING_BOUNDARY,
				stopped.reason());
			assertEquals(mutation.name(), 3, sequence.specialResults().size());
		}
	}

	@Test
	public void testLoaderPublishesContinuousMinorRegistersAndCode() throws Exception {
		try (var provider = new FileByteProvider(fixture(), null, AccessMode.READ)) {
			var loader = new TtdTraceLoader();
			var settings =
				new Loader.ImporterSettings(provider, "persistent-fixture", null, "/", false,
					Unique.assertOne(loader.findSupportedLoadSpecs(provider)), List.of(
						Option.newBoolean(TtdTraceLoader.EMULATE_ENTRY_OPTION).value(true).build(),
						Option.newInteger(TtdTraceLoader.MAJOR_LIMIT_OPTION).value(7).build()),
					this, new MessageLog(), TaskMonitor.DUMMY);
			try (var results = loader.load(settings)) {
				Trace trace = (Trace) results.getPrimary().domainObject;
				var thread = trace.getThreadManager()
						.getThreadsByPath("Threads[stream-2]")
						.iterator()
						.next();
				int[] counts = { 2551, 1, 18, 1, 35, 1, 113 };
				for (int index = 0; index < counts.length; index++) {
					long major = 0xb + index;
					for (int minor = 0; minor < counts[index]; minor++) {
						long snap = TtdTraceLoader.snapshotKey(major, minor);
						assertNotNull(trace.getTimeManager().getSnapshot(snap, false));
					}
					if (index < counts.length - 1) {
						String key = "stream-2-" + Long.toHexString(major) + "-" +
							Integer.toHexString(counts[index]);
						assertNull(trace.getObjectManager()
								.getObjectByCanonicalPath(
									KeyPath.parse("Replay.EmulationGaps[" + key + "]")));
					}
				}
				for (long[] expected : ORACLE) {
					long snap = TtdTraceLoader.snapshotKey(expected[0], (int) expected[1]);
					assertNotNull(trace.getTimeManager().getSnapshot(snap, false));
					var frame = trace.getStackManager()
							.getStack(thread, snap, false)
							.getFrame(snap, 0, false);
					var registers = trace.getMemoryManager().getMemoryRegisterSpace(frame, false);
					Map<String, Long> values = new HashMap<>();
					for (String name : List.of("RIP", "RSP", "RAX", "RBX", "RCX", "RDX",
						"RFLAGS")) {
						var register = trace.getBaseLanguage()
								.getRegister(name.equals("RFLAGS") ? "rflags" : name);
						assertEquals(name, TraceMemoryState.KNOWN,
							registers.getState(snap, register));
						values.put(name,
							registers.getViewValue(snap, register).getUnsignedValue().longValue());
					}
					check(values, expected);
					var pc = trace.getBaseAddressFactory()
							.getDefaultAddressSpace()
							.getAddress(expected[2]);
					assertEquals(TraceMemoryState.KNOWN,
						trace.getMemoryManager().getState(snap, pc));
				}
				assertNull(trace.getTimeManager()
						.getSnapshot(TtdTraceLoader.snapshotKey(0x11, 0x71), false));
				for (long[] opcode : new long[][] {
					{ 0xd, 0, 0x7ffb97c20534L, 0xc3 },
					{ 0xf, 0, 0x7ffb97c23c64L, 0xc3 },
					{ 0x11, 0x38, 0x7ff68ee0197cL, 0x0f, 0xa2 }
				}) {
					long snap = TtdTraceLoader.snapshotKey(opcode[0], (int) opcode[1]);
					var bytes = java.nio.ByteBuffer.allocate(opcode.length - 3);
					var address = trace.getBaseAddressFactory()
							.getDefaultAddressSpace()
							.getAddress(opcode[2]);
					assertEquals(bytes.capacity(),
						trace.getMemoryManager().getViewBytes(snap, address, bytes));
					for (int i = 0; i < bytes.capacity(); i++) {
						assertEquals((byte) opcode[i + 3], bytes.get(i));
					}
				}
				var entry = trace.getObjectManager()
						.getObjectByCanonicalPath(
							KeyPath.parse("Replay.EntryRuns[stream-2-d]"));
				assertEquals(18, entry.getValue(0, "StepCount").getValue());
				assertEquals(true, entry.getValue(0, "IntervalComplete").getValue());
				var syscall = trace.getObjectManager()
						.getObjectByCanonicalPath(
							KeyPath.parse("Replay.EntryRuns[stream-2-c]"));
				assertArrayEquals(new long[] { 0xe06fdc },
					(long[]) syscall.getValue(0, "SpecialResultOffsets").getValue());
			}
		}
	}
}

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
import java.nio.file.Files;
import java.util.*;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import ghidra.pcode.emu.PcodeEmulator;
import ghidra.program.model.lang.*;
import ghidra.program.util.DefaultLanguageService;
import ghidra.test.AbstractGhidraHeadlessIntegrationTest;
import ghidra.util.task.TaskMonitor;

/** Checks cache timing, store conflicts, closed userop policy, and completed LOCK annotations. */
public class TtdCounterTimedEntryCursorTest extends AbstractGhidraHeadlessIntegrationTest {
	@Rule
	public final TemporaryFolder temp = new TemporaryFolder();

	private static File fixture() {
		String path = TtdTestResources.get("expCreateThreadExit01.run").getAbsolutePath();
		return new File(path);
	}

	private static TtdRecordedEntryCursor.Result replay(File run) throws Exception {
		return replay(run, 128);
	}

	private static TtdRecordedEntryCursor.Result replay(File run, int maxSteps) throws Exception {
		var language = DefaultLanguageService.getLanguageService()
				.getLanguage(new LanguageID("x86:LE:64:default"));
		var context = TtdThreadContextReader.read(run, TaskMonitor.DUMMY)
				.stream()
				.filter(c -> c.streamId() == 2)
				.findFirst()
				.orElseThrow();
		return TtdRecordedEntryCursor.replayCounterTimed(run, context, language, maxSteps,
			TaskMonitor.DUMMY);
	}

	private File withEntryCode(byte[] opcode) throws Exception {
		File run = new File(temp.newFolder(), "entry-code.run");
		Files.copy(fixture().toPath(), run.toPath());
		TtdThreadContextReader.ThreadContext entry = TtdThreadContextReader.read(run,
			TaskMonitor.DUMMY).stream().filter(c -> c.streamId() == 2).findFirst().orElseThrow();
		long pc = entry.registers().get("RIP");
		long stack = entry.registers().get("RSP");
		TtdExecutionPacketReader.EntryCache cache = TtdExecutionPacketReader.readEntryCache(run,
			entry.streamId(), entry.majorCandidate(), pc, stack, TaskMonitor.DUMMY);
		assertNotNull(cache);
		int offset = Math.toIntExact(pc - cache.code().address());
		assertTrue(offset + opcode.length <= cache.code().bytes().length);
		try (java.io.RandomAccessFile file = new java.io.RandomAccessFile(run, "rw")) {
			file.seek(cache.code().fileOffset() + 12 + offset);
			file.write(opcode);
		}
		return run;
	}

	@Test
	public void testFixtureEmulatesLockedCmpxchgWithRecordedInputs() throws Exception {
		var result = replay(fixture());
		// The LOCK CMPXCHG at B:3f executes with its architectural semantics; only the
		// LOCK/UNLOCK bus-lock marker userops are elided (labelled per step).  The recorded
		// 0x14 line for 0x7ffb97cf50c0 arrives at its counter minor 0x3f and supplies the
		// shared word 2 at 0x7ffb97cf50cc; CMPXCHG with EAX=0 then loads it into RAX and
		// clears ZF, matching the opt-in diagnostic oracle at the same position.
		assertTrue(result.detail(), result.steps().size() > 0x40);
		assertTrue(result.counterInputs()
				.contains(new TtdRecordedEntryCursor.CounterInput(
					0xe026b4, 0x14, 7, 0x7ffb97cf5fa0L)));
		assertEquals(0x7ffb97bf8862L, result.steps().get(7).pc());
		assertEquals(0x7ffb97bf8869L, result.steps().get(8).pc());
		// Both completed CMPXCHG instructions emit one LOCK and one UNLOCK userop.
		assertEquals(List.of(0x3f, 0x5c), result.lockElisions());
		assertEquals(4, result.lockMarkerCount());
		assertEquals(0x7ffb97c1e321L, result.steps().get(0x3f).pc());
		assertArrayEquals(new byte[] { (byte) 0xf0, 0x0f, (byte) 0xb1, 0x0d,
			(byte) 0xa3, 0x6d, 0x0d, 0 }, result.steps().get(0x3f).instructionBytes());
		var afterLock = result.steps().get(0x40);
		assertEquals(0x7ffb97c1e329L, afterLock.pc());
		assertEquals(Long.valueOf(2), afterLock.registers().get("RAX"));
		assertEquals(0L, afterLock.registers().get("RFLAGS") & 0x40); // ZF clear; 0 != 2.
		assertEquals(0x7ffb97c1e3a6L, result.steps().get(0x43).pc());
		assertEquals(Long.valueOf(0x202), result.steps().get(0x43).registers().get("RFLAGS"));
		assertEquals(0x7ffb97c1e3bbL, result.steps().get(0x44).pc());
		assertEquals(0x7ffb97c1e3c4L, result.steps().get(0x45).pc());
		assertEquals(Long.valueOf(0x66d85c6000L), result.steps().get(0x45).registers().get("RAX"));
		// At 0x7ffb97cf5198 the recorded word 2 differs from EAX=0, so ESI=1 is not stored.
		var secondLock = result.steps().get(0x5c);
		assertEquals(0x7ffb97bf8905L, secondLock.pc());
		assertEquals(Long.valueOf(0), secondLock.registers().get("RAX"));
		assertEquals(Long.valueOf(1), secondLock.registers().get("RSI"));
		assertArrayEquals(new byte[] { (byte) 0xf0, 0x0f, (byte) 0xb1, 0x35,
			(byte) 0x8b, (byte) 0xc8, 0x0f, 0 }, secondLock.instructionBytes());
		var afterSecondLock = result.steps().get(0x5d);
		assertEquals(0x7ffb97bf890dL, afterSecondLock.pc());
		assertEquals(Long.valueOf(2), afterSecondLock.registers().get("RAX"));
		assertEquals(0L, afterSecondLock.registers().get("RFLAGS") & 0x40);
		for (long[] expected : new long[][] {
			{ 0x7d, 0x7ffb97bf609dL, 0x7ffb97b80000L, 0x246 },
			{ 0x7e, 0x7ffb97bf60a4L, 0x7ffb97b80000L, 0x246 },
			{ 0x7f, 0x7ffb97bf60a6L, 0x7ffb97b80000L, 0x246 }
		}) {
			var step = result.steps().get((int) expected[0]);
			assertEquals(expected[1], step.pc());
			assertEquals(Long.valueOf(expected[2]), step.registers().get("RDX"));
			assertEquals(Long.valueOf(expected[3]), step.registers().get("RFLAGS"));
		}
		// This direct test deliberately uses 128 steps.
		assertEquals(0x7ffb97bf60adL, result.nextPc());
		// Independent WinDbg checkpoints, including restored stack data and condition flags.
		for (long[] expected : new long[][] {
			{ 8, 0x7ffb97bf8869L, 0, 0x66d86ff470L, 0x66d86ff470L, 0, 0, 0x66d86ff3f0L, 0x202 },
			{ 0xc, 0x7ffb97bf88a4L, 0, 0x7ffb97b80000L, 0x66d86ff470L, 0, 0x66d86ff470L,
				0x66d86ff3f0L, 0x202 },
			{ 0x14, 0x7ffb97bb3200L, 0, 0x7ffb97b80000L, 0x2a, 0, 0x66d86ff400L, 0x66d86ff3b8L,
				0x246 },
			{ 0x20, 0x7ffb97bb3203L, 1, 2, 0x27, 0, 0x66d86ff400L, 0x66d86ff3b8L, 0x287 },
			{ 0x30, 0x7ffb97bf88b6L, 0, 0x7ffb97b80000L, 0x66d86ff470L, 0, 0x66d86ff470L,
				0x66d86ff3f0L, 0x202 },
			{ 0x3e, 0x7ffb97c1e31fL, 0xdd6d564ab62L, 0x66d86ff470L, 1, 0x66d86ff470L,
				0x7ffb97b80000L, 0x66d86ff1a0L, 0x202 }
		}) {
			var step = result.steps().get((int) expected[0]);
			assertEquals(expected[1], step.pc());
			for (var value : Map.of("RAX", expected[2], "RBX", expected[3], "RCX", expected[4],
				"RSI", expected[5], "RDI", expected[6], "RSP", expected[7], "RFLAGS", expected[8],
				"RDX", 0x7ffb97b80000L).entrySet()) {
				assertEquals("minor " + expected[0] + " " + value.getKey(),
					value.getValue(), step.registers().get(value.getKey()));
			}
		}
	}

	@Test
	public void testFixtureLongCounterTimedPrefix() throws Exception {
		File run = fixture();
		var language = DefaultLanguageService.getLanguageService()
				.getLanguage(new LanguageID("x86:LE:64:default"));
		var context = TtdThreadContextReader.read(run, TaskMonitor.DUMMY)
				.stream()
				.filter(c -> c.streamId() == 2)
				.findFirst()
				.orElseThrow();
		var result = TtdRecordedEntryCursor.replayCounterTimed(run, context, language, 4096,
			TaskMonitor.DUMMY);
		assertTrue(result.detail(), result.steps().size() > 0x80);
	}

	@Test
	public void testFutureDataIsNotUsedEarly() throws Exception {
		File run = new File(temp.newFolder(), "delayed.run");
		Files.copy(fixture().toPath(), run.toPath());
		try (var file = new java.io.RandomAccessFile(run, "rw")) {
			file.seek(0xe026b4 + 2); // Move SecurityCookieInitialized input from minor 7 to 8.
			file.write(new byte[] { 2, 0 });
		}
		var result = replay(run);
		assertEquals(7, result.steps().size());
		assertEquals(TtdRecordedEntryCursor.StopReason.MISSING_INPUT, result.reason());
		assertEquals(Long.valueOf(0x7ffb97cf5fa1L), result.missingAddress());
		assertFalse(
			result.counterInputs().stream().anyMatch(input -> input.fileOffset() == 0xe026b4));
	}

	@Test
	public void testFutureCodeIsNotExecutedEarly() throws Exception {
		File run = new File(temp.newFolder(), "delayed-code.run");
		Files.copy(fixture().toPath(), run.toPath());
		try (var file = new java.io.RandomAccessFile(run, "rw")) {
			file.seek(0xe02630 + 2); // Callee code arrives at minor 5 instead of 4.
			file.write(new byte[] { 2, 0 });
		}
		var result = replay(run);
		assertEquals(4, result.steps().size());
		assertEquals(0x7ffb97bf8858L, result.nextPc());
		assertFalse(
			result.counterInputs().stream().anyMatch(input -> input.fileOffset() == 0xe02630));
	}

	@Test
	public void testCacheCannotOverwriteAnEmulatedStore() throws Exception {
		File run = new File(temp.newFolder(), "conflict.run");
		Files.copy(fixture().toPath(), run.toPath());
		try (var file = new java.io.RandomAccessFile(run, "rw")) {
			// Redirect the zero cache line to the stack slot just written by the B:3 call.
			file.seek(0xe0265c + 4);
			file.writeLong(Long.reverseBytes(0x66d86ff418L));
		}
		var result = replay(run);
		assertEquals(4, result.steps().size());
		assertEquals(TtdRecordedEntryCursor.StopReason.INPUT_CONFLICT, result.reason());
		assertEquals(Long.valueOf(0xe0265c), result.stopPacketOffset());
		assertEquals(Long.valueOf(0x66d86ff418L), result.missingAddress());
	}

	@Test
	public void testUnsupportedLanguageRejectedBeforeReadingInputs() throws Exception {
		Language language = DefaultLanguageService.getLanguageService()
				.getLanguage(new LanguageID("x86:LE:32:default"));
		File missing = new File(temp.getRoot(), "does-not-exist.run");
		// Null entry and absent file ensure that any input access would fail differently.
		IllegalArgumentException timed = assertThrows(IllegalArgumentException.class,
			() -> TtdRecordedEntryCursor.replayCounterTimed(missing, null, language, 1,
				TaskMonitor.DUMMY));
		assertTrue(timed.getMessage().contains("x86:LE:64:default"));
		assertThrows(IllegalArgumentException.class,
			() -> TtdRecordedEntryCursor.replaySequence(missing, null, language, 1, Set.of(),
				TaskMonitor.DUMMY));
		assertThrows(IllegalArgumentException.class,
			() -> TtdRecordedInstruction.decode(language, 0, List.of()));
	}

	@Test
	public void testDefinedRdtscIsRefusedWithoutRecordedAllowance() throws Exception {
		Language language = DefaultLanguageService.getLanguageService()
				.getLanguage(new LanguageID("x86:LE:64:default"));
		// Exercise the real class-path-discovered library, not just the missing-op callback.
		assertTrue(
			new PcodeEmulator(language).getUseropLibrary().getUserops().containsKey("rdtsc"));
		TtdRecordedEntryCursor.Result result = replay(withEntryCode(new byte[] { 0x0f, 0x31 }));
		assertEquals(TtdRecordedEntryCursor.StopReason.UNSUPPORTED_USEROP, result.reason());
		assertTrue(result.detail(), result.detail().contains("rdtsc"));
		assertTrue(result.steps().isEmpty());
		assertEquals(0, result.lockMarkerCount());
	}

	@Test
	public void testImplicitLockXchgCountsExecutedMarkersWithoutPrefix() throws Exception {
		// XCHG [RSP],RAX has implicit bus locking, but no F0 prefix. Loop after it.
		TtdRecordedEntryCursor.Result result = replay(withEntryCode(
			new byte[] { 0x48, (byte) 0x87, 0x04, 0x24, (byte) 0xeb, (byte) 0xfe }), 2);
		assertEquals(result.detail(), 2, result.steps().size());
		assertEquals(List.of(0), result.lockElisions());
		assertEquals(2, result.lockMarkerCount());
		assertArrayEquals(new byte[] { 0x48, (byte) 0x87, 0x04, 0x24 },
			result.steps().getFirst().instructionBytes());
	}

	@Test
	public void testFailedLockedInstructionDoesNotPublishElision() throws Exception {
		// LOCK ADD qword ptr [0x1000],1 executes LOCK, then reads unrecorded memory.
		TtdRecordedEntryCursor.Result result = replay(withEntryCode(new byte[] {
			(byte) 0xf0, 0x48, (byte) 0x83, 0x04, 0x25, 0, 0x10, 0, 0, 1 }));
		assertEquals(TtdRecordedEntryCursor.StopReason.MISSING_INPUT, result.reason());
		assertEquals(Long.valueOf(0x1000), result.missingAddress());
		assertTrue(result.steps().isEmpty());
		assertTrue(result.lockElisions().isEmpty());
		assertEquals(0, result.lockMarkerCount());
	}
}

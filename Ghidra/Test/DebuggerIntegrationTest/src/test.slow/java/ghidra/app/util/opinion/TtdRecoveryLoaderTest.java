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
import java.nio.file.*;
import java.util.ArrayList;
import java.util.List;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import generic.Unique;
import ghidra.app.util.Option;
import ghidra.app.util.bin.FileByteProvider;
import ghidra.app.util.importer.MessageLog;
import ghidra.test.AbstractGhidraHeadlessIntegrationTest;
import ghidra.trace.model.Trace;
import ghidra.trace.model.memory.TraceMemoryState;
import ghidra.trace.model.target.path.KeyPath;
import ghidra.util.task.TaskMonitor;

/**
 * Checks published recovery state, fail-closed gaps, input validation, and recorded-only imports.
 */
public class TtdRecoveryLoaderTest extends AbstractGhidraHeadlessIntegrationTest {
	@Rule
	public final TemporaryFolder temp = new TemporaryFolder();

	private static List<Option> diagnosticOptions() {
		return List.of(Option.newBoolean(TtdTraceLoader.EMULATE_ENTRY_OPTION).value(true).build(),
			Option.newInteger(TtdTraceLoader.MAJOR_LIMIT_OPTION).value(64).build());
	}

	@Test
	public void testRecordedOnlyOptionLoadsCounterResultsWithoutEmulation()
			throws Exception {
		String path = TtdTestResources.get("expCreateThreadExit01.run").getAbsolutePath();
		try (FileByteProvider provider =
			new FileByteProvider(new File(path), null, AccessMode.READ)) {
			var loader = new TtdTraceLoader();
			var spec = Unique.assertOne(loader.findSupportedLoadSpecs(provider));
			var options = loader.getDefaultOptions(provider, spec, null, false, false);
			assertEquals(false, options.getFirst().getValue());
			options.get(0).setValue(false);
			assertNull(loader.validateOptions(provider, spec, options, null));
			assertNotNull(loader.validateOptions(provider, spec,
				List.of(Option.newInteger(TtdTraceLoader.MAJOR_LIMIT_OPTION).value(-1).build()),
				null));
			assertNotNull(loader.validateOptions(provider, spec,
				List.of(Option.newBoolean("unknown").value(true).build()), null));
			var settings = new Loader.ImporterSettings(provider, "recorded-only", null, "/", false,
				spec,
				List.of(Option.newBoolean(TtdTraceLoader.EMULATE_ENTRY_OPTION).value(false).build(),
					Option.newInteger(TtdTraceLoader.MAJOR_LIMIT_OPTION).value(0).build()),
				this,
				new MessageLog(), TaskMonitor.DUMMY);
			try (var results = loader.load(settings)) {
				Trace trace = (Trace) results.getPrimary().domainObject;
				assertEquals(false, trace.getObjectManager()
						.getRootObject()
						.getValue(0, "EmulatorUsed")
						.getValue());
				var schedule = trace.getObjectManager()
						.getObjectByCanonicalPath(KeyPath.parse("Replay"));
				assertEquals(0, schedule.getValue(0, "MajorLimit").getValue());
				assertEquals(300, schedule.getValue(0, "IndexedMajors").getValue());
				assertEquals(false, schedule.getValue(0, "Truncated").getValue());
				assertNull(trace.getObjectManager()
						.getObjectByCanonicalPath(
							KeyPath.parse("Replay.EntryRuns[stream-2-b]")));
				assertNull(trace.getTimeManager().getSnapshot(0xb0001L, false));
				var update = trace.getObjectManager()
						.getObjectByCanonicalPath(
							KeyPath.parse("Replay.CounterUpdates[stream-2-30-ee0]"));
				assertEquals(true, update.getValue(0, "StateInstalled").getValue());
				var thread = trace.getThreadManager()
						.getThreadsByPath("Threads[stream-2]")
						.iterator()
						.next();
				long snap = TtdTraceLoader.snapshotKey(0x30, 0xee0);
				var frame =
					trace.getStackManager().getStack(thread, snap, false).getFrame(snap, 0, false);
				assertEquals(0x945fe900L,
					trace.getMemoryManager()
							.getMemoryRegisterSpace(frame, false)
							.getViewValue(snap, trace.getBaseLanguage().getRegister("RDX"))
							.getUnsignedValue()
							.longValue());
				var instructions = trace.getObjectManager()
						.getAllObjects()
						.filter(object -> object.getCanonicalPath()
								.toString()
								.startsWith("Replay.Instructions["))
						.toList();
				assertFalse("Recorded-only import must expose instruction anchors",
					instructions.isEmpty());
				for (var instruction : instructions) {
					long instructionSnap = (Long) instruction.getValue(0, "Snapshot").getValue();
					Object minor = instruction.getValue(0, "Minor").getValue();
					assertTrue("Instruction Minor must match its LONG schema",
						minor instanceof Long);
					assertEquals(Long.valueOf(instructionSnap & 0xffff), minor);
				}
			}
		}
	}

	@Test
	public void testOnlyRunRequiredAndGuessStopsAtMissingInput() throws Exception {
		String path = TtdTestResources.get("expCreateThreadExit01.run").getAbsolutePath();
		File run = new File(temp.newFolder("run-only"), "isolated.run");
		Files.copy(Path.of(path), run.toPath());
		assertFalse(new File(run.getParentFile(), "isolated.idx").exists());
		try (FileByteProvider provider = new FileByteProvider(run, null, AccessMode.READ)) {
			var loader = new TtdTraceLoader();
			assertEquals("WinDbg TTD Recording", loader.getName());
			LoadSpec spec = Unique.assertOne(loader.findSupportedLoadSpecs(provider));
			var settings = new Loader.ImporterSettings(provider, "fixture-test-schedule", null,
				"/", false, spec, diagnosticOptions(), this, new MessageLog(), TaskMonitor.DUMMY);
			try (LoadResults<?> results = loader.load(settings)) {
				Trace trace = (Trace) results.getPrimary().domainObject;
				var objects = trace.getObjectManager();
				var root = objects.getRootObject();
				assertEquals(run.getAbsolutePath(), root.getValue(0, "RunFile").getValue());
				assertEquals(false, root.getValue(0, "IndexAvailable").getValue());
				assertEquals(0, root.getValue(0, "IndexVersion").getValue());
				assertEquals(3592L,
					objects.getObjectByCanonicalPath(KeyPath.parse("RecordedCaptures"))
							.getValue(0, "Count")
							.getValue());
				assertEquals("EXPERIMENTAL_RUN_ONLY_SCHEDULE_GUESS",
					root.getValue(0, "ReplayMode").getValue());
				assertEquals(true, root.getValue(0, "EmulatorUsed").getValue());
				var schedule = objects.getObjectByCanonicalPath(KeyPath.parse("Replay"));
				assertEquals(64, schedule.getValue(0, "MajorLimit").getValue());
				assertEquals(true, schedule.getValue(0, "Truncated").getValue());
				var major = objects.getObjectByCanonicalPath(
					KeyPath.parse("Replay.Majors[30]"));
				assertNotNull(major);
				assertEquals(0x30L, major.getValue(0, "Major").getValue());
				assertEquals(2, major.getValue(0, "OwnerStreamGuess").getValue());
				assertEquals(false, major.getValue(0, "OwnerKnown").getValue());
				assertEquals(false, major.getValue(0, "MinorCountKnown").getValue());
				assertEquals(true, major.getValue(0, "MinorZeroAssumed").getValue());
				assertArrayEquals(new long[] { 0xe23620L },
					(long[]) major.getValue(0, "MarkerOffsets").getValue());
				assertEquals("UNRESOLVED_NO_ADJACENT_REGISTER_PACKET",
					major.getValue(0, "StateStatus").getValue());
				var main = trace.getThreadManager()
						.getThreadsByPath("Threads[stream-2]")
						.iterator()
						.next();
				long snap2f = TtdTraceLoader.snapshotKey(0x2f, 0);
				long snap30 = TtdTraceLoader.snapshotKey(0x30, 0);
				// The open gap after unsupported 11:71 has no recorded RIP re-anchor by 30.
				assertNull(trace.getTimeManager().getSnapshot(snap2f, false));
				assertNull(trace.getTimeManager().getSnapshot(snap30, false));
				var delta = objects.getObjectByCanonicalPath(
					KeyPath.parse("Replay.Majors[2f]"));
				assertEquals("SPECULATIVE_PARTIAL_REGISTER_DELTA",
					delta.getValue(0, "StateStatus").getValue());
				assertEquals(0xe20d88L, delta.getValue(0, "RegisterPacketOffset").getValue());
				assertEquals("ADJACENT_0x23_APPLIED_BEFORE_FOLLOWING_MAJOR",
					delta.getValue(0, "BoundaryRule").getValue());
				assertEquals(true, delta.getValue(0, "TimelineSuppressed").getValue());
				var rax = trace.getBaseLanguage().getRegister("RAX");
				var rip = trace.getBaseLanguage().getRegister("RIP");
				assertEquals(true, major.getValue(0, "CounterComplete").getValue());
				assertEquals(0x2711L, major.getValue(0, "CounterProgress").getValue());
				assertEquals(Long.valueOf(0x31), major.getValue(0, "CounterNextMajor").getValue());
				var counted = objects.getObjectByCanonicalPath(
					KeyPath.parse("Replay.CounterUpdates[stream-2-30-ee0]"));
				assertNotNull(counted);
				assertEquals(false, counted.getValue(0, "StateInstalled").getValue());
				assertEquals(true, counted.getValue(0, "TimelineSuppressed").getValue());
				assertEquals("RECORDED_VALUES_COUNTER_DERIVED_TIME",
					counted.getValue(0, "StateProvenance").getValue());
				assertArrayEquals(new long[] { 0xe241ec },
					(long[]) counted.getValue(0, "PacketOffsets").getValue());
				long countedSnap = TtdTraceLoader.snapshotKey(0x30, 0xee0);
				assertNull(counted.getValue(0, "Snapshot"));
				assertNull(trace.getTimeManager().getSnapshot(countedSnap, false));
				var rdx = trace.getBaseLanguage().getRegister("RDX");
				assertNull(
					trace.getTimeManager().getSnapshot(TtdTraceLoader.snapshotKey(0x2e, 1), false));
				var entry = objects.getObjectByCanonicalPath(
					KeyPath.parse("Replay.EntryRuns[stream-2-b]"));
				int stepCount = (Integer) entry.getValue(0, "StepCount").getValue();
				assertEquals(0x9f7, stepCount);
				assertEquals("MAJOR_COMPLETE", entry.getValue(0, "StopReason").getValue());
				assertEquals(0, entry.getValue(0, "EmulationFailureCount").getValue());
				long[] lockElided = (long[]) entry.getValue(0, "LockElideMinors").getValue();
				assertTrue("Completed locked instructions must be annotated",
					lockElided.length > 0);
				assertEquals(0x3f, lockElided[0]);
				int lockMarkers = (Integer) entry.getValue(0, "LockMarkerCount").getValue();
				assertTrue("The first completed LOCK/UNLOCK pair must be counted",
					lockMarkers >= 2);
				assertTrue("Count actual marker operations, not just locked instructions",
					lockMarkers >= lockElided.length);
				for (long minor : lockElided) {
					assertTrue("Only completed instructions have lock annotations",
						minor >= 0 && minor < stepCount);
				}
				assertNull(objects.getObjectByCanonicalPath(
					KeyPath.parse("Replay.EmulationFailures[stream-2-b-3f]")));
				// Recorded opcode bytes now populate Dynamic Listing at emulated PCs while
				// instruction state is still connected to the counted code-cache packet.
				for (long[] anchor : new long[][] {
					{ 8, 0x7ffb97bf8869L }, { 0xc, 0x7ffb97bf88a4L },
					{ 0x14, 0x7ffb97bb3200L }, { 0x20, 0x7ffb97bb3203L }
				}) {
					long snap = TtdTraceLoader.snapshotKey(0xb, (int) anchor[0]);
					assertEquals(TraceMemoryState.KNOWN, trace.getMemoryManager()
							.getState(snap,
								trace.getBaseAddressFactory()
										.getDefaultAddressSpace()
										.getAddress(anchor[1])));
				}
				var failure = objects.getObjectByCanonicalPath(
					KeyPath.parse("Replay.EmulationFailures[stream-2-b-" +
						Integer.toHexString(stepCount) + "]"));
				assertNull(failure);
				long start = TtdTraceLoader.snapshotKey(0xb, stepCount);
				long resume = TtdTraceLoader.snapshotKey(0xc, 0);
				assertTrue(
					trace.getTimeManager().getSnapshots(start, true, resume, false).isEmpty());
				var gap = objects.getObjectByCanonicalPath(
					KeyPath.parse("Replay.EmulationGaps[stream-2-b-" +
						Integer.toHexString(stepCount) + "]"));
				assertNull(gap);
				// Adjacent majors are continuous; only the unsupported terminal interval stops.
				assertFalse(trace.getTimeManager()
						.getSnapshot(start - 1, false)
						.getDescription()
						.contains("EMULATION STOP"));
				assertFalse(trace.getTimeManager()
						.getSnapshot(resume, false)
						.getDescription()
						.contains("RESYNC"));
				assertNotNull(objects.getObjectByCanonicalPath(
					KeyPath.parse("Replay.EmulationGaps[stream-2-11-71]")));
				var resumeFrame = trace.getStackManager()
						.getStack(main, resume, false)
						.getFrame(resume, 0, false);
				assertEquals(0x7ffb97c20532L,
					trace.getMemoryManager()
							.getMemoryRegisterSpace(resumeFrame, false)
							.getViewValue(resume, rip)
							.getUnsignedValue()
							.longValue());
				long syscallResult = TtdTraceLoader.snapshotKey(0xd, 0);
				var syscallFrame = trace.getStackManager()
						.getStack(main, syscallResult, false)
						.getFrame(syscallResult, 0, false);
				var syscallRegisters =
					trace.getMemoryManager().getMemoryRegisterSpace(syscallFrame, false);
				assertEquals(0x7ffb97c20534L,
					syscallRegisters.getViewValue(syscallResult, rip)
							.getUnsignedValue()
							.longValue());
				assertEquals(0L,
					syscallRegisters.getViewValue(syscallResult, rax)
							.getUnsignedValue()
							.longValue());
				assertEquals(0x246L, syscallRegisters.getViewValue(syscallResult,
					trace.getBaseLanguage().getRegister("rflags")).getUnsignedValue().longValue());
				long eSnap = TtdTraceLoader.snapshotKey(0xe, 0);
				var eFrame =
					trace.getStackManager().getStack(main, eSnap, false).getFrame(eSnap, 0, false);
				var eRegisters = trace.getMemoryManager().getMemoryRegisterSpace(eFrame, false);
				assertEquals(TraceMemoryState.KNOWN, eRegisters.getState(eSnap, rax));
				assertNull(objects.getObjectByCanonicalPath(KeyPath.parse("Replay.Majors[d]"))
						.getValue(0, "TimelineSuppressed"));
				assertEquals("COUNTER_TIMED_CACHE_INPUTS",
					entry.getValue(0, "InputPolicy").getValue());
				long[] inputOffsets = (long[]) entry.getValue(0, "CounterInputOffsets").getValue();
				long[] inputMinors = (long[]) entry.getValue(0, "CounterInputMinors").getValue();
				int inputIndex = java.util.Arrays.binarySearch(inputOffsets, 0xe026b4L);
				assertTrue(inputIndex >= 0);
				assertEquals(7, inputMinors[inputIndex]);
				long[] stepPcs = (long[]) entry.getValue(0, "StepPCs").getValue();
				long[] stepSnapshots = (long[]) entry.getValue(0, "StepSnapshots").getValue();
				assertEquals(stepCount, stepPcs.length);
				assertEquals(stepCount, stepSnapshots.length);
				for (long minor : lockElided) {
					long lockSnap = TtdTraceLoader.snapshotKey(0xb, (int) minor);
					assertEquals(lockSnap, stepSnapshots[(int) minor]);
					var snapshot = trace.getTimeManager().getSnapshot(lockSnap, false);
					assertNotNull("Completed lock annotations identify published steps", snapshot);
					assertEquals(main, snapshot.getEventThread());
				}
				assertEquals(0x7ffb97bf8830L, stepPcs[0]);
				assertEquals(0xb0000L, stepSnapshots[0]);
				// Independent WinDbg B:0..B:4 values; not supplied as emulator inputs.
				long[] pcs = { 0x7ffb97bf8830L, 0x7ffb97bf8832L, 0x7ffb97bf8836L,
					0x7ffb97bf8839L, 0x7ffb97bf8858L };
				long[] stackPointers = { 0x66d86ff448L, 0x66d86ff440L, 0x66d86ff420L,
					0x66d86ff420L, 0x66d86ff418L };
				for (int i = 0; i < pcs.length; i++) {
					long snap = 0xb0000L + i;
					assertEquals(main,
						trace.getTimeManager().getSnapshot(snap, false).getEventThread());
					var minorFrame = trace.getStackManager()
							.getStack(main, snap, false)
							.getFrame(snap, 0, false);
					var state = trace.getMemoryManager().getMemoryRegisterSpace(minorFrame, false);
					for (var expected : java.util.Map.of("RIP", pcs[i], "RSP", stackPointers[i],
						"RBX", i < 3 ? 0L : 0x66d86ff470L, "rflags", 0x202L).entrySet()) {
						var reg = trace.getBaseLanguage().getRegister(expected.getKey());
						assertEquals(TraceMemoryState.KNOWN, state.getState(snap, reg));
						assertEquals(expected.getValue().longValue(),
							state.getViewValue(snap, reg).getUnsignedValue().longValue());
					}
				}
				assertNotNull(trace.getTimeManager().getSnapshot(0xb0008L, false));
				assertNotNull(trace.getTimeManager().getSnapshot(0xb003eL, false));
				assertNotNull(trace.getTimeManager().getSnapshot(0xb0045L, false));
				assertNotNull(trace.getTimeManager().getSnapshot(0xb0046L, false));
				long tebSnap = TtdTraceLoader.snapshotKey(0xb, 0x45);
				var tebFrame = trace.getStackManager()
						.getStack(main, tebSnap, false)
						.getFrame(tebSnap, 0, false);
				assertEquals(0x66d85c6000L, trace.getMemoryManager()
						.getMemoryRegisterSpace(tebFrame, false)
						.getViewValue(tebSnap, rax)
						.getUnsignedValue()
						.longValue());
				long lastSnap = TtdTraceLoader.snapshotKey(0xb, 0x7f);
				var lastFrame = trace.getStackManager()
						.getStack(main, lastSnap, false)
						.getFrame(lastSnap, 0, false);
				var lastRegisters =
					trace.getMemoryManager().getMemoryRegisterSpace(lastFrame, false);
				assertEquals(0x7ffb97bf60a6L,
					lastRegisters.getViewValue(lastSnap, rip).getUnsignedValue().longValue());
				assertEquals(0x7ffb97b80000L,
					lastRegisters.getViewValue(lastSnap, rdx).getUnsignedValue().longValue());
				assertEquals(0x246L, lastRegisters.getViewValue(lastSnap,
					trace.getBaseLanguage().getRegister("rflags")).getUnsignedValue().longValue());
				assertEquals(TraceMemoryState.KNOWN, trace.getMemoryManager()
						.getState(lastSnap,
							trace.getBaseAddressFactory()
									.getDefaultAddressSpace()
									.getAddress(0x7ffb97bf60a6L)));
				long nextSnap = TtdTraceLoader.snapshotKey(0xb, 0x80);
				assertNotNull("B:80 is exported beyond the former 128-step budget",
					trace.getTimeManager().getSnapshot(nextSnap, false));
				var nextFrame = trace.getStackManager()
						.getStack(main, nextSnap, false)
						.getFrame(nextSnap, 0, false);
				var nextRegisters =
					trace.getMemoryManager().getMemoryRegisterSpace(nextFrame, false);
				assertEquals(0x7ffb97bf60adL,
					nextRegisters.getViewValue(nextSnap, rip).getUnsignedValue().longValue());
				assertEquals(0x66d85c6290L,
					nextRegisters.getViewValue(nextSnap, rdx).getUnsignedValue().longValue());
				assertEquals("EMULATED_WITH_COUNTER_TIMED_CACHE_INPUTS",
					entry.getValue(0, "StateProvenance").getValue());
				for (long[] anchor : new long[][] {
					{ 8, 0x7ffb97bf8869L }, { 0xc, 0x7ffb97bf88a4L },
					{ 0x14, 0x7ffb97bb3200L }, { 0x20, 0x7ffb97bb3203L }
				}) {
					long snap = TtdTraceLoader.snapshotKey(0xb, (int) anchor[0]);
					assertEquals(TraceMemoryState.KNOWN, trace.getMemoryManager()
							.getState(snap,
								trace.getBaseAddressFactory()
										.getDefaultAddressSpace()
										.getAddress(anchor[1])));
				}
				assertEquals(0x7ffb97c1e329L, stepPcs[0x40]);
				var address = trace.getBaseAddressFactory()
						.getDefaultAddressSpace()
						.getAddress(0x174a98802f8L);
				assertNotEquals(TraceMemoryState.KNOWN,
					trace.getMemoryManager().getState(snap30, address));
			}
		}
	}

	@Test
	public void testRejectsNonRunInput() throws Exception {
		File invalid = temp.newFile("not-ttd.run");
		try (FileByteProvider provider = new FileByteProvider(invalid, null, AccessMode.READ)) {
			assertTrue(new TtdTraceLoader().findSupportedLoadSpecs(provider).isEmpty());
		}
	}

	@Test
	public void testEmulatedFlagsChangeAtMinorSnapshots() throws Exception {
		String path = TtdTestResources.get("expCreateThreadExit01.run").getAbsolutePath();
		File run = new File(temp.newFolder("flags"), "flags.run");
		Files.copy(Path.of(path), run.toPath());
		var context = TtdThreadContextReader.read(run, TaskMonitor.DUMMY)
				.stream()
				.filter(c -> c.streamId() == 2)
				.findFirst()
				.orElseThrow();
		var cache = TtdExecutionPacketReader.readEntryCache(run, 2, context.majorCandidate(),
			context.registers().get("RIP"), context.registers().get("RSP"), TaskMonitor.DUMMY);
		// Synthetic code in an otherwise real framed entry: xor eax,eax; add eax,1; nop; ud2.
		// Checks flag reconstruction from Sleigh's separate condition registers, not stale rflags.
		try (var file = new java.io.RandomAccessFile(run, "rw")) {
			file.seek(cache.code().fileOffset() + 12 + context.registers().get("RIP") -
				cache.code().address());
			file.write(new byte[] { 0x31, (byte) 0xc0, (byte) 0x83, (byte) 0xc0, 1,
				(byte) 0x90, 0x0f, 0x0b });
		}
		try (FileByteProvider provider = new FileByteProvider(run, null, AccessMode.READ)) {
			var loader = new TtdTraceLoader();
			var settings = new Loader.ImporterSettings(provider, "minor-flags", null, "/", false,
				Unique.assertOne(loader.findSupportedLoadSpecs(provider)), diagnosticOptions(),
				this,
				new MessageLog(), TaskMonitor.DUMMY);
			try (var results = loader.load(settings)) {
				Trace trace = (Trace) results.getPrimary().domainObject;
				var thread = trace.getThreadManager()
						.getThreadsByPath("Threads[stream-2]")
						.iterator()
						.next();
				for (int minor = 1; minor <= 2; minor++) {
					long snap = TtdTraceLoader.snapshotKey(0xb, minor);
					var frame = trace.getStackManager()
							.getStack(thread, snap, false)
							.getFrame(snap, 0, false);
					var state = trace.getMemoryManager().getMemoryRegisterSpace(frame, false);
					assertEquals(minor == 1 ? 0x246L : 0x202L,
						state.getViewValue(snap, trace.getBaseLanguage().getRegister("rflags"))
								.getUnsignedValue()
								.longValue());
					assertEquals(minor - 1L,
						state.getViewValue(snap, trace.getBaseLanguage().getRegister("RAX"))
								.getUnsignedValue()
								.longValue());
				}
			}
		}
	}

	@Test
	public void testSnapshotEncodingCannotOverlapOrOverflow() {
		assertEquals(0xb0003L, TtdTraceLoader.snapshotKey(0xb, 3));
		assertTrue(TtdTraceLoader.snapshotKey(0xb, 0xffff) < TtdTraceLoader.snapshotKey(0xc, 0));
		assertThrows(IllegalArgumentException.class, () -> TtdTraceLoader.snapshotKey(0, 0));
		assertThrows(IllegalArgumentException.class, () -> TtdTraceLoader.snapshotKey(1, 65536));
		assertThrows(IllegalArgumentException.class,
			() -> TtdTraceLoader.snapshotKey((Long.MAX_VALUE >>> 16) + 1, 0));
	}

	@Test
	public void testRegisterBoundaryAcrossPagesIgnoresPayloadAndRejectsBadSuffix()
			throws Exception {
		int pageSize = 1 << 16;
		byte[] bytes = new byte[4 * pageSize];
		ByteBuffer data = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
		data.put("TTDLog\0".getBytes(java.nio.charset.StandardCharsets.US_ASCII));
		data.put(0x14, (byte) 1);
		data.put(0x18, (byte) 16);
		for (int page = 1; page <= 3; page++) {
			int base = page * pageSize;
			data.putInt(base, 0x65676150);
			data.putInt(base + 4, page == 1 ? 1 : 2);
			data.putInt(base + 8, page == 3 ? 1 : 0);
			data.putInt(base + 12, page);
			data.putInt(base + 16, page == 2 ? 3 : page);
		}
		int base = 2 * pageSize;
		data.putInt(base + 20, 4);
		data.putInt(base + 24, 8 + 24 + 20 + 44 + 8);
		data.putInt(base + 0x1c, 0x0204);
		data.putLong(base + 0x20, 1);
		data.putInt(base + 0x34, 0x0104);
		data.putLong(base + 0x38, 2);
		data.putInt(base + 0x48, 0x14);
		// A plausible 0x23 / marker pair INSIDE a cache payload must not be reported.
		data.putInt(base + 0x54, 0x00010023);
		data.put(base + 0x58, (byte) 1);
		data.put(base + 0x5a, (byte) 6);
		data.putInt(base + 0x5c, 0x0104);
		data.putLong(base + 0x60, 99);
		data.putInt(base + 0x74, 0x00010023);
		data.put(base + 0x78, (byte) 1);
		data.put(base + 0x7a, (byte) 6);
		int last = 3 * pageSize;
		data.putInt(last + 20, 1);
		data.putInt(last + 24, 28);
		data.putInt(last + 0x1c, 0x0104);
		data.putLong(last + 0x20, 3);
		File run = temp.newFile("cross-page.run");
		Files.write(run.toPath(), bytes);
		var packets = new ArrayList<TtdExecutionPacketReader.RegisterPacket>();
		TtdExecutionPacketReader.forEachRegisterBoundary(run, (marker, packet) -> {
			assertEquals(3, marker.major());
			assertEquals(last + 0x1c, marker.fileOffset());
			packets.add(packet);
		}, TaskMonitor.DUMMY);
		assertEquals(1, packets.size());
		assertEquals(base + 0x74, packets.get(0).fileOffset());
		assertEquals(2, packets.get(0).precedingMajor());
		assertEquals(3, packets.get(0).immediatelyFollowingMajor());
		assertEquals(Long.valueOf(0),
			TtdThreadContextReader.decodePartial(packets.get(0).data()).get("RAX"));
		var intervals = new ArrayList<TtdExecutionPacketReader.MajorInterval>();
		TtdExecutionPacketReader.forEachMajorInterval(run, java.util.Set.of((long) base + 0x34),
			intervals::add, TaskMonitor.DUMMY);
		assertEquals(1, intervals.size());
		assertEquals(Long.valueOf(last + 0x1c), intervals.get(0).nextMarkerOffset());
		assertEquals(0x23, intervals.get(0).packets().getLast().type());
		data.putInt(last + 20, 2);
		data.putInt(last + 24, 32);
		data.putInt(last + 0x30, 0x7f);
		Files.write(run.toPath(), bytes);
		assertThrows(IOException.class, () -> TtdExecutionPacketReader.forEachRegisterBoundary(
			run, (marker, packet) -> {
			}, TaskMonitor.DUMMY));
		assertThrows(IOException.class, () -> TtdExecutionPacketReader.forEachMajorInterval(
			run, java.util.Set.of((long) base + 0x34), interval -> {
			}, TaskMonitor.DUMMY));
	}

}

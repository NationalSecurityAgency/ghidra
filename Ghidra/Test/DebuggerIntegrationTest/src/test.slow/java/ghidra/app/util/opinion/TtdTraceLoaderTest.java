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
import java.nio.file.*;
import java.util.Arrays;
import java.util.List;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import db.DBHandle;
import generic.Unique;
import ghidra.app.util.Option;
import ghidra.app.util.bin.FileByteProvider;
import ghidra.app.util.importer.MessageLog;
import ghidra.framework.data.OpenMode;
import ghidra.test.AbstractGhidraHeadlessIntegrationTest;
import ghidra.trace.database.DBTrace;
import ghidra.trace.database.target.DBTraceObjectManager;
import ghidra.trace.model.Lifespan;
import ghidra.trace.model.Trace;
import ghidra.trace.model.memory.TraceMemoryState;
import ghidra.trace.model.target.TraceObject;
import ghidra.trace.model.target.path.KeyPath;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import ghidra.util.task.TaskMonitorAdapter;

/** Verifies standalone recording imports, structural metadata, and catalogue evidence. */
public class TtdTraceLoaderTest extends AbstractGhidraHeadlessIntegrationTest {
	@Rule
	public final TemporaryFolder temp = new TemporaryFolder();

	@Test
	public void testUntimedProcessCaptureDoesNotLeakIntoThreadEntry()
			throws Exception {
		String path = TtdTestResources.get("expCreateThreadExit01.run").getAbsolutePath();
		File run = new File(path);
		var capture = TtdProcessPacketReader.readMemoryPacketAt(run, 0x24837c,
			TaskMonitor.DUMMY);
		assertNotNull(capture);
		assertEquals(0x174a9880000L, capture.address());
		assertEquals(2, capture.bytes()[0x2f8]);
		try (TtdPageFileReader pages = new TtdPageFileReader(run)) {
			long[] framed = { 0 };
			pages.forEachFramedMemoryCapture(packet -> {
				if (packet.fileOffset() == capture.fileOffset()) {
					framed[0]++;
				}
			});
			assertEquals("Previously seeded as metadata-snapshot memory", 1, framed[0]);
		}
		try (FileByteProvider provider = new FileByteProvider(run, null, AccessMode.READ)) {
			var loader = new TtdTraceLoader();
			LoadSpec spec = Unique.assertOne(loader.findSupportedLoadSpecs(provider));
			Loader.ImporterSettings settings = new Loader.ImporterSettings(provider,
				"thread-fixture", null, "/", false, spec,
				List.of(Option.newInteger(TtdTraceLoader.MAJOR_LIMIT_OPTION).value(7).build()),
				this,
				new MessageLog(), TaskMonitor.DUMMY);
			try (LoadResults<?> results = loader.load(settings)) {
				Trace trace = (Trace) results.getPrimary().domainObject;
				TraceObject catalogue = trace.getObjectManager()
						.getObjectByCanonicalPath(
							KeyPath.parse("RecordedCaptures"));
				assertEquals(true, catalogue.getValue(0, "WalkComplete").getValue());
				assertEquals(3592L, catalogue.getValue(0, "Count").getValue());
				assertTrue((long) catalogue.getValue(0, "PreviewCount").getValue() < 30);
				assertEquals(64, catalogue.getValue(0, "PreviewLimit").getValue());
				assertEquals(run.getAbsolutePath(), catalogue.getValue(0, "SourceFile").getValue());
				TraceObject indexedPage = trace.getObjectManager()
						.getObjectByCanonicalPath(
							KeyPath.parse("RecordedCaptures.Pages[2]"));
				long[] offsets = (long[]) indexedPage.getValue(0, "PacketOffsets").getValue();
				long[] addresses = (long[]) indexedPage.getValue(0, "GuestAddresses").getValue();
				int[] lengths = (int[]) indexedPage.getValue(0, "Lengths").getValue();
				assertEquals(offsets.length, addresses.length);
				assertEquals(offsets.length, lengths.length);
				int selected = Arrays.binarySearch(offsets, 0x24837cL);
				assertTrue(selected >= 0);
				assertEquals(0x174a9880000L, addresses[selected]);
				assertEquals(4096, lengths[selected]);
				TraceObject full = trace.getObjectManager()
						.getObjectByCanonicalPath(
							KeyPath.parse("RecordedCaptures.Previews[20001c]"));
				assertEquals(0x20001cL, full.getValue(0, "PacketOffset").getValue());
				assertEquals(4096, full.getValue(0, "Length").getValue());
				assertEquals(64, ((byte[]) full.getValue(0, "Preview").getValue()).length);
				assertEquals(false, full.getValue(0, "FullBytesInPreview").getValue());
				assertEquals(false, full.getValue(0, "ReplayTimeKnown").getValue());
				TraceObject shortCapture = trace.getObjectManager()
						.getObjectByCanonicalPath(
							KeyPath.parse("RecordedCaptures.Previews[1019e0]"));
				assertEquals(true, shortCapture.getValue(0, "FullBytesInPreview").getValue());
				byte[] preview = (byte[]) shortCapture.getValue(0, "Preview").getValue();
				assertEquals(64, preview.length);
				assertEquals('M', preview[0]);
				assertEquals('Z', preview[1]);
				assertTrue(trace.getTimeManager()
						.getSnapshot(0, false)
						.getDescription()
						.startsWith("CATALOGUE:"));
				assertTrue(trace.getTimeManager().getSnapshotCount() > 4);
				assertNull(trace.getObjectManager()
						.getObjectByCanonicalPath(KeyPath.parse("InferredSteps")));
				assertNull(trace.getObjectManager()
						.getObjectByCanonicalPath(KeyPath.parse("EntryCursors")));
				assertEquals("EXPERIMENTAL_RUN_ONLY_SCHEDULE_GUESS", trace.getObjectManager()
						.getRootObject()
						.getValue(0, "ReplayMode")
						.getValue());
				assertEquals(false, trace.getObjectManager()
						.getRootObject()
						.getValue(0, "EmulatorUsed")
						.getValue());
				for (int streamId : new int[] { 2, 3 }) {
					TraceObject recorded = trace.getObjectManager()
							.getObjectByCanonicalPath(
								KeyPath.parse("Threads[stream-" + streamId + "].RecordedContext"));
					assertNotNull(recorded);
					assertEquals(0x7ffb97bf8830L, recorded.getValue(0, "RIP").getValue());
					assertEquals(streamId == 2 ? 0x66d86ff448L : 0x66d87ff8d8L,
						recorded.getValue(0, "RSP").getValue());
				}
				var address = trace.getBaseAddressFactory()
						.getDefaultAddressSpace()
						.getAddress(0x174a98802f8L);
				assertNotEquals(TraceMemoryState.KNOWN,
					trace.getMemoryManager().getState(0, address));
				assertNotEquals(TraceMemoryState.KNOWN,
					trace.getMemoryManager().getState(1, address));
				var worker = trace.getThreadManager()
						.getThreadsByPath("Threads[stream-3]")
						.iterator()
						.next();
				long contextSnap =
					(long) worker.getObject().getValue(0, "ContextSnap").getValue();
				assertNotEquals(TraceMemoryState.KNOWN,
					trace.getMemoryManager().getState(contextSnap, address));
				assertTrue(((String) trace.getObjectManager()
						.getRootObject()
						.getValue(0, "MemoryTimeline")
						.getValue())
								.contains("Other memory"));
			}
		}
	}

	@Test
	public void testDetectsEitherMemberOfMatchingPair() throws Exception {
		Path dir = temp.newFolder("paired").toPath();
		byte[] id = new byte[16];
		for (int i = 0; i < id.length; i++) {
			id[i] = (byte) (i + 1);
		}
		Files.write(dir.resolve("paired.run"), makeRunFile(id));
		Files.write(dir.resolve("paired.idx"), makeIndexFile(id));

		TtdTraceLoader loader = new TtdTraceLoader();
		for (String suffix : new String[] { ".run", ".idx" }) {
			try (FileByteProvider provider = new FileByteProvider(
				dir.resolve("paired" + suffix).toFile(), null, AccessMode.READ)) {
				Unique.assertOne(loader.findSupportedLoadSpecs(provider));
				assertEquals("paired", loader.getPreferredFileName(provider));
			}
		}
	}

	@Test
	public void testImportsOnlyStreamMetadata() throws Exception {
		Path dir = temp.newFolder("metadata").toPath();
		File run = dir.resolve("trace.run").toFile();
		File index = dir.resolve("trace.idx").toFile();
		Files.write(run.toPath(), makeRunFile(new byte[16]));
		Files.write(index.toPath(), makeIndexFile(new byte[16]));
		Trace trace = TtdTraceMetadata.importStreamInformation(run, index, "trace", this,
			TaskMonitor.DUMMY);
		try {
			TraceObject root = trace.getObjectManager().getRootObject();
			assertEquals(65536L, root.getValue(0, "PageSize").getValue());
			assertEquals(12, root.getValue(0, "IndexVersion").getValue());
			assertEquals(false, root.getValue(0, "HasSerializedSchedule").getValue());
			assertEquals("RECORDED_EVIDENCE_ONLY", root.getValue(0, "ReplayMode").getValue());
			assertEquals(false, root.getValue(0, "EmulatorUsed").getValue());
			TraceObject stream = trace.getObjectManager()
					.getObjectByCanonicalPath(KeyPath.parse("Streams[1]"));
			assertEquals(1L, stream.getValue(0, "PageCount").getValue());
			assertEquals(0L, stream.getValue(0, "PacketCount").getValue());
			TraceObject page = trace.getObjectManager()
					.getObjectByCanonicalPath(KeyPath.parse("Streams[1].Pages[0]"));
			assertEquals(1L, page.getValue(0, "IndexInFile").getValue());
			assertEquals(1L, page.getValue(0, "NextIndexInFile").getValue());
			assertEquals(65536L, page.getValue(0, "FileOffset").getValue());
			assertTrue(trace.getThreadManager().getAllThreads().isEmpty());
		}
		finally {
			trace.release(this);
		}
	}

	@Test
	public void testScheduleAliasSurvivesSaveAndReopen() throws Exception {
		for (boolean available : new boolean[] { false, true }) {
			Path dir = temp.newFolder("schedule-" + available).toPath();
			File run = dir.resolve("trace.run").toFile();
			File index = dir.resolve("trace.idx").toFile();
			Files.write(run.toPath(), makeRunFile(new byte[16]));
			byte[] bytes = makeIndexFile(new byte[16]);
			ByteBuffer.wrap(bytes)
					.order(ByteOrder.LITTLE_ENDIAN)
					.putInt(0x1cc, available ? 1 : -3);
			Files.write(index.toPath(), bytes);
			File saved = dir.resolve("trace.db").toFile();
			Trace trace = TtdTraceMetadata.importStreamInformation(run, index, "alias", this,
				TaskMonitor.DUMMY);
			int objectCount;
			long attributeCount;
			try {
				assertScheduleAlias(trace, available);
				objectCount = trace.getObjectManager().getObjectCount();
				attributeCount = countAttributes(trace);
				((DBTraceObjectManager) trace.getObjectManager()).flushWbCaches();
				((DBTrace) trace).getDBHandle().saveAs(saved, false, TaskMonitor.DUMMY);
			}
			finally {
				trace.release(this);
			}
			Trace reopened = new DBTrace(new DBHandle(saved), OpenMode.UPDATE, TaskMonitor.DUMMY,
				this);
			try {
				assertScheduleAlias(reopened, available);
				assertEquals(objectCount, reopened.getObjectManager().getObjectCount());
				assertEquals(attributeCount, countAttributes(reopened));
				assertEquals(1, reopened.getTimeManager().getSnapshotCount());
				assertTrue(reopened.getThreadManager().getAllThreads().isEmpty());
			}
			finally {
				reopened.release(this);
			}
		}
	}

	private static void assertScheduleAlias(Trace trace, boolean available) {
		TraceObject root = trace.getObjectManager().getRootObject();
		assertEquals(available, root.getValue(0, "HasSerializedSchedule").getValue());
		assertEquals(available, root.getValue(0, "SerializedSchedule").getValue());
		assertEquals("HasSerializedSchedule",
			root.getValue(0, "SerializedSchedule").getEntryKey());
		assertEquals(1, root.getAttributes(Lifespan.ALL)
				.stream()
				.filter(value -> value.hasEntryKey("SerializedSchedule"))
				.count());
		assertFalse(root.getAttributes(Lifespan.ALL)
				.stream()
				.anyMatch(value -> value.getEntryKey().equals("SerializedSchedule")));
	}

	private static long countAttributes(Trace trace) {
		return trace.getObjectManager()
				.getAllObjects()
				.mapToLong(object -> object.getAttributes(Lifespan.ALL).size())
				.sum();
	}

	@Test
	public void testDeterministicModuleHonorsRecordedLifetime() throws Exception {
		File run = TtdSyntheticRunBuilder.createProcess(temp.newFile("process.run").toPath());
		try (FileByteProvider provider = new FileByteProvider(run, null, AccessMode.READ)) {
			var loader = new TtdTraceLoader();
			var settings = new Loader.ImporterSettings(provider, "synthetic-process", null, "/",
				false, Unique.assertOne(loader.findSupportedLoadSpecs(provider)), List.of(), this,
				new MessageLog(), TaskMonitor.DUMMY);
			try (var results = loader.load(settings)) {
				Trace trace = (Trace) results.getPrimary().domainObject;
				long loadSnap = TtdTraceLoader.snapshotKey(2, 0);
				long unloadSnap = TtdTraceLoader.snapshotKey(0x20, 0);
				String path = "Modules[2-1001c]";
				var moduleObject = trace.getObjectManager()
						.getObjectByCanonicalPath(
							KeyPath.parse(path));
				assertNotNull(moduleObject);
				var module = trace.getModuleManager().getModulesByPath(path).iterator().next();
				assertFalse(module.isValid(loadSnap - 1));
				assertTrue(module.isValid(loadSnap));
				assertTrue(module.isValid(unloadSnap - 1));
				assertFalse(module.isValid(unloadSnap));
				assertEquals(0x20L, moduleObject.getValue(loadSnap, "UnloadMajor").getValue());
				assertEquals("20:0", moduleObject.getValue(loadSnap, "UnloadPosition").getValue());
				assertEquals(false, moduleObject.getValue(loadSnap, "UnloadSynthetic").getValue());
				assertEquals(true, moduleObject.getValue(loadSnap, "LifetimeKnown").getValue());
			}
		}
	}

	@Test
	public void testDetectsFixtureIndexPair() throws Exception {
		File run = TtdTestResources.get("expCreateThreadExit01.run");
		File index = TtdTestResources.get("expCreateThreadExit01.idx");
		TtdTraceLoader loader = new TtdTraceLoader();
		for (File file : List.of(run, index)) {
			try (FileByteProvider provider = new FileByteProvider(file, null, AccessMode.READ)) {
				Unique.assertOne(loader.findSupportedLoadSpecs(provider));
				assertEquals("expCreateThreadExit01", loader.getPreferredFileName(provider));
			}
		}
	}

	@Test
	public void testDeterministicMajorLimitBoundsImportedTimeline() throws Exception {
		File run = TtdSyntheticRunBuilder.createMajorSequence(temp.newFile("majors.run").toPath(),
			2050);
		try (FileByteProvider provider = new FileByteProvider(run, null, AccessMode.READ)) {
			var loader = new TtdTraceLoader();
			var settings = new Loader.ImporterSettings(provider, "bounded-majors", null, "/", false,
				Unique.assertOne(loader.findSupportedLoadSpecs(provider)), List.of(), this,
				new MessageLog(), TaskMonitor.DUMMY);
			try (var results = loader.load(settings)) {
				Trace trace = (Trace) results.getPrimary().domainObject;
				var schedule = trace.getObjectManager()
						.getObjectByCanonicalPath(KeyPath.parse("Replay"));
				assertEquals(2048, schedule.getValue(0, "IndexedMajors").getValue());
				assertEquals(true, schedule.getValue(0, "Truncated").getValue());
				assertNull(trace.getObjectManager()
						.getObjectByCanonicalPath(
							KeyPath.parse("Replay.Majors[801]")));
				assertUnresolvedMetadataFootprint(trace);
			}
		}
	}

	private static void assertUnresolvedMetadataFootprint(Trace trace) throws Exception {
		var objects = trace.getObjectManager();
		var majors = objects.getAllObjects()
				.filter(object -> object.getCanonicalPath().toString().startsWith("Replay.Majors["))
				.toList();
		assertEquals(2048, majors.size());
		int objectCount = objects.getObjectCount();
		long attributeCount = countAttributes(trace);
		assertEquals(2049, trace.getTimeManager().getSnapshotCount());
		assertTrue(trace.getThreadManager().getAllThreads().isEmpty());
		assertTrue(trace.getModuleManager().getAllModules().isEmpty());
		var address = trace.getBaseAddressFactory().getDefaultAddressSpace().getAddress(0);
		assertNotEquals(TraceMemoryState.KNOWN, trace.getMemoryManager().getState(0, address));
		for (var major : majors) {
			assertNull(major.getValue(0, "RegisterNames"));
			assertNull(major.getValue(0, "RegisterValues"));
			assertEquals("UNRESOLVED_NO_DECODED_THREAD_CONTEXT",
				major.getValue(0, "StateStatus").getValue());
			assertEquals("NONE", major.getValue(0, "BoundaryRule").getValue());
			assertEquals("UNKNOWN", major.getValue(0, "RegisterProvenance").getValue());
			assertNotNull(major.getValue(0, "StateDetail"));
			assertEquals(Lifespan.ALL, major.getValue(0, "StateStatus").getLifespan());
		}
		long candidateAttributeCount = majors.stream()
				.mapToLong(major -> major.getAttributes(Lifespan.ALL).size())
				.sum();
		assertEquals(32768, candidateAttributeCount);
		// Read-only logical model of the prior representation: two empty values per major.
		// These are attribute counts, not measured serialized database bytes or megabytes.
		long omittedAttributeCount = 2L * majors.size();
		assertEquals(4096, omittedAttributeCount);
		assertEquals(36864, candidateAttributeCount + omittedAttributeCount);
		assertEquals(attributeCount, countAttributes(trace));
		assertEquals(objectCount, objects.getObjectCount());
		assertEquals(2049, trace.getTimeManager().getSnapshotCount());
		assertTrue(trace.getThreadManager().getAllThreads().isEmpty());
		assertTrue(trace.getModuleManager().getAllModules().isEmpty());
		assertNotEquals(TraceMemoryState.KNOWN, trace.getMemoryManager().getState(0, address));
	}

	@Test
	public void testCancellationStopsImport() throws Exception {
		File run = TtdSyntheticRunBuilder.createMajorSequence(temp.newFile("cancel.run").toPath(),
			100);
		var monitor = new TaskMonitorAdapter(true) {
			@Override
			public void setMessage(String message) {
				if (message.contains("Walking TTD major markers")) {
					cancel();
				}
			}
		};
		try (FileByteProvider provider = new FileByteProvider(run, null, AccessMode.READ)) {
			var loader = new TtdTraceLoader();
			var settings = new Loader.ImporterSettings(provider, "cancelled", null, "/", false,
				Unique.assertOne(loader.findSupportedLoadSpecs(provider)), List.of(), this,
				new MessageLog(), monitor);
			assertThrows(CancelledException.class, () -> loader.load(settings));
		}
	}

	@Test
	public void testRejectsInvalidRunHeaderAndIndexVersion() throws Exception {
		Path dir = temp.newFolder("invalid").toPath();
		byte[] id = new byte[16];
		byte[] run = makeRunFile(id);
		byte[] index = makeIndexFile(id);
		Files.write(dir.resolve("cmd.run"), run);
		Files.write(dir.resolve("cmd.idx"), index);
		TtdTraceLoader loader = new TtdTraceLoader();
		try (FileByteProvider provider = new FileByteProvider(
			dir.resolve("cmd.run").toFile(), null, AccessMode.READ)) {
			run[0x18] = 0; // Invalid page size exponent
			Files.write(dir.resolve("cmd.run"), run);
			assertTrue(loader.findSupportedLoadSpecs(provider).isEmpty());
			run[0x18] = 16;
			Files.write(dir.resolve("cmd.run"), run);
			index[0x10] = 0; // Unsupported index version
			Files.write(dir.resolve("cmd.idx"), index);
			// .run loading is independent of .idx.
			Unique.assertOne(loader.findSupportedLoadSpecs(provider));
		}
		try (FileByteProvider provider =
			new FileByteProvider(dir.resolve("cmd.idx").toFile(), null, AccessMode.READ)) {
			assertTrue(loader.findSupportedLoadSpecs(provider).isEmpty());
		}
	}

	@Test
	public void testRunNeedsNoIndexButSelectedIndexMustMatch() throws Exception {
		Path dir = temp.newFolder("cmd02").toPath();
		byte[] id = new byte[16];
		Files.write(dir.resolve("cmd02.run"), makeRunFile(id));
		TtdTraceLoader loader = new TtdTraceLoader();
		try (FileByteProvider provider = new FileByteProvider(
			dir.resolve("cmd02.run").toFile(), null, AccessMode.READ)) {
			Unique.assertOne(loader.findSupportedLoadSpecs(provider));
		}

		byte[] otherId = new byte[16];
		otherId[0] = 1;
		Files.write(dir.resolve("cmd02.idx"), makeIndexFile(otherId));
		try (FileByteProvider provider = new FileByteProvider(
			dir.resolve("cmd02.idx").toFile(), null, AccessMode.READ)) {
			assertTrue(loader.findSupportedLoadSpecs(provider).isEmpty());
		}
	}

	@Test
	public void testRejectsBrokenAndUnterminatedPageChains() throws Exception {
		Path dir = temp.newFolder("broken-chain").toPath();
		byte[] run = makeRunFile(new byte[16]);
		byte[] index = makeIndexFile(new byte[16]);
		ByteBuffer pages = ByteBuffer.wrap(run).order(ByteOrder.LITTLE_ENDIAN);
		Files.write(dir.resolve("trace.idx"), index);
		Path runPath = dir.resolve("trace.run");
		TtdTraceLoader loader = new TtdTraceLoader();
		// The only allocated page points beyond the end of the file.
		pages.putInt((1 << 16) + 16, 2);
		Files.write(runPath, run);
		try (FileByteProvider provider = new FileByteProvider(runPath.toFile(), null,
			AccessMode.READ)) {
			assertTrue(loader.findSupportedLoadSpecs(provider).isEmpty());
		}
		// A preallocated but unwritten page cannot terminate this stream either.
		run = java.util.Arrays.copyOf(run, 3 << 16);
		pages = ByteBuffer.wrap(run).order(ByteOrder.LITTLE_ENDIAN);
		Files.write(runPath, run);
		try (FileByteProvider provider = new FileByteProvider(runPath.toFile(), null,
			AccessMode.READ)) {
			assertTrue(loader.findSupportedLoadSpecs(provider).isEmpty());
		}
		// The second page now exists, but its stream index skips 1.
		pages.position(2 << 16).put("Page".getBytes(java.nio.charset.StandardCharsets.US_ASCII));
		pages.putInt((2 << 16) + 4, 1);
		pages.putInt((2 << 16) + 8, 2);
		pages.putInt((2 << 16) + 12, 2);
		pages.putInt((2 << 16) + 16, 2);
		Files.write(runPath, run);
		try (FileByteProvider provider = new FileByteProvider(runPath.toFile(), null,
			AccessMode.READ)) {
			assertTrue(loader.findSupportedLoadSpecs(provider).isEmpty());
			pages.putInt((2 << 16) + 8, 1);
			Files.write(runPath, run);
			Unique.assertOne(loader.findSupportedLoadSpecs(provider));
		}
	}

	@Test
	public void testLoadCataloguesEvenWithoutScheduleOrState() throws Exception {
		Path dir = temp.newFolder("incomplete").toPath();
		byte[] id = new byte[16];
		Path run = dir.resolve("trace.run");
		Path index = dir.resolve("trace.idx");
		Files.write(run, makeRunFile(id));
		byte[] indexBytes = makeIndexFile(id);
		ByteBuffer.wrap(indexBytes).order(ByteOrder.LITTLE_ENDIAN).putInt(0x1cc, -3);
		Files.write(index, indexBytes);
		TtdTraceLoader loader = new TtdTraceLoader();
		try (FileByteProvider provider = new FileByteProvider(run.toFile(), null,
			AccessMode.READ)) {
			LoadSpec spec = Unique.assertOne(loader.findSupportedLoadSpecs(provider));
			MessageLog log = new MessageLog();
			Loader.ImporterSettings settings = new Loader.ImporterSettings(provider, "trace", null,
				"/", false, spec, List.of(), this, log, TaskMonitor.DUMMY);
			try (LoadResults<?> results = loader.load(settings)) {
				Trace trace = (Trace) results.getPrimary().domainObject;
				TraceObject captures = trace.getObjectManager()
						.getObjectByCanonicalPath(KeyPath.parse("RecordedCaptures"));
				assertEquals(false, captures.getValue(0, "WalkComplete").getValue());
				assertEquals(0L, captures.getValue(0, "Count").getValue());
				assertEquals(false, trace.getObjectManager()
						.getRootObject()
						.getValue(0, "SerializedSchedule")
						.getValue());
			}
			ByteBuffer.wrap(indexBytes).order(ByteOrder.LITTLE_ENDIAN).putInt(0x1cc, 1);
			Files.write(index, indexBytes);
			try (LoadResults<?> results = loader.load(settings)) {
				Trace trace = (Trace) results.getPrimary().domainObject;
				assertEquals(true, trace.getObjectManager()
						.getRootObject()
						.getValue(0, "SerializedSchedule")
						.getValue());
			}
		}
		try (FileByteProvider provider = new FileByteProvider(index.toFile(), null,
			AccessMode.READ)) {
			LoadSpec spec = Unique.assertOne(loader.findSupportedLoadSpecs(provider));
			MessageLog log = new MessageLog();
			Loader.ImporterSettings settings = new Loader.ImporterSettings(provider, "trace", null,
				"/", false, spec, List.of(), this, log, TaskMonitor.DUMMY);
			try (LoadResults<?> results = loader.load(settings)) {
				assertTrue(results.getPrimary().domainObject instanceof Trace);
			}
			assertTrue(log.toString().contains("TTD structural summary for trace.run"));
		}
	}

	private byte[] makeRunFile(byte[] id) {
		byte[] bytes = new byte[2 << 16];
		ByteBuffer buffer = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
		buffer.put("TTDLog\0".getBytes(java.nio.charset.StandardCharsets.US_ASCII));
		buffer.put(0x14, (byte) 1); // Memory-mapped file type
		buffer.put(0x18, (byte) 16); // 64-KiB pages
		buffer.putShort(0x1a, (short) 0x58); // Header open-info length
		buffer.position(0x48).put(id);
		buffer.position(1 << 16).put("Page".getBytes(java.nio.charset.StandardCharsets.US_ASCII));
		buffer.putInt((1 << 16) + 4, 1); // Stream ID
		buffer.putInt((1 << 16) + 12, 1); // Page index in file
		buffer.putInt((1 << 16) + 16, 1); // Final page links to itself
		return bytes;
	}

	private byte[] makeIndexFile(byte[] id) {
		byte[] bytes = new byte[0x300];
		ByteBuffer buffer = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
		buffer.put("TTDIdx\0".getBytes(java.nio.charset.StandardCharsets.US_ASCII));
		buffer.putInt(0x10, 12);
		buffer.putInt(0x14, 1);
		buffer.putInt(0x1cc, -3); // No serialized replay schedule
		buffer.position(0x20).put(id);
		return bytes;
	}
}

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
import java.nio.file.AccessMode;
import java.util.List;

import org.junit.Test;

import generic.Unique;
import ghidra.app.util.Option;
import ghidra.app.util.bin.FileByteProvider;
import ghidra.app.util.importer.MessageLog;
import ghidra.test.AbstractGhidraHeadlessIntegrationTest;
import ghidra.trace.model.Trace;
import ghidra.trace.model.memory.TraceMemoryState;
import ghidra.trace.model.target.path.KeyPath;
import ghidra.util.task.TaskMonitor;

/** Verifies loader discovery and the complete-core-register criterion for major-state filtering. */
public class TtdMajorStateFilterTest extends AbstractGhidraHeadlessIntegrationTest {
	@Test
	public void testOnlyOneTtdLoaderIsDiscoverable() {
		assertEquals(List.of(TtdTraceLoader.class),
			ghidra.util.classfinder.ClassSearcher.getClasses(Loader.class)
					.stream()
					.filter(type -> type.getSimpleName().startsWith("Ttd"))
					.toList());
	}

	private void check(File run, boolean emulate, long completeMajor, long partialMajor)
			throws Exception {
		try (FileByteProvider provider = new FileByteProvider(run, null, AccessMode.READ)) {
			var loader = new TtdTraceLoader();
			var spec = Unique.assertOne(loader.findSupportedLoadSpecs(provider));
			List<Option> options = List.of(
				Option.newBoolean(TtdTraceLoader.FULL_MAJOR_STATES_OPTION).value(true).build(),
				Option.newBoolean(TtdTraceLoader.EMULATE_ENTRY_OPTION).value(emulate).build(),
				Option.newInteger(TtdTraceLoader.MAJOR_LIMIT_OPTION).value(64).build());
			assertNull(loader.validateOptions(provider, spec, options, null));
			var settings =
				new Loader.ImporterSettings(provider, "full-major-states", null, "/", false,
					spec, options, this, new MessageLog(), TaskMonitor.DUMMY);
			try (var results = loader.load(settings)) {
				Trace trace = (Trace) results.getPrimary().domainObject;
				assertEquals(emulate,
					trace.getObjectManager()
							.getRootObject()
							.getValue(0, "EmulatorUsed")
							.getValue());
				assertNotNull(trace.getTimeManager().getSnapshot(0, false));
				assertNotNull(trace.getTimeManager()
						.getSnapshot(TtdTraceLoader.snapshotKey(completeMajor, 0), false));
				assertNull(trace.getTimeManager()
						.getSnapshot(TtdTraceLoader.snapshotKey(partialMajor, 0), false));
				assertNotNull(
					trace.getObjectManager().getObjectByCanonicalPath(KeyPath.parse("Modules")));
				assertNotNull(trace.getObjectManager()
						.getObjectByCanonicalPath(KeyPath.parse("RecordedCaptures")));
				assertTrue((long) trace.getObjectManager()
						.getRootObject()
						.getValue(0, "RecoveredMajorCount")
						.getValue() > 0);
				for (var snapshot : trace.getTimeManager().getAllSnapshots()) {
					if (snapshot.getKey() == 0) {
						continue;
					}
					assertEquals(0, snapshot.getKey() & 0xffff);
					assertNotNull(snapshot.getEventThread());
					var frame = trace.getStackManager()
							.getStack(snapshot.getEventThread(), snapshot.getKey(), false)
							.getFrame(snapshot.getKey(), 0, false);
					var registers = trace.getMemoryManager().getMemoryRegisterSpace(frame, false);
					for (String name : List.of("RAX", "RBX", "RCX", "RDX", "RSI", "RDI", "RBP",
						"RSP",
						"R8", "R9", "R10", "R11", "R12", "R13", "R14", "R15", "RIP", "rflags")) {
						assertEquals(name, TraceMemoryState.KNOWN,
							registers.getState(snapshot.getKey(),
								trace.getBaseLanguage().getRegister(name)));
					}
				}
			}
		}
	}

	@Test
	public void testEmulatedFixtureSummaryExcludesMinorsAndPartialResync()
			throws Exception {
		String path = TtdTestResources.get("expCreateThreadExit01.run").getAbsolutePath();
		check(new File(path), true, 0x11, 0x2f);
	}

}

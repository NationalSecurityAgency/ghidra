/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package db;

import static org.junit.Assert.*;

import java.io.File;
import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.TimeUnit;

import db.buffers.BufferFile;
import db.buffers.DummyBufferFileMgr;
import db.buffers.LocalBufferFile;
import db.buffers.LocalManagedBufferFile;
import ghidra.util.UniversalIdGenerator;
import ghidra.util.datastruct.IntObjectHashtable;
import ghidra.util.task.TaskMonitor;

import javax.tools.ToolProvider;

import org.junit.Assume;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

/**
 * Real release-DLL cross-open gates. Every phase is a fresh JVM because native
 * loader and facade selection are process-wide. The fixed gate writes 10,000
 * records per fixed schema, native mutates/saves, and Java verifies; the reverse
 * direction then writes native, mutates Java, and verifies native. The variable
 * gate repeats both directions with sparse string/binary fields and bodies on
 * either side of the direct/indirect boundary.
 */
public class NativeTablePersistenceTest {

	private static final String CLASSPATH = "l1.btree.driverClasspath";

	@Rule
	public TemporaryFolder temporary = new TemporaryFolder();

	private int physicalDumpSequence;

	@Test
	public void javaAndNativeExchangePersistedFixedTables() throws Exception {
		String driver = System.getProperty("l1.btree.driver");
		String classpath = System.getProperty(CLASSPATH);
		Assume.assumeTrue("real-mode runner supplies driver/classpath", driver != null && classpath != null);
		Path classes = compileCrossOpenDriver("driver-classes", driver, classpath);

		Path store = temporary.newFolder("stores").toPath();
		Path javaFirst = Files.createDirectory(store.resolve("java-first"));
		runPhase(classes, classpath, javaFirst.toFile(), "java-write", false);
		runPhase(classes, classpath, javaFirst.toFile(), "native-mutate", true);
		runPhase(classes, classpath, javaFirst.toFile(), "java-verify", false);

		Path nativeFirst = Files.createDirectory(store.resolve("native-first"));
		runPhase(classes, classpath, nativeFirst.toFile(), "native-write", true);
		runPhase(classes, classpath, nativeFirst.toFile(), "java-mutate", false);
		runPhase(classes, classpath, nativeFirst.toFile(), "native-verify", true);

		try (var paths = Files.list(javaFirst)) {
			assertTrue("Java-first cross-open must persist .bf files", paths.anyMatch(p -> p.toString().endsWith(".bf")));
		}
		try (var paths = Files.list(nativeFirst)) {
			assertTrue("native-first cross-open must persist .bf files", paths.anyMatch(p -> p.toString().endsWith(".bf")));
		}
		emitCrossOpenDumps(classes, classpath, "fixed", javaFirst, nativeFirst,
			new String[] { "FixedInt", "FixedIntShort" });
	}

	@Test
	public void javaAndNativeExchangePersistedVariableSparseTables() throws Exception {
		String driver = System.getProperty("l1.btree.driver");
		String classpath = System.getProperty(CLASSPATH);
		Assume.assumeTrue("real-mode runner supplies driver/classpath", driver != null && classpath != null);
		Path classes = compileCrossOpenDriver("variable-driver-classes", driver, classpath);

		Path store = temporary.newFolder("variable-stores").toPath();
		Path javaFirst = Files.createDirectory(store.resolve("java-first"));
		runPhase(classes, classpath, javaFirst.toFile(), "java-write", false, "variable");
		runPhase(classes, classpath, javaFirst.toFile(), "native-mutate", true, "variable");
		runPhase(classes, classpath, javaFirst.toFile(), "java-verify", false, "variable");

		Path nativeFirst = Files.createDirectory(store.resolve("native-first"));
		runPhase(classes, classpath, nativeFirst.toFile(), "native-write", true, "variable");
		runPhase(classes, classpath, nativeFirst.toFile(), "java-mutate", false, "variable");
		runPhase(classes, classpath, nativeFirst.toFile(), "native-verify", true, "variable");

		try (var paths = Files.list(javaFirst)) {
			assertTrue("variable Java-first cross-open must persist .bf files",
				paths.anyMatch(p -> p.toString().endsWith(".bf")));
		}
		try (var paths = Files.list(nativeFirst)) {
			assertTrue("variable native-first cross-open must persist .bf files",
				paths.anyMatch(p -> p.toString().endsWith(".bf")));
		}
		emitCrossOpenDumps(classes, classpath, "variable", javaFirst, nativeFirst,
			new String[] { "VariableSparse" });
	}

	@Test
	public void nativeTransactionsUndoRedoSaveAndSaveAsInvalidateCursors() throws Exception {
		assertRealDriverAvailable();
		Path classes = compileDriver("transaction-driver");
		Path store = temporary.newFolder("transaction-store").toPath();
		runDriver(classes, store, "transaction");
		runDriver(classes, store, "reopen");
		emitDump(classes, System.getProperty(CLASSPATH), store.resolve("associated.bf"),
			"lifecycle-associated-LifecycleFixed-java.json", "LifecycleFixed", false);
		emitDump(classes, System.getProperty(CLASSPATH), store.resolve("associated.bf"),
			"lifecycle-associated-LifecycleFixed-native.json", "LifecycleFixed", true);
		emitDump(classes, System.getProperty(CLASSPATH), store.resolve("associated.bf"),
			"lifecycle-associated-LifecycleVariable-java.json", "LifecycleVariable", false);
		emitDump(classes, System.getProperty(CLASSPATH), store.resolve("associated.bf"),
			"lifecycle-associated-LifecycleVariable-native.json", "LifecycleVariable", true);
		System.out.println("BTREE_LIFECYCLE PASS transactions=undo-redo saveAs=independent-associated cursors=invalid");
	}

	@Test
	public void productionFfmCursorContractUsesPersistentTree() throws Exception {
		assertRealDriverAvailable();
		Path classes = compileDriver("cursor-driver");
		Path store = temporary.newFolder("cursor-store").toPath();
		runCursorDriver(classes, store);
		System.out.println("BTREE_CURSOR PASS forward=1 reverse=1 bounds=1 nullCap0Probe=1 overflowRetry=1 closeSemantics=1");
	}

	@Test
	public void nativeReloadReopensStorageWithoutPins() throws Exception {
		assertRealDriverAvailable();
		Path classes = compileDriver("reload-driver");
		Path store = temporary.newFolder("reload-store").toPath();
		runDriver(classes, store, "transaction");
		runDriver(classes, store, "reload");
		System.out.println("BTREE_RELOAD PASS nativeStorage=reselected pins=0 records=verified");
	}

	private static void assertRealDriverAvailable() {
		String driver = System.getProperty("l1.btree.lifecycleDriver");
		String classpath = System.getProperty(CLASSPATH);
		Assume.assumeTrue("real-mode runner supplies driver/classpath", driver != null && classpath != null);
	}

	private Path compileDriver(String folder) throws Exception {
		Path classes = temporary.newFolder(folder).toPath();
		int compile = ToolProvider.getSystemJavaCompiler().run(null, null, null,
			"-nowarn", "-cp", System.getProperty(CLASSPATH), "-d", classes.toString(),
			System.getProperty("l1.btree.lifecycleDriver"), physicalDumpSource().toString());
		assertEquals("driver compilation failed", 0, compile);
		return classes;
	}

	private Path compileCrossOpenDriver(String folder, String driver, String classpath)
			throws Exception {
		Path classes = temporary.newFolder(folder).toPath();
		int compile = ToolProvider.getSystemJavaCompiler().run(null, null, null,
			"-nowarn", "-cp", classpath, "-d", classes.toString(), driver,
			physicalDumpSource().toString());
		assertEquals("driver compilation failed", 0, compile);
		return classes;
	}

	private static Path physicalDumpSource() {
		return Path.of(System.getProperty("l1.btree.lifecycleDriver"))
			.resolveSibling("BTreePhysicalDump.java");
	}

	private static void runDriver(Path classes, Path store, String phase) throws Exception {
		List<String> command = new ArrayList<>();
		command.add(Path.of(System.getProperty("java.home"), "bin", "java.exe").toString());
		command.add("--enable-native-access=ALL-UNNAMED");
		for (String property : List.of("ghidra.db.nativeBufferMgr.dll", "ghidra.db.nativeTable.dll")) {
			String value = System.getProperty(property);
			if (value != null) command.add("-D" + property + "=" + value);
		}
		command.add("-cp");
		command.add(classes + File.pathSeparator + System.getProperty(CLASSPATH));
		command.add("db.NativeTablePersistenceTest$LifecycleDriver");
		command.add(store.toString());
		command.add(phase);
		Process process = new ProcessBuilder(command).redirectErrorStream(true).start();
		if (!process.waitFor(180, TimeUnit.SECONDS)) {
			process.destroyForcibly();
			fail("phase timed out: " + phase);
		}
		String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
		System.out.println(output);
		assertEquals(phase + " failed:\n" + output, 0, process.exitValue());
		assertTrue(phase + " missing lifecycle marker:\n" + output,
			output.contains("BTREE_LIFECYCLE_PHASE PASS phase=" + phase));
	}

	private static void runCursorDriver(Path classes, Path store) throws Exception {
		List<String> command = new ArrayList<>();
		command.add(Path.of(System.getProperty("java.home"), "bin", "java.exe").toString());
		command.add("--enable-native-access=ALL-UNNAMED");
		for (String property : List.of("ghidra.db.nativeBufferMgr.dll", "ghidra.db.nativeTable.dll")) {
			String value = System.getProperty(property);
			if (value != null) command.add("-D" + property + "=" + value);
		}
		command.add("-cp");
		command.add(classes + File.pathSeparator + System.getProperty(CLASSPATH));
		command.add("db.NativeTablePersistenceTest$CursorDriver");
		command.add(store.toString());
		Process process = new ProcessBuilder(command).redirectErrorStream(true).start();
		if (!process.waitFor(180, TimeUnit.SECONDS)) {
			process.destroyForcibly();
			fail("cursor phase timed out");
		}
		String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
		System.out.println(output);
		assertEquals("cursor phase failed:\n" + output, 0, process.exitValue());
		assertTrue("cursor phase missing success marker:\n" + output,
			output.contains("BTREE_CURSOR_PHASE PASS"));
	}

	private static void runPhase(Path classes, String classpath, File store, String phase,
			boolean nativeMode) throws Exception {
		runPhase(classes, classpath, store, phase, nativeMode, "fixed");
	}

	private static void runPhase(Path classes, String classpath, File store, String phase,
			boolean nativeMode, String dataset) throws Exception {
		List<String> command = new ArrayList<>();
		command.add(Path.of(System.getProperty("java.home"), "bin", "java.exe").toString());
		command.add("--enable-native-access=ALL-UNNAMED");
		for (String property : List.of("ghidra.db.nativeBufferMgr.dll", "ghidra.db.nativeTable.dll")) {
			String value = System.getProperty(property);
			if (value != null) {
				command.add("-D" + property + "=" + value);
			}
		}
		command.add("-cp");
		command.add(classes + File.pathSeparator + classpath);
		command.add("db.BTreeCrossOpenDriver");
		command.add(store.getAbsolutePath());
		command.add(phase);
		command.add(Boolean.toString(nativeMode));
		command.add(dataset);
		Process process = new ProcessBuilder(command).redirectErrorStream(true).start();
		if (!process.waitFor(180, TimeUnit.SECONDS)) {
			process.destroyForcibly();
			fail("phase timed out: " + phase);
		}
		String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
		System.out.println(output);
		assertEquals(phase + " failed:\n" + output, 0, process.exitValue());
		assertTrue(phase + " missing success marker:\n" + output,
			output.contains("BTREE_PHASE PASS phase=" + phase + " impl=" +
				(nativeMode ? "NATIVE" : "JAVA") + " dataset=" + dataset));
		if ("variable".equals(dataset) && phase.endsWith("write")) {
			assertTrue(phase + " missing codec-derived boundary marker:\n" + output,
				output.contains("BTREE_VARIABLE BOUNDARY PASS table=VariableSparse " +
					"directBody=238 indirectBody=239 directLimit=238 " +
					"indexedBody=4096 codec=DBRecordCodec sparseColumns=2,3"));
		}
	}

	private Path physicalEvidence() throws IOException {
		String configured = System.getenv("L1_BTREE_PHYSICAL_EVIDENCE");
		Path evidence = configured == null || configured.isBlank() ?
			temporary.newFolder("physical-" + physicalDumpSequence++).toPath() : Path.of(configured);
		Files.createDirectories(evidence);
		return evidence;
	}

	private void emitCrossOpenDumps(Path classes, String classpath, String dataset,
			Path javaFirst, Path nativeFirst, String[] tables) throws Exception {
		Path evidence = physicalEvidence();
		for (String table : tables) {
			emitDump(classes, classpath, javaFirst,
				dataset + "-java-first-" + table + "-java.json", table, false);
			emitDump(classes, classpath, javaFirst,
				dataset + "-java-first-" + table + "-native.json", table, true);
			emitDump(classes, classpath, nativeFirst,
				dataset + "-native-first-" + table + "-java.json", table, false);
			emitDump(classes, classpath, nativeFirst,
				dataset + "-native-first-" + table + "-native.json", table, true);
		}
		Files.writeString(evidence.resolve(dataset + "-dump-directory.txt"), evidence.toString());
	}

	private void emitDump(Path classes, String classpath, Path store, String fileName,
			String table, boolean nativeMode) throws Exception {
		Path output = physicalEvidence().resolve(fileName);
		List<String> command = new ArrayList<>();
		command.add(Path.of(System.getProperty("java.home"), "bin", "java.exe").toString());
		command.add("--enable-native-access=ALL-UNNAMED");
		for (String property : List.of("ghidra.db.nativeBufferMgr.dll", "ghidra.db.nativeTable.dll")) {
			String value = System.getProperty(property);
			if (value != null) command.add("-D" + property + "=" + value);
		}
		command.add("-cp");
		command.add(classes + File.pathSeparator + classpath);
		command.add("db.BTreePhysicalDump");
		command.add(store.toString());
		command.add(table);
		command.add(nativeMode ? "native" : "java");
		command.add(output.toString());
		Process process = new ProcessBuilder(command).redirectErrorStream(true).start();
		if (!process.waitFor(180, TimeUnit.SECONDS)) {
			process.destroyForcibly();
			fail("physical dump timed out: " + fileName);
		}
		String outputText = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
		System.out.println(outputText);
		assertEquals("physical dump failed:\n" + outputText, 0, process.exitValue());
		assertTrue("physical dump missing marker:\n" + outputText,
			outputText.contains("BTREE_PHYSICAL PASS table=" + table));
		assertTrue("physical dump missing invariants marker:\n" + outputText,
			outputText.contains("BTREE_PHYSICAL PASS"));
	}

	/** Production FFM cursor contract over a saved and reopened native tree. */
	public static class CursorDriver {
		private static final String TABLE = "CursorFixed";
		private static final int COUNT = 300;
		private static final Schema SCHEMA = new Schema(0, LongField.INSTANCE, "Key",
			new Field[] { IntField.INSTANCE }, new String[] { "value" });

		public static void main(String[] args) throws Throwable {
			Path store = Path.of(args[0]);
			Files.createDirectories(store);
			System.setProperty("ghidra.db.nativeBufferMgr.enabled", "true");
			System.setProperty("ghidra.db.nativeManaged.enabled", "true");
			System.setProperty("ghidra.db.nativeTable.enabled", "true");
			UniversalIdGenerator.initialize();
			Path path = store.resolve("cursor.bf");
			try (Session session = Session.create(path)) {
				// Session.create persists the fixture with saveAs; native save requires a managed source.
			}
			try (Session session = Session.open(path)) {
				DBHandle db = session.db;
				Table table = db.getTable(TABLE);
				table.hasRecord(0);
				assertTrue("cursor fixture must use production native storage",
					table.hasNativeStorageForTest());
				assertEquals("cursor fixture key step", 30, table.getRecordCount());
				assertNull("cursor fixture must not contain key 25", table.getRecord(25));
				assertNotNull("cursor fixture must contain key 20", table.getRecord(20));
				String dll = System.getProperty("ghidra.db.nativeTable.dll");
				assertTrue("real-mode cursor gate requires the production DLL", dll != null && !dll.isBlank());
				try (Ffm ffm = new Ffm(Path.of(dll))) {
					long handle = ffm.open(db.getBufferMgr().getNativeHandle(),
						table.getRootBufferIdForTest(), SCHEMA);
					try {
						testRawCursor(ffm, handle);
					}
					finally {
						assertEquals("table dispose must be idempotent", 0, ffm.dispose(handle));
						assertEquals("second table dispose must be idempotent", 0, ffm.dispose(handle));
					}
				}
				try (NativeTableStorage storage = NativeTableStorage.openWithHandleForTest(
						db.getBufferMgr().getNativeHandle(), table.getRootBufferIdForTest(), SCHEMA)) {
					assertKeys(storage.iterator(50, 250, 50, true, true), range(50, 250, 10), true);
					assertKeys(storage.iterator(50, 250, 250, true, false), reverse(range(50, 250, 10)), false);
				}
				testTableIteratorStalePageAndDirectionSwitch(db, table);
			}
			System.out.println("BTREE_CURSOR_PHASE PASS production=1 forward=1 reverse=1 bounds=1 " +
				"stalePage=1 directionSwitch=1 nullCap0Probe=1 overflowRetry=1 closeSemantics=1");
		}

		private static void testTableIteratorStalePageAndDirectionSwitch(DBHandle db, Table table)
				throws Exception {
			long transaction = db.startTransaction();
			try {
				RecordIterator iterator = table.iterator(50, 250, 50);
				assertEquals(50, iterator.next().getKey());
				DBRecord inserted = SCHEMA.createRecord(55);
				inserted.setIntValue(0, 55);
				table.putRecord(inserted);
				assertTrue(table.deleteRecord(60));
				assertEquals("a stale decoded page must not hide an insert or replay a delete",
					55, iterator.next().getKey());
				assertEquals("previous repeats the current record after relocation", 55,
					iterator.previous().getKey());
				assertEquals("next resumes the same native cursor in the other direction", 55,
					iterator.next().getKey());
				assertEquals(70, iterator.next().getKey());
				RecordIterator reverse = table.iterator(50, 250, 50);
				while (reverse.hasNext()) {
					if (reverse.next().getKey() == 250) {
						break;
					}
				}
				assertTrue(table.deleteRecord(240));
				DBRecord reverseInserted = SCHEMA.createRecord(245);
				reverseInserted.setIntValue(0, 245);
				table.putRecord(reverseInserted);
				assertEquals(250, reverse.previous().getKey());
				assertEquals("reverse relocation must observe inserts and deletes", 245,
					reverse.previous().getKey());
			}
			finally {
				db.endTransaction(transaction, true);
			}
		}

		private static void testRawCursor(Ffm ffm, long handle) throws Throwable {
			Ffm.Page forward = ffm.iterOpen(handle, 10, 290, 20, true, 0, 64);
			assertEquals(0, forward.rc);
			assertEquals(List.of(20L, 30L, 40L, 50L), forward.keys());
			assertEquals(1, forward.hasMore);
			assertEquals(0, ffm.closeCursor(forward.cursor));

			Ffm.Page reverse = ffm.iterOpen(handle, 10, 290, 280, true, 1, 64);
			assertEquals(0, reverse.rc);
			assertEquals(List.of(280L, 270L, 260L, 250L), reverse.keys());
			assertEquals(0, ffm.closeCursor(reverse.cursor));

			Ffm.Page bounds = ffm.iterOpen(handle, 50, 250, 50, true, 0, 512);
			assertEquals(0, bounds.rc);
			assertEquals(range(50, 250, 10), bounds.keys());
			assertEquals(0, ffm.closeCursor(bounds.cursor));
			Ffm.Page exclusive = ffm.iterOpen(handle, 50, 250, 50, false, 0, 512);
			assertEquals(range(60, 250, 10), exclusive.keys());
			assertEquals(0, ffm.closeCursor(exclusive.cursor));
			Ffm.Page empty = ffm.iterOpen(handle, 500, 600, 500, true, 0, 64);
			assertEquals(0, empty.rc);
			assertEquals(List.of(), empty.keys());
			assertEquals(0, empty.hasMore);
			assertEquals(0, ffm.closeCursor(empty.cursor));

			Ffm.Page overflow = ffm.iterOpen(handle, Long.MIN_VALUE, Long.MAX_VALUE, 0, true, 0, 16);
			assertEquals(0, overflow.rc);
			assertEquals(List.of(0L), overflow.keys());
			assertEquals(1, overflow.hasMore);
			Ffm.Page probe = ffm.nextPage(overflow.cursor, 0, 0);
			assertEquals(-9, probe.rc);
			assertEquals(16, probe.bytes);
			assertEquals(0, probe.count);
			assertEquals(1, probe.hasMore);
			Ffm.Page tooSmall = ffm.nextPage(overflow.cursor, 0, 15);
			assertEquals(-9, tooSmall.rc);
			assertEquals(16, tooSmall.bytes);
			assertEquals(0, tooSmall.count);
			assertEquals(1, tooSmall.hasMore);
			assertTrue("failed page write must leave the caller plane untouched",
				Arrays.equals(new byte[] { 0x5a, 0x5a, 0x5a, 0x5a, 0x5a,
					0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a }, tooSmall.plane));
			Ffm.Page retry = ffm.nextPage(overflow.cursor, 0, 16);
			assertEquals(0, retry.rc);
			assertEquals(List.of(10L), retry.keys());
			Ffm.Page rest = ffm.nextPage(overflow.cursor, 0, 512);
			assertEquals(range(20, 290, 10), rest.keys());
			assertEquals(0, rest.hasMore);

			assertEquals(0, ffm.closeCursor(overflow.cursor));
			assertEquals(-100, ffm.closeCursor(overflow.cursor));
			assertEquals(-100, ffm.nextPage(overflow.cursor, 0, 16).rc);
			Ffm.Page live = ffm.iterOpen(handle, Long.MIN_VALUE, Long.MAX_VALUE, 0, true, 0, 16);
			assertEquals(0, ffm.closeTable(handle));
			assertEquals(-3, ffm.nextPage(live.cursor, 0, 16).rc);
			assertEquals(0, ffm.closeCursor(live.cursor));
		}

		private static List<Long> range(int min, int max, int step) {
			List<Long> result = new ArrayList<>();
			for (int value = min; value <= max; value += step) result.add((long) value);
			return result;
		}

		private static List<Long> reverse(List<Long> values) {
			List<Long> result = new ArrayList<>(values);
			java.util.Collections.reverse(result);
			return result;
		}

		private static void assertKeys(RecordIterator iterator, List<Long> expected, boolean forward)
				throws IOException {
			List<Long> actual = new ArrayList<>();
			while (forward ? iterator.hasNext() : iterator.hasPrevious()) {
				DBRecord record = forward ? iterator.next() : iterator.previous();
				if (record != null) actual.add(record.getKey());
			}
			assertEquals(expected, actual);
		}

		private static final class Ffm implements AutoCloseable {
			private final Arena arena = Arena.ofShared();
			private final Linker linker = Linker.nativeLinker();
			private final MethodHandle openH;
			private final MethodHandle iterOpenH;
			private final MethodHandle iterNextH;
			private final MethodHandle iterCloseH;
			private final MethodHandle closeH;
			private final MethodHandle disposeH;

			Ffm(Path dll) {
				SymbolLookup symbols = SymbolLookup.libraryLookup(dll, arena);
				ValueLayout.OfInt i32 = ValueLayout.JAVA_INT;
				ValueLayout.OfLong i64 = ValueLayout.JAVA_LONG;
				ValueLayout.OfByte u8 = ValueLayout.JAVA_BYTE;
				var ptr = ValueLayout.ADDRESS;
				openH = linker.downcallHandle(symbols.find("gn_table_open").orElseThrow(),
					FunctionDescriptor.of(i32, i64, i32, u8, i32, ptr, i32, ptr));
				iterOpenH = linker.downcallHandle(symbols.find("gn_table_iter_open").orElseThrow(),
					FunctionDescriptor.of(i32, i64, i64, i64, i64, u8, u8, ptr, i32, ptr, ptr, ptr, ptr));
				iterNextH = linker.downcallHandle(symbols.find("gn_table_iter_next_page").orElseThrow(),
					FunctionDescriptor.of(i32, i64, u8, ptr, i32, ptr, ptr, ptr));
				iterCloseH = linker.downcallHandle(symbols.find("gn_table_iter_close").orElseThrow(),
					FunctionDescriptor.of(i32, i64));
				closeH = linker.downcallHandle(symbols.find("gn_table_close").orElseThrow(),
					FunctionDescriptor.of(i32, i64));
				disposeH = linker.downcallHandle(symbols.find("gn_table_dispose").orElseThrow(),
					FunctionDescriptor.of(i32, i64));
			}

			long open(long bmgr, int root, Schema schema) throws Throwable {
				byte[] fieldTypes = schema.getEncodedFieldTypes();
				MemorySegment types = arena.allocate(Math.max(1, fieldTypes.length));
				MemorySegment.copy(MemorySegment.ofArray(fieldTypes), 0, types, 0, fieldTypes.length);
				MemorySegment out = arena.allocate(ValueLayout.JAVA_LONG);
				int rc = (int) openH.invokeExact(bmgr, root, (byte) Field.LONG_TYPE, schema.getVersion(),
					types, fieldTypes.length, out);
				assertEquals("gn_table_open failed", 0, rc);
				long handle = out.get(ValueLayout.JAVA_LONG, 0);
				assertTrue("gn_table_open returned zero", handle != 0);
				return handle;
			}

			Page iterOpen(long table, long min, long max, long start, boolean inclusive,
					int direction, int capacity) throws Throwable {
				MemorySegment page = capacity == 0 ? MemorySegment.NULL : filledPlane(capacity);
				MemorySegment bytes = arena.allocate(ValueLayout.JAVA_INT);
				MemorySegment count = arena.allocate(ValueLayout.JAVA_INT);
				MemorySegment more = arena.allocate(ValueLayout.JAVA_BYTE);
				MemorySegment cursor = arena.allocate(ValueLayout.JAVA_LONG);
				int rc = (int) iterOpenH.invokeExact(table, min, max, start, (byte) (inclusive ? 1 : 0),
					(byte) direction, page, capacity, bytes, count, more, cursor);
				return page(rc, cursor.get(ValueLayout.JAVA_LONG, 0), bytes.get(ValueLayout.JAVA_INT, 0),
					count.get(ValueLayout.JAVA_INT, 0), more.get(ValueLayout.JAVA_BYTE, 0), page, capacity);
			}

			Page nextPage(long cursor, int direction, int capacity) throws Throwable {
				MemorySegment page = capacity == 0 ? MemorySegment.NULL : filledPlane(capacity);
				MemorySegment bytes = arena.allocate(ValueLayout.JAVA_INT);
				MemorySegment count = arena.allocate(ValueLayout.JAVA_INT);
				MemorySegment more = arena.allocate(ValueLayout.JAVA_BYTE);
				int rc = (int) iterNextH.invokeExact(cursor, (byte) direction, page, capacity,
					bytes, count, more);
				return page(rc, cursor, bytes.get(ValueLayout.JAVA_INT, 0),
					count.get(ValueLayout.JAVA_INT, 0), more.get(ValueLayout.JAVA_BYTE, 0), page, capacity);
			}

			int closeCursor(long cursor) throws Throwable {
				return (int) iterCloseH.invokeExact(cursor);
			}

			int closeTable(long table) throws Throwable {
				return (int) closeH.invokeExact(table);
			}

			int dispose(long table) throws Throwable {
				return (int) disposeH.invokeExact(table);
			}

			private MemorySegment filledPlane(int capacity) {
				MemorySegment page = arena.allocate(capacity);
				page.fill((byte) 0x5a);
				return page;
			}

			private Page page(int rc, long cursor, int bytes, int count, int hasMore,
					MemorySegment segment, int capacity) {
				byte[] plane = new byte[capacity];
				if (capacity > 0) MemorySegment.copy(segment, 0, MemorySegment.ofArray(plane), 0, capacity);
				List<Long> keys = new ArrayList<>();
				if (count > 0) {
					ByteBuffer buffer = ByteBuffer.wrap(plane).order(ByteOrder.BIG_ENDIAN);
					for (int i = 0; i < count; i++) {
						keys.add(buffer.getLong());
						int bodyLength = buffer.getInt();
						buffer.position(buffer.position() + bodyLength);
					}
				}
				return new Page(rc, cursor, bytes, count, hasMore, plane, keys);
			}

			@Override
			public void close() {
				arena.close();
			}

			private record Page(int rc, long cursor, int bytes, int count, int hasMore,
					byte[] plane, List<Long> keys) {
			}
		}

		private static final class Session implements AutoCloseable {
			private final DBHandle db;
			private final BufferFile file;

			private Session(DBHandle db, BufferFile file) {
				this.db = db;
				this.file = file;
			}

			static Session create(Path path) throws Exception {
				DBHandle db = new DBHandle(1024, 4 * 1024 * 1024);
				try {
					long tx = db.startTransaction();
					try {
						db.createTable(TABLE, SCHEMA);
						for (int key = 0; key < COUNT; key += 10) {
							DBRecord record = SCHEMA.createRecord(key);
							record.setIntValue(0, key * 31);
							db.getTable(TABLE).putRecord(record);
						}
					}
					finally {
						db.endTransaction(tx, true);
					}
					db.saveAs(path.toFile(), true, null);
					return new Session(db, null);
				}
				catch (Exception e) {
					db.close();
					throw e;
				}
			}

			static Session open(Path path) throws Exception {
				LocalBufferFile file = new LocalBufferFile(path.toFile(), true);
				return new Session(new DBHandle(file), file);
			}

			@Override
			public void close() throws Exception {
				try { db.close(); }
				finally {
					if (file != null) file.close();
				}
			}
		}
	}

	/** Real persistent-tree child process; no memory table engine is selected. */
	public static class LifecycleDriver {
		private static final String FIXED = "LifecycleFixed";
		private static final String VARIABLE = "LifecycleVariable";
		private static final int FIXED_COUNT = 160;
		private static final long[] VARIABLE_KEYS = { 100, 200, 300, 400, 500, 600, 700, 800 };
		private static final Schema FIXED_SCHEMA = new Schema(0, LongField.INSTANCE, "Key",
			new Field[] { IntField.INSTANCE }, new String[] { "indexedValue" });
		private static final Schema VARIABLE_SCHEMA = new Schema(0, LongField.INSTANCE, "Key",
			new Field[] { StringField.INSTANCE, BinaryField.INSTANCE,
				StringField.INSTANCE, BinaryField.INSTANCE },
			new String[] { "text", "bytes", "sparseText", "sparseBytes" }, new int[] { 2, 3 });

		public static void main(String[] args) throws Exception {
			Path store = Path.of(args[0]);
			String phase = args[1];
			System.setProperty("ghidra.db.nativeBufferMgr.enabled", "true");
			System.setProperty("ghidra.db.nativeManaged.enabled", "true");
			System.setProperty("ghidra.db.nativeTable.enabled", "true");
			UniversalIdGenerator.initialize();
			if ("transaction".equals(phase)) transaction(store);
			else if ("reopen".equals(phase)) reopen(store);
			else if ("reload".equals(phase)) reload(store);
			else throw new IllegalArgumentException("unknown phase " + phase);
			System.out.println("BTREE_LIFECYCLE_PHASE PASS phase=" + phase + " impl=NATIVE pins=0");
		}

		private static void reopen(Path store) throws Exception {
			try (Session session = Session.openFile(store.resolve("associated.bf"))) {
				verify(session.db, 2);
				checkpoint(session.db, 2);
			}
		}

		private static void reload(Path store) throws Exception {
			try (Session session = Session.openManaged(store)) {
				DBHandle db = session.db;
				verify(db, 2);
				RecordIterator stale = db.getTable(FIXED).iterator();
				assertTrue(stale.hasNext());
				long tx = db.startTransaction();
				try {
					assertTrue(db.getTable(FIXED).deleteRecord(1));
					assertFalse("delete must dirty the reopened store",
						db.getBufferMgr().atCheckpoint());
				}
				finally { db.endTransaction(tx, false); }
				assertFalse("rollback reload must reset native storage",
					db.getTable(FIXED).hasNativeStorageForTest());
				verify(db, 2);
				assertInvalid(stale);
				checkpoint(db, 2);
			}
		}

		private static void mutate(DBHandle db, int generation) throws Exception {
			long tx = db.startTransaction();
			try {
				Table fixed = db.getTable(FIXED);
				for (int key = 0; key < FIXED_COUNT; key++) {
					if (generation == 2 && key % 3 == 0) {
						assertTrue(fixed.deleteRecord(key));
					}
					else if (generation == 1 || key % 5 == 0) {
						fixed.putRecord(fixedRecord(key, generation));
					}
				}
				Table variable = db.getTable(VARIABLE);
				for (long key : VARIABLE_KEYS) {
					if (generation == 2 && (key == 200 || key == 700)) {
						assertTrue(variable.deleteRecord(key));
					}
					else {
						variable.putRecord(variableRecord(key, generation));
					}
				}
			}
			finally { db.endTransaction(tx, true); }
		}

		private static DBRecord fixedRecord(int key, int generation) {
			DBRecord record = FIXED_SCHEMA.createRecord(key);
			record.setIntValue(0, key * 31 + generation);
			return record;
		}

		private static DBRecord variableRecord(long key, int generation) throws Exception {
			DBRecord record = VARIABLE_SCHEMA.createRecord(key);
			int target = (key == 400 && generation == 2) || key == 500 || key == 700 ? 239 : 238;
			record.setString(0, "generation-" + generation + "-key-" + key);
			byte[] bytes = { (byte) key, (byte) generation, 0, (byte) 0xff };
			record.setBinaryData(1, bytes);
			record.setString(2, generation == 1 ? null : "sparse-" + key);
			record.setBinaryData(3, generation == 1 ? new byte[0] : bytes);
			int base = DBRecordCodec.encode(VARIABLE_SCHEMA, record).length;
			assertTrue(base <= target);
			record.setString(0, record.getString(0) + "x".repeat(target - base));
			assertEquals(target, DBRecordCodec.encode(VARIABLE_SCHEMA, record).length);
			return record;
		}
		private static void checkpoint(DBHandle db, int generation) throws Exception {
			assertTrue(db.getBufferMgr().atCheckpoint());
			assertEquals("checkpoint must have zero native pins", 0,
				db.getBufferMgr().getLockCount());
			verify(db, generation);
		}

		/** Call immediately after a transaction terminal, before any new read. */
		private static void assertTerminalPins(DBHandle db) {
			assertEquals("terminal must have zero native pins", 0,
				db.getBufferMgr().getLockCount());
		}

		private static void verify(DBHandle db, int generation) throws Exception {
			assertTrue(db.getBufferMgr().getNativeHandle() != 0);
			for (Table table : db.getTables()) {
				if (FIXED.equals(table.getName()) || VARIABLE.equals(table.getName())) {
					table.hasRecord(Long.MIN_VALUE);
					assertTrue("production native table required for " + table.getName(),
						table.hasNativeStorageForTest());
					assertArrayEquals(new int[] { 0 }, table.getIndexedColumns());
					assertTrue(table.getRootBufferIdForTest() >= 0);
					assertTrue("native consistency failed for " + table.getName(),
						table.isConsistent(TaskMonitor.DUMMY));
				}
			}
			Table fixed = db.getTable(FIXED);
			int expectedFixed = generation == 1 ? FIXED_COUNT : FIXED_COUNT - 54;
			assertEquals(expectedFixed, fixed.getRecordCount());
			assertEquals(FIXED_COUNT - 1, fixed.getMaxKey());
			assertTrue(fixed.getStatistics().interiorNodeCnt > 0);
			for (int key = 0; key < FIXED_COUNT; key++) {
				DBRecord actual = fixed.getRecord(key);
				if (generation == 2 && key % 3 == 0) {
					assertNull(actual);
					assertFalse(fixed.hasRecord(key));
					continue;
				}
				assertEquals(fixedRecord(key, generation == 1 || key % 5 == 0 ? generation : 1), actual);
				assertTrue(fixed.hasRecord(key));
				assertEquals(key * 31 + (generation == 1 || key % 5 == 0 ? generation : 1),
					fixed.getRecord(key).getIntValue(0));
				assertTrue(indexContains(fixed, actual));
			}
			Table variable = db.getTable(VARIABLE);
			assertEquals(generation == 1 ? 8 : 6, variable.getRecordCount());
			assertEquals(800, variable.getMaxKey());
			assertEquals("unexpected indirect variable-record count", 2,
				variable.getStatistics().chainedBufferCnt);
			for (long key : VARIABLE_KEYS) {
				DBRecord actual = variable.getRecord(key);
				if (generation == 2 && (key == 200 || key == 700)) {
					assertNull(actual);
					assertFalse(variable.hasRecord(key));
					continue;
				}
				assertEquals(variableRecord(key, generation), actual);
				assertTrue(indexContains(variable, actual));
			}
			assertEquals(0, db.getBufferMgr().getLockCount());
		}


		private static void assertInvalid(RecordIterator iterator) {
			try {
				iterator.hasNext();
				fail("stale cursor remained usable");
			}
			catch (IOException | IllegalStateException expected) {
				// ClosedException extends IOException; stale native handles also fail closed.
			}
		}
		private static boolean indexContains(Table table, DBRecord record) throws Exception {
			java.lang.reflect.Field field = Table.class.getDeclaredField("secondaryIndexes");
			field.setAccessible(true);
			IntObjectHashtable<?> indexes = (IntObjectHashtable<?>) field.get(table);
			IndexTable index = (IndexTable) indexes.get(0);
			assertNotNull("missing secondary index", index);
			return Arrays.asList(index.findPrimaryKeys(record.getField(0)))
				.contains(record.getKeyField());
		}

		private record State(int fixedRoot, int variableRoot, int fixedCount, int variableCount,
				long fixedMax, long variableMax) {
			static State capture(DBHandle db) {
				return new State(db.getTable(FIXED).getRootBufferIdForTest(),
					db.getTable(VARIABLE).getRootBufferIdForTest(), db.getTable(FIXED).getRecordCount(),
					db.getTable(VARIABLE).getRecordCount(), db.getTable(FIXED).getMaxKey(),
					db.getTable(VARIABLE).getMaxKey());
			}
			void compare(DBHandle db) {
				assertEquals(this, capture(db));
			}
		}

		private static final class Session implements AutoCloseable {
			final DBHandle db;
			final BufferFile file;

			private Session(DBHandle db, BufferFile file) {
				this.db = db;
				this.file = file;
			}
			static Session create(Path store) throws Exception {
				StoreFiles files = new StoreFiles(store.toFile(), true);
				DBHandle db = new DBHandle(1024, 4 * 1024 * 1024);
				LocalManagedBufferFile file = new LocalManagedBufferFile(1024, files, -1);
				files.creating = false;
				try {
					db.saveAs(file, true, null);
					return new Session(db, file);
				}
				catch (Exception e) {
					try { db.close(); }
					finally { file.delete(); }
					throw e;
				}
			}
			static Session openManaged(Path store) throws Exception {
				StoreFiles files = new StoreFiles(store.toFile(), false);
				LocalManagedBufferFile file = new LocalManagedBufferFile(files, true, -1, -1);
				return new Session(new DBHandle(file), file);
			}
			static Session openFile(Path path) throws Exception {
				LocalBufferFile file = new LocalBufferFile(path.toFile(), true);
				return new Session(new DBHandle(file), file);
			}
			@Override
			public void close() throws Exception {
				try { db.close(); }
				finally { file.close(); }
			}
		}

		private static final class StoreFiles extends DummyBufferFileMgr {
			private boolean creating;
			StoreFiles(File dir, boolean creating) {
				super(dir, "managed", false, false);
				this.creating = creating;
			}
			@Override
			public int getCurrentVersion() {
				if (creating) return 0;
				File[] files = dir.listFiles((d, name) -> name.matches("managed\\d+\\.bf"));
				int version = 0;
				if (files != null) {
					for (File file : files) version = Math.max(version,
						Integer.parseInt(file.getName().substring("managed".length(),
							file.getName().length() - 3)));
				}
				return version;
			}
		}

		private static void transaction(Path store) throws Exception {
			RecordIterator stale;
			try (Session session = Session.create(store)) {
				DBHandle db = session.db;
				long tx = db.startTransaction();
				try {
					db.createTable(FIXED, FIXED_SCHEMA, new int[] { 0 });
					db.createTable(VARIABLE, VARIABLE_SCHEMA, new int[] { 0 });
				}
				finally { db.endTransaction(tx, true); }
				mutate(db, 1);
				assertTerminalPins(db);
				checkpoint(db, 1);
				verify(db, 1);
				State before = State.capture(db);
				stale = db.getTable(FIXED).iterator();
				assertTrue(stale.hasNext());
				mutate(db, 2);
				assertTerminalPins(db);
				checkpoint(db, 2);
				verify(db, 2);
				State after = State.capture(db);
				assertTrue(db.undo());
				assertTerminalPins(db);
				checkpoint(db, 1);
				verify(db, 1);
				before.compare(db);
				assertInvalid(stale);
				assertTrue(db.redo());
				assertTerminalPins(db);
				checkpoint(db, 2);
				verify(db, 2);
				after.compare(db);
				assertInvalid(stale);
				db.save("Task 11 lifecycle", null, null);
				assertTerminalPins(db);
				checkpoint(db, 2);
			}
			assertInvalid(stale);
			try (Session session = Session.openManaged(store)) {
				verify(session.db, 2);
				RecordIterator staleReload = session.db.getTable(VARIABLE).iterator();
				assertTrue(staleReload.hasNext());
				session.db.close();
				assertInvalid(staleReload);
			}
			// Session.close tolerates the already-closed DBHandle.
			try (Session session = Session.openManaged(store)) {
				DBHandle db = session.db;
				long handle = db.getBufferMgr().getNativeHandle();
				db.saveAs(store.resolve("independent.bf").toFile(), false, null);
				assertTrue(db.getBufferMgr().getNativeHandle() != 0);
				verify(db, 2);
				try (Session copy = Session.openFile(store.resolve("independent.bf"))) {
					verify(copy.db, 2);
					long copyTx = copy.db.startTransaction();
					try { copy.db.getTable(FIXED).putRecord(fixedRecord(0, 9)); }
					finally { copy.db.endTransaction(copyTx, true); }
				}
				verify(db, 2);
				assertTrue(db.getBufferMgr().getNativeHandle() == handle);
				db.saveAs(store.resolve("associated.bf").toFile(), true, null);
				assertTrue(db.getBufferMgr().getNativeHandle() != handle);
				for (Table table : db.getTables()) {
					if (FIXED.equals(table.getName()) || VARIABLE.equals(table.getName())) {
						assertFalse(table.hasNativeStorageForTest());
						table.hasRecord(0);
						assertTrue(table.hasNativeStorageForTest());
					}
				}
				verify(db, 2);
				checkpoint(db, 2);
			}
		}
	}
}

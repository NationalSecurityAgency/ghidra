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

	@Test
	public void javaAndNativeExchangePersistedFixedTables() throws Exception {
		String driver = System.getProperty("l1.btree.driver");
		String classpath = System.getProperty(CLASSPATH);
		Assume.assumeTrue("real-mode runner supplies driver/classpath", driver != null && classpath != null);
		Path classes = temporary.newFolder("driver-classes").toPath();
		int compile = ToolProvider.getSystemJavaCompiler().run(null, null, null,
			"-nowarn", "-cp", classpath, "-d", classes.toString(), driver);
		assertEquals("driver compilation failed", 0, compile);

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
	}

	@Test
	public void javaAndNativeExchangePersistedVariableSparseTables() throws Exception {
		String driver = System.getProperty("l1.btree.driver");
		String classpath = System.getProperty(CLASSPATH);
		Assume.assumeTrue("real-mode runner supplies driver/classpath", driver != null && classpath != null);
		Path classes = temporary.newFolder("variable-driver-classes").toPath();
		int compile = ToolProvider.getSystemJavaCompiler().run(null, null, null,
			"-nowarn", "-cp", classpath, "-d", classes.toString(), driver);
		assertEquals("driver compilation failed", 0, compile);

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
	}

	@Test
	public void nativeTransactionsUndoRedoSaveAndSaveAsInvalidateCursors() throws Exception {
		assertRealDriverAvailable();
		Path classes = compileDriver("transaction-driver");
		Path store = temporary.newFolder("transaction-store").toPath();
		runDriver(classes, store, "transaction");
		runDriver(classes, store, "reopen");
		System.out.println("BTREE_LIFECYCLE PASS transactions=undo-redo saveAs=independent-associated cursors=invalid");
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
			System.getProperty("l1.btree.lifecycleDriver"));
		assertEquals("driver compilation failed", 0, compile);
		return classes;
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
					"codec=DBRecordCodec sparseColumns=2,3"));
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
			assertEquals("checkpoint must have zero native pins", 0, db.getBufferMgr().getLockCount());
			verify(db, generation);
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
				checkpoint(db, 1);
				verify(db, 1);
				State before = State.capture(db);
				stale = db.getTable(FIXED).iterator();
				assertTrue(stale.hasNext());
				mutate(db, 2);
				checkpoint(db, 2);
				verify(db, 2);
				State after = State.capture(db);
				assertTrue(db.undo());
				checkpoint(db, 1);
				verify(db, 1);
				before.compare(db);
				assertInvalid(stale);
				assertTrue(db.redo());
				checkpoint(db, 2);
				verify(db, 2);
				after.compare(db);
				assertInvalid(stale);
				db.save("Task 11 lifecycle", null, null);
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

// Fixed-schema Java/native disk cross-open driver. One phase per JVM; never
// toggle the native switches within a process. Run through NativeTablePersistenceTest.
package db;

import java.io.File;
import java.nio.file.Files;

import db.buffers.BufferFile;
import db.buffers.BufferMgr;
import db.buffers.DummyBufferFileMgr;
import db.buffers.LocalManagedBufferFile;
import ghidra.util.UniversalIdGenerator;

/** Test-only fixed-schema B+1 disk compatibility harness. */
public class BTreeCrossOpenDriver {
	private static final int COUNT = 10_000;
	private static final int APPEND_COUNT = 1_000;
	private static final String[] TABLES = { "FixedInt", "FixedIntShort" };

	public static void main(String[] args) throws Exception {
		if (args.length != 3) {
			throw new IllegalArgumentException("usage: BTreeCrossOpenDriver <gbf> <phase> <java|native>");
		}
		UniversalIdGenerator.initialize();
		File file = new File(args[0]);
		Files.createDirectories(file.toPath());
		String phase = args[1];
		boolean nativeMode = Boolean.parseBoolean(args[2]);
		System.setProperty("ghidra.db.nativeBufferMgr.enabled", Boolean.toString(nativeMode));
		System.setProperty("ghidra.db.nativeManaged.enabled", Boolean.toString(nativeMode));
		System.setProperty("ghidra.db.nativeTable.enabled", Boolean.toString(nativeMode));

		boolean write = "java-write".equals(phase) || "native-write".equals(phase);
		StoreFiles files = new StoreFiles(file, write);
		DBHandle db;
		BufferFile bufferFile;
		if (write) {
			db = new DBHandle(1024, 4 * 1024 * 1024);
			bufferFile = new LocalManagedBufferFile(db.getBufferSize(), files, -1);
		}
		else {
			bufferFile = new LocalManagedBufferFile(files, true, -1, -1);
			db = new DBHandle(bufferFile);
		}
		// Construction creates store1.bf while the manager must still report
		// version 0; afterwards pre-save and reopen must resolve that real file.
		files.creating = false;
		try {
			switch (phase) {
				case "java-write", "native-write" -> write(db, bufferFile, nativeMode);
				case "java-mutate" -> mutate(db, nativeMode, 19, 23);
				case "native-mutate" -> mutate(db, nativeMode, 17, 13);
				case "java-verify" -> verify(db, nativeMode, 17, 13);
				case "native-verify" -> verify(db, nativeMode, 19, 23);
				default -> throw new IllegalArgumentException("unknown phase: " + phase);
			}
		}
		finally {
			db.close();
			bufferFile.close();
		}
		System.out.println("BTREE_PHASE PASS phase=" + phase + " impl=" +
			(nativeMode ? "NATIVE" : "JAVA") + " tables=" + TABLES.length + " records=" + COUNT);
	}

	private static void write(DBHandle db, BufferFile bufferFile, boolean nativeMode)
			throws Exception {
		long tx = db.startTransaction();
		try {
			for (String name : TABLES) {
				db.createTable(name, schema(name));
			}
		}
		finally {
			db.endTransaction(tx, true);
		}
		update(db, nativeMode, 0, COUNT, 1);
		db.saveAs(bufferFile, true, null);
		verifyCreated(db, nativeMode, COUNT);
	}

	private static void mutate(DBHandle db, boolean nativeMode, int updateMod, int deleteMod)
			throws Exception {
		assertMode(db, nativeMode);
		long tx = db.startTransaction();
		try {
			for (int key = 0; key < COUNT; key++) {
				for (String name : TABLES) {
					Table table = db.getTable(name);
					if (key % deleteMod == 0) {
						if (!table.deleteRecord(key)) {
							throw new AssertionError(name + " missing delete key " + key);
						}
					}
					else if (key % updateMod == 0) {
						table.putRecord(record(name, key, 2));
					}
				}
			}
			for (int key = COUNT; key < COUNT + APPEND_COUNT; key++) {
				for (String name : TABLES) {
					db.getTable(name).putRecord(record(name, key, 3));
				}
			}
		}
		finally {
			db.endTransaction(tx, true);
		}
		save(db);
	}

	private static void verify(DBHandle db, boolean nativeMode, int updateMod, int deleteMod)
			throws Exception {
		assertMode(db, nativeMode);
		int end = COUNT + APPEND_COUNT;
		for (String name : TABLES) {
			Table table = db.getTable(name);
			int expected = 0;
			for (int key = 0; key < end; key++) {
				boolean deleted = key < COUNT && key % deleteMod == 0;
				DBRecord actual = table.getRecord(key);
				if (deleted) {
					if (actual != null || table.hasRecord(key)) {
						throw new AssertionError(name + " deleted key survived: " + key);
					}
					continue;
				}
				DBRecord wanted = record(name, key,
					key >= COUNT ? 3 : key % updateMod == 0 ? 2 : 1);
				if (actual == null || !wanted.equals(actual) || !table.hasRecord(key)) {
					throw new AssertionError(name + " record mismatch at " + key +
						" expected=" + wanted + " actual=" + actual);
				}
				expected++;
			}
			if (table.getRecordCount() != expected || table.getRootBufferIdForTest() < 0) {
				throw new AssertionError(name + " count/root mismatch count=" + table.getRecordCount() +
					" expected=" + expected + " root=" + table.getRootBufferIdForTest());
			}
		}
	}

	private static void verifyCreated(DBHandle db, boolean nativeMode, int end) throws Exception {
		assertMode(db, nativeMode);
		for (String name : TABLES) {
			Table table = db.getTable(name);
			for (int key = 0; key < end; key++) {
				if (!record(name, key, 1).equals(table.getRecord(key))) {
					throw new AssertionError(name + " created record mismatch at " + key);
				}
			}
		}
	}

	private static void update(DBHandle db, boolean nativeMode, int start, int end, int value)
			throws Exception {
		long tx = db.startTransaction();
		try {
			for (int key = start; key < end; key++) {
				for (String name : TABLES) {
					db.getTable(name).putRecord(record(name, key, value));
				}
			}
		}
		finally {
			db.endTransaction(tx, true);
		}
	}

	private static void save(DBHandle db) throws Exception {
		db.save("B+1 fixed cross-open", null, null);
		if (db.getBufferMgr().isChanged()) {
			throw new AssertionError("database still dirty after save");
		}
	}

	private static void assertMode(DBHandle db, boolean nativeMode) throws Exception {
		BufferMgr bmgr = db.getBufferMgr();
		if ((bmgr.getNativeHandle() != 0) != nativeMode) {
			throw new AssertionError("unexpected BufferMgr implementation");
		}
		for (String name : TABLES) {
			Table table = db.getTable(name);
			// save()/saveAs() deliberately reset storage after replacing the native
			// manager handle; a real operation performs the lazy re-selection.
			table.hasRecord(Long.MIN_VALUE);
			if (table.hasNativeStorageForTest() != nativeMode) {
				throw new AssertionError("unexpected table implementation for " + name);
			}
		}
	}

	private static class StoreFiles extends DummyBufferFileMgr {
		private boolean creating;

		StoreFiles(File dir, boolean creating) {
			super(dir, "store", false, false);
			this.creating = creating;
		}

		@Override
		public int getCurrentVersion() {
			if (creating) {
				return 0;
			}
			int latest = 0;
			File[] stores = dir.listFiles((d, name) -> name.matches("store\\d+\\.bf"));
			if (stores == null || stores.length == 0) {
				return 0;
			}
			for (File store : stores) {
				latest = Math.max(latest, Integer.parseInt(
					store.getName().substring(5, store.getName().length() - 3)));
			}
			return latest;
		}
	}

	private static Schema schema(String name) {
		if ("FixedInt".equals(name)) {
			return new Schema(0, LongField.INSTANCE, "Key",
				new Field[] { IntField.INSTANCE }, new String[] { "value" });
		}
		return new Schema(0, LongField.INSTANCE, "Key",
			new Field[] { IntField.INSTANCE, ShortField.INSTANCE },
			new String[] { "value", "small" });
	}

	private static DBRecord record(String name, long key, int value) {
		DBRecord record = schema(name).createRecord(key);
		record.setIntValue(0, (int) key * 31 + value);
		if (schema(name).getFieldCount() > 1) {
			record.setShortValue(1, (short) key);
		}
		return record;
	}
}

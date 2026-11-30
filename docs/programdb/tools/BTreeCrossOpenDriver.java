// Fixed- and variable-schema Java/native disk cross-open driver. One phase per
// JVM; never toggle the native switches within a process. Run through
// NativeTablePersistenceTest.
package db;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Arrays;

import db.buffers.BufferFile;
import db.buffers.BufferMgr;
import db.buffers.DummyBufferFileMgr;
import db.buffers.LocalManagedBufferFile;
import ghidra.util.UniversalIdGenerator;

/** Test-only fixed- and variable-schema B+1/B+2 disk compatibility harness. */
public class BTreeCrossOpenDriver {
	private static final int COUNT = 10_000;
	private static final int APPEND_COUNT = 1_000;
	private static final String[] TABLES = { "FixedInt", "FixedIntShort" };
	private static final String VARIABLE_TABLE = "VariableSparse";
	private static final long[] VARIABLE_KEYS = { 100, 200, 300, 400, 500, 600, 700, 1000 };
	private static final long[] VARIABLE_APPEND_KEYS = { 800, 900 };
	private static final Schema VARIABLE_SCHEMA = new Schema(0, LongField.INSTANCE, "Key",
		new Field[] { StringField.INSTANCE, BinaryField.INSTANCE,
			StringField.INSTANCE, BinaryField.INSTANCE },
		new String[] { "text", "bytes", "sparseText", "sparseBytes" }, new int[] { 2, 3 });
	private static final String UNICODE = "h\u00e9llo \u6f22\u5b57 \ud83d\ude80";
	private static final byte[] BINARY = { 0, 1, (byte) 0x80, (byte) 0xff, 0 };

	public static void main(String[] args) throws Exception {
		if (args.length != 4) {
			throw new IllegalArgumentException(
				"usage: BTreeCrossOpenDriver <gbf> <phase> <java|native> <fixed|variable>");
		}
		UniversalIdGenerator.initialize();
		File file = new File(args[0]);
		Files.createDirectories(file.toPath());
		String phase = args[1];
		boolean nativeMode = Boolean.parseBoolean(args[2]);
		String dataset = args[3];
		if (!"fixed".equals(dataset) && !"variable".equals(dataset)) {
			throw new IllegalArgumentException("unknown dataset: " + dataset);
		}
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
				case "java-write", "native-write" -> {
					if ("fixed".equals(dataset)) {
						writeFixed(db, bufferFile, nativeMode);
					}
					else {
						writeVariable(db, bufferFile, nativeMode);
					}
				}
				case "java-mutate" -> mutate(db, nativeMode, dataset, 19, 23, 3);
				case "native-mutate" -> mutate(db, nativeMode, dataset, 17, 13, 2);
				case "java-verify" -> verify(db, nativeMode, dataset, 17, 13, 2);
				case "native-verify" -> verify(db, nativeMode, dataset, 19, 23, 3);
				default -> throw new IllegalArgumentException("unknown phase: " + phase);
			}
		}
		finally {
			db.close();
			bufferFile.close();
		}
		System.out.println("BTREE_PHASE PASS phase=" + phase + " impl=" +
			(nativeMode ? "NATIVE" : "JAVA") + " dataset=" + dataset +
			("fixed".equals(dataset) ? " tables=" + TABLES.length + " records=" + COUNT :
				" table=" + VARIABLE_TABLE + " records=" + VARIABLE_KEYS.length + "->" +
					(VARIABLE_KEYS.length - 1 + VARIABLE_APPEND_KEYS.length)));
	}

	private static void writeFixed(DBHandle db, BufferFile bufferFile, boolean nativeMode)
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

	private static void mutate(DBHandle db, boolean nativeMode, String dataset, int updateMod,
			int deleteMod, int generation) throws Exception {
		assertMode(db, nativeMode, dataset);
		if ("variable".equals(dataset)) {
			mutateVariable(db, nativeMode, generation);
			return;
		}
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
		save(db, "B+1 fixed cross-open");
	}

	private static void verify(DBHandle db, boolean nativeMode, String dataset, int updateMod,
			int deleteMod, int generation) throws Exception {
		assertMode(db, nativeMode, dataset);
		if ("variable".equals(dataset)) {
			verifyVariable(db, nativeMode, generation);
			return;
		}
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

	private static void writeVariable(DBHandle db, BufferFile bufferFile, boolean nativeMode)
			throws Exception {
		assertSchemaSupported();
		int directLimit = ((db.getBufferSize() - 13) >> 2) - 13;
		if (directLimit != 238) {
			throw new AssertionError("unexpected variable direct/indirect boundary: " + directLimit);
		}
		long tx = db.startTransaction();
		try {
			db.createTable(VARIABLE_TABLE, VARIABLE_SCHEMA);
		}
		finally {
			db.endTransaction(tx, true);
		}
		Table table = db.getTable(VARIABLE_TABLE);
		tx = db.startTransaction();
		try {
			for (long key : VARIABLE_KEYS) {
				putVariable(table, key, 1);
			}
		}
		finally {
			db.endTransaction(tx, true);
		}
		db.saveAs(bufferFile, true, null);
		if (db.getBufferMgr().isChanged()) {
			throw new AssertionError("variable database still dirty after saveAs");
		}
		assertMode(db, nativeMode, "variable");
		verifyVariable(db, nativeMode, 1);
		System.out.println("BTREE_VARIABLE BOUNDARY PASS table=" + VARIABLE_TABLE +
			" directBody=238 indirectBody=239 directLimit=" + directLimit +
			" indexedBody=4096 codec=DBRecordCodec sparseColumns=2,3");
	}

	private static void mutateVariable(DBHandle db, boolean nativeMode, int generation)
			throws Exception {
		long tx = db.startTransaction();
		try {
			Table table = db.getTable(VARIABLE_TABLE);
			// Key 600 changes direct->indirect in both directions, while key 500
			// changes indirect->direct. Key 400 also grows in the native direction.
			// Key 700 is deleted while indirect. The 200/300 updates replace sparse
			// index sets, including transitions between empty and null.
			// Key 1000 rewrites a multi-data-node indexed chain in the opposite backend.
			for (long key : new long[] { 200, 300, 400, 500, 600, 1000 }) {
				putVariable(table, key, generation);
			}
			if (!table.deleteRecord(700)) {
				throw new AssertionError("missing indirect delete key 700");
			}
			for (long key : VARIABLE_APPEND_KEYS) {
				putVariable(table, key, 4);
			}
		}
		finally {
			db.endTransaction(tx, true);
		}
		save(db, "B+2 variable sparse cross-open");
		verifyVariable(db, nativeMode, generation);
	}

	private static void verifyVariable(DBHandle db, boolean nativeMode, int generation)
			throws Exception {
		assertMode(db, nativeMode, "variable");
		Table table = db.getTable(VARIABLE_TABLE);
		int expectedCount = generation == 1 ? VARIABLE_KEYS.length :
			VARIABLE_KEYS.length - 1 + VARIABLE_APPEND_KEYS.length;
		for (long key : VARIABLE_KEYS) {
			DBRecord actual = table.getRecord(key);
			if (key == 700 && generation != 1) {
				assertVariableMissing(table, actual, key);
				continue;
			}
			assertVariableRecord(table, actual, key, generation);
		}
		for (long key : VARIABLE_APPEND_KEYS) {
			if (generation == 1) {
				assertVariableMissing(table, table.getRecord(key), key);
			}
			else {
				assertVariableRecord(table, table.getRecord(key), key, 4);
			}
		}
		if (table.getRecordCount() != expectedCount || table.getRootBufferIdForTest() < 0) {
			throw new AssertionError(VARIABLE_TABLE + " count/root mismatch count=" +
				table.getRecordCount() + " expected=" + expectedCount +
				" root=" + table.getRootBufferIdForTest());
		}
	}

	private static void assertVariableMissing(Table table, DBRecord actual, long key) throws Exception {
		if (actual != null || table.hasRecord(key)) {
			throw new AssertionError(VARIABLE_TABLE + " deleted/absent key survived: " + key);
		}
	}

	private static void assertVariableRecord(Table table, DBRecord actual, long key, int generation)
			throws Exception {
		DBRecord expected = variableRecord(key, generation);
		assertEncodedLength(expected, boundaryLength(key, generation));
		if (actual == null || actual.getKey() != key || !table.hasRecord(key)) {
			throw new AssertionError(VARIABLE_TABLE + " missing/wrong key " + key);
		}
		for (int col = 0; col < VARIABLE_SCHEMA.getFieldCount(); col++) {
			Field wanted = expected.getFieldValue(col);
			Field got = actual.getFieldValue(col);
			if (!wanted.equals(got) || wanted.isNull() != got.isNull()) {
				throw new AssertionError(VARIABLE_TABLE + " key=" + key + " col=" + col +
					" expected=" + wanted + " null=" + wanted.isNull() +
					" actual=" + got + " null=" + got.isNull());
			}
			if (col == 0 || col == 2) {
				if (!java.util.Objects.equals(expected.getString(col), actual.getString(col))) {
					throw new AssertionError(VARIABLE_TABLE + " string mismatch key=" + key + " col=" + col);
				}
			}
			else if (!Arrays.equals(expected.getBinaryData(col), actual.getBinaryData(col))) {
				throw new AssertionError(VARIABLE_TABLE + " binary mismatch key=" + key + " col=" + col);
			}
		}
	}

	private static int boundaryLength(long key, int generation) {
		if (key == 400) {
			return generation == 2 ? 239 : 238;
		}
		if (key == 500) {
			return generation == 1 ? 239 : 238;
		}
		if (key == 700 || key == 800) {
			return 239;
		}
		if (key == 600) {
			return generation == 1 ? -1 : 239;
		}
		if (key == 900 && generation == 4) {
			return 238;
		}
		if (key == 1000) {
			return generation == 3 ? 8192 : 4096;
		}
		return -1;
	}

	private static void putVariable(Table table, long key, int generation) throws Exception {
		DBRecord record = variableRecord(key, generation);
		assertEncodedLength(record, boundaryLength(key, generation));
		table.putRecord(record);
	}

	private static void assertEncodedLength(DBRecord record, int boundary) throws Exception {
		byte[] body = DBRecordCodec.encode(VARIABLE_SCHEMA, record);
		if (body.length != record.length()) {
			throw new AssertionError("codec/record length mismatch key=" + record.getKey());
		}
		if (boundary >= 0 && body.length != boundary) {
			throw new AssertionError("codec boundary mismatch key=" + record.getKey() +
				" expected=" + boundary + " actual=" + body.length);
		}
	}

	private static DBRecord variableRecord(long key, int generation) throws Exception {
		DBRecord record = VARIABLE_SCHEMA.createRecord(key);
		switch ((int) key) {
			case 100 -> { /* all four fields retain explicit null state */ }
			case 200 -> {
				if (generation == 1) {
					setVariable(record, "", new byte[0], "", new byte[0]);
				}
				else if (generation == 2) {
					setVariable(record, "native-" + UNICODE, BINARY, null, new byte[] { 0, (byte) 0x80 });
				}
				else {
					setVariable(record, "", new byte[0], "", null);
				}
			}
			case 300 -> {
				if (generation == 1) {
					setVariable(record, UNICODE, BINARY, null, "\u5c3e".getBytes(StandardCharsets.UTF_8));
				}
				else if (generation == 2) {
					setVariable(record, "sparse-order-two", new byte[] { (byte) 0xff, 0 }, "", null);
				}
				else {
					setVariable(record, "sparse-order-three", new byte[] { 0, (byte) 0x80 },
						"\u5148", new byte[0]);
				}
			}
			case 400 -> {
				if (generation == 2) {
					setBoundary(record, 239, "indirect-\u6f22", new byte[] { 0, (byte) 0xff }, null);
				}
				else {
					setBoundary(record, 238, generation == 1 ? "direct-\u00e9" : "shrunk-\u5148",
						BINARY, generation == 1 ? "both" : "only-two",
						generation == 1 ? new byte[] { 0, (byte) 0x80 } : null);
				}
			}
			case 500 -> {
				if (generation == 1) {
					setBoundary(record, 239, "original-indirect", BINARY, "before");
				}
				else if (generation == 2) {
					setBoundary(record, 238, "native-shrink", new byte[0], "two-only");
				}
				else {
					setBoundary(record, 238, "java-shrink", BINARY, null, new byte[0]);
				}
			}
			case 600 -> {
				if (generation == 1) {
					setVariable(record, "short", new byte[] { 1, 2 }, "left", new byte[] { 3 });
				}
				else if (generation == 2) {
					setBoundary(record, 239, "grow-indirect", new byte[] { (byte) 0x80 }, "two-only");
				}
				else {
					setBoundary(record, 239, "", new byte[0], null, new byte[0]);
				}
			}
			case 700 -> setBoundary(record, 239, "delete-indirect", BINARY, "present");
			case 800 -> setBoundary(record, 239, "append-indirect", new byte[] { 0, (byte) 0xff },
				"append-two");
			case 900 -> setBoundary(record, 238, "append-direct", new byte[0], "");
			case 1000 -> setBoundary(record, boundaryLength(key, generation),
				"indexed-" + generation, new byte[] { 0, (byte) 0xff, 0 }, "present");
			default -> throw new IllegalArgumentException("unexpected variable key " + key);
		}
		return record;
	}

	private static void setVariable(DBRecord record, String text, byte[] bytes, String sparseText,
			byte[] sparseBytes) {
		record.setString(0, text);
		record.setBinaryData(1, bytes);
		record.setString(2, sparseText);
		record.setBinaryData(3, sparseBytes);
	}

	private static void setBoundary(DBRecord record, int target, String text, byte[] bytes,
			String sparseText) throws Exception {
		setBoundary(record, target, text, bytes, sparseText, null);
	}

	private static void setBoundary(DBRecord record, int target, String text, byte[] bytes,
			String sparseText, byte[] sparseBytes) throws Exception {
		setVariable(record, text, bytes, sparseText, sparseBytes);
		int baseLength = DBRecordCodec.encode(VARIABLE_SCHEMA, record).length;
		int padding = target - baseLength;
		if (padding < 0) {
			throw new AssertionError("boundary fixture already exceeds target: " + baseLength);
		}
		// Derive payload size from the production Java codec, not a guessed
		// field/binary payload length. Re-encode to assert the exact body size.
		record.setString(0, text + "x".repeat(padding));
		assertEncodedLength(record, target);
	}

	private static void assertSchemaSupported() {
		if (!DBRecordCodec.isSupported(VARIABLE_SCHEMA) || !VARIABLE_SCHEMA.useLongKeyNodes() ||
			VARIABLE_SCHEMA.isSparseColumn(0) || VARIABLE_SCHEMA.isSparseColumn(1) ||
			!VARIABLE_SCHEMA.isSparseColumn(2) || !VARIABLE_SCHEMA.isSparseColumn(3)) {
			throw new AssertionError("variable schema must use long keys and sparse columns {2,3}");
		}
	}

	private static void verifyCreated(DBHandle db, boolean nativeMode, int end) throws Exception {
		assertMode(db, nativeMode, "fixed");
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

	private static void save(DBHandle db, String name) throws Exception {
		db.save(name, null, null);
		if (db.getBufferMgr().isChanged()) {
			throw new AssertionError("database still dirty after save");
		}
	}

	private static void assertMode(DBHandle db, boolean nativeMode, String dataset) throws Exception {
		BufferMgr bmgr = db.getBufferMgr();
		if ((bmgr.getNativeHandle() != 0) != nativeMode) {
			throw new AssertionError("unexpected BufferMgr implementation");
		}
		String[] names = "variable".equals(dataset) ? new String[] { VARIABLE_TABLE } : TABLES;
		for (String name : names) {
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

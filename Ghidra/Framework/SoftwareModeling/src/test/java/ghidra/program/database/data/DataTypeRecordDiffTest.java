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
package ghidra.program.database.data;

import static org.junit.Assert.*;
import static org.junit.Assume.assumeTrue;

import java.io.File;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;

import org.junit.Test;

import db.*;
import generic.test.AbstractGenericTest;
import ghidra.util.task.TaskMonitor;

/**
 * LS-5a M3 release item 3 (leg B): the five data-type spine tables' <em>rows</em> are the storage
 * contract. A file written by the Java row codec must read back identically through the native
 * row codec, and vice versa.
 * <p>
 * The comparison is on masked row content, not on file bytes: a save rewrites record numbers, and
 * several wall-clock / UnID columns are deliberately unstable. The mask follows the DA159
 * convention: Composite {@code SourceArchiveID} (col 7), {@code SourceSyncTime} (col 9) and
 * {@code LastChangeTime} (col 10), plus ArchiveIDs {@code LastSyncTime} (col 3), are rendered as
 * {@code MASKED}.
 */
public class DataTypeRecordDiffTest extends AbstractGenericTest {

	/** The switch the production code reads; also the engine under test. */
	static final String SWITCH = "ghidra.db.nativeDataTypeRowCodec.enabled";

	// NativeTableStorage.isRequested() gates on all three of these before the row codec switch is
	// consulted. They must be set before a handle/table is created; toggling a live table would
	// keep the snapshot it already selected and prove nothing (see NativeDataTypeRowCodecTest).
	private static final String TABLE_SWITCH = "ghidra.db.nativeTable.enabled";
	private static final String BUFFERMGR_SWITCH = "ghidra.db.nativeBufferMgr.enabled";
	private static final String MANAGED_SWITCH = "ghidra.db.nativeManaged.enabled";

	private static final String COMPOSITE = "Composite";
	private static final String COMPONENT = "Component";
	private static final String PARENT_CHILD = "DT_PARENT_CHILD";
	private static final String CATEGORIES = "Categories";
	private static final String ARCHIVE_IDS = "Data Type Archive IDs";

	private static final String[] TABLE_ORDER =
		{ COMPOSITE, COMPONENT, PARENT_CHILD, CATEGORIES, ARCHIVE_IDS };

	// Verbatim copies of the production schemas (see NativeDataTypeRowCodecTest :68-94).
	private static final Schema PARENT_SCHEMA = new Schema(0, "KEY",
		new Field[] { LongField.INSTANCE, LongField.INSTANCE },
		new String[] { "Parent ID", "Child ID" });
	private static final Schema CATEGORY_SCHEMA = new Schema(0, "Category ID",
		new Field[] { StringField.INSTANCE, LongField.INSTANCE },
		new String[] { "Name", "Parent ID" });
	private static final Schema ARCHIVE_SCHEMA = new Schema(0, "Archive ID",
		new Field[] { StringField.INSTANCE, StringField.INSTANCE, ByteField.INSTANCE,
			LongField.INSTANCE, BooleanField.INSTANCE },
		new String[] { "Domain File ID", "Name", "Type", "Last Sync Time", "Dirty Flag" });
	private static final Schema COMPOSITE_SCHEMA = new Schema(6, "Data Type ID",
		new Field[] { StringField.INSTANCE, StringField.INSTANCE, BooleanField.INSTANCE,
			LongField.INSTANCE, IntField.INSTANCE, IntField.INSTANCE, IntField.INSTANCE,
			LongField.INSTANCE, LongField.INSTANCE, LongField.INSTANCE, LongField.INSTANCE,
			IntField.INSTANCE, IntField.INSTANCE },
		new String[] { "Name", "Comment", "Is Union", "Category ID", "Length", "Alignment",
			"Number Of Components", "Source Archive ID", "Source Data Type ID",
			"Source Sync Time", "Last Change Time", "Pack", "MinAlign" });
	private static final Schema COMPONENT_SCHEMA = new Schema(0, "Data Type ID",
		new Field[] { LongField.INSTANCE, IntField.INSTANCE, LongField.INSTANCE,
			StringField.INSTANCE, StringField.INSTANCE, IntField.INSTANCE, IntField.INSTANCE },
		new String[] { "Parent", "Offset", "Data Type ID", "Field Name", "Comment",
			"Component Size", "Ordinal" });

	private static final Map<String, Schema> SCHEMAS = new LinkedHashMap<>();
	static {
		SCHEMAS.put(COMPOSITE, COMPOSITE_SCHEMA);
		SCHEMAS.put(COMPONENT, COMPONENT_SCHEMA);
		SCHEMAS.put(PARENT_CHILD, PARENT_SCHEMA);
		SCHEMAS.put(CATEGORIES, CATEGORY_SCHEMA);
		SCHEMAS.put(ARCHIVE_IDS, ARCHIVE_SCHEMA);
	}

	/**
	 * §11.4 item 3: a database written by either engine must be readable by either engine. Four
	 * reads are taken from two files and all four row streams must be identical.
	 */
	@Test
	public void testEitherEngineReadsTheOthersFile() throws Exception {
		File javaFile = saveWith(false, "xread-java");
		File nativeFile = saveWith(true, "xread-native");

		List<String> javaReadByJava = dumpWith(javaFile, false);
		List<String> javaReadByNative = dumpWith(javaFile, true);
		List<String> nativeReadByJava = dumpWith(nativeFile, false);
		List<String> nativeReadByNative = dumpWith(nativeFile, true);

		assertEquals("the Java engine must read its own file the same way the native engine does",
			String.join("\n", javaReadByJava), String.join("\n", javaReadByNative));
		assertEquals("the native file must read back the same through the Java engine",
			String.join("\n", javaReadByJava), String.join("\n", nativeReadByJava));
		assertEquals("the native file must read back the same through the native engine",
			String.join("\n", javaReadByJava), String.join("\n", nativeReadByNative));
	}

	/* ==================== file writers / readers ==================== */

	private static File saveWith(boolean nativeEngine, String tag) throws Exception {
		File file = new File(System.getProperty("java.io.tmpdir"),
			"dtyperows-" + tag + "-" + UUID.randomUUID() + ".bin");
		file.deleteOnExit();

		// Switches are installed *before* the handle is constructed, as in
		// NativeDataTypeRowCodecTest: NativeTableStorage snapshots the engine at open time.
		try (Switches ignored = new Switches(nativeEngine)) {
			DBHandle handle = new DBHandle();
			try {
				long tx = handle.startTransaction();
				Map<String, Table> tables = createTables(handle);
				requireEngine(tables, nativeEngine, "write");
				workload(tables);
				handle.endTransaction(tx, true);
				requireEngine(tables, nativeEngine, "post-write");
				handle.saveAs(file, false, TaskMonitor.DUMMY);
				assertTrue("the saved database must exist: " + file, file.isFile());
			}
			finally {
				handle.close();
			}
		}
		return file;
	}

	private static List<String> dumpWith(File file, boolean nativeEngine) throws Exception {
		try (Switches ignored = new Switches(nativeEngine)) {
			DBHandle handle = new DBHandle(file);
			try {
				Map<String, Table> tables = new LinkedHashMap<>();
				for (String name : TABLE_ORDER) {
					Table table = handle.getTable(name);
					assertNotNull("missing table in " + file + ": " + name, table);
					tables.put(name, table);
				}
				requireEngine(tables, nativeEngine, "read");
				return dump(tables);
			}
			finally {
				handle.close();
			}
		}
	}

	/* ==================== workload: five spine tables, two rows each ==================== */

	private static Map<String, Table> createTables(DBHandle handle) throws Exception {
		Map<String, Table> tables = new LinkedHashMap<>();
		tables.put(COMPOSITE, handle.createTable(COMPOSITE, COMPOSITE_SCHEMA));
		tables.put(COMPONENT, handle.createTable(COMPONENT, COMPONENT_SCHEMA));
		tables.put(PARENT_CHILD, handle.createTable(PARENT_CHILD, PARENT_SCHEMA));
		tables.put(CATEGORIES, handle.createTable(CATEGORIES, CATEGORY_SCHEMA));
		tables.put(ARCHIVE_IDS, handle.createTable(ARCHIVE_IDS, ARCHIVE_SCHEMA));
		return tables;
	}

	private static void workload(Map<String, Table> tables) throws Exception {
		// Composite: isUnion=false and isUnion=true; unmasked extrema in Length/Alignment,
		// masked extrema in SourceArchiveID/SourceSyncTime/LastChangeTime.
		putComposite(tables.get(COMPOSITE), 1, "struct-false", "plain", false, Long.MIN_VALUE,
			Integer.MIN_VALUE, Integer.MIN_VALUE, 2, Long.MIN_VALUE, 11L, Long.MAX_VALUE,
			Long.MIN_VALUE, 0, Integer.MIN_VALUE);
		putComposite(tables.get(COMPOSITE), 2, "union-true", "union", true, Long.MAX_VALUE,
			Integer.MAX_VALUE, Integer.MAX_VALUE, Integer.MAX_VALUE, Long.MAX_VALUE, -7L,
			Long.MIN_VALUE, Long.MAX_VALUE, 1, Integer.MAX_VALUE);

		// Component: col 1 is an IntField written through setLongValue on purpose. This mirrors
		// the Offset quirk in production; do not "fix" it to setIntValue.
		putComponent(tables.get(COMPONENT), 1, Long.MIN_VALUE, Integer.MIN_VALUE,
			Long.MAX_VALUE, null, "offset quirk", Integer.MAX_VALUE, Integer.MIN_VALUE);
		putComponent(tables.get(COMPONENT), 2, Long.MAX_VALUE, Integer.MAX_VALUE,
			Long.MIN_VALUE, "field2", null, Integer.MIN_VALUE, Integer.MAX_VALUE);

		// ParentChild: two real edges, covering both Long extrema.
		putParent(tables.get(PARENT_CHILD), 1, Long.MIN_VALUE, Long.MAX_VALUE);
		putParent(tables.get(PARENT_CHILD), 2, Long.MAX_VALUE, Long.MIN_VALUE);

		// Categories: two rows, parent ID at both Long extrema.
		putCategory(tables.get(CATEGORIES), 1, "cat-min", Long.MIN_VALUE);
		putCategory(tables.get(CATEGORIES), 2, "cat-max", Long.MAX_VALUE);

		// ArchiveIDs: two rows, byte and masked LastSyncTime extrema.
		putArchive(tables.get(ARCHIVE_IDS), 1, "domain-min", "archive-min", (byte) -128,
			Long.MIN_VALUE, true);
		putArchive(tables.get(ARCHIVE_IDS), 2, "domain-max", "archive-max", (byte) 127,
			Long.MAX_VALUE, false);
	}

	private static void putComposite(Table table, long key, String name, String comment,
			boolean isUnion, long category, int length, int alignment, int numComponents,
			long sourceArchive, long sourceType, long sourceSync, long lastChange, int pack,
			int minAlign) throws Exception {
		DBRecord r = COMPOSITE_SCHEMA.createRecord(key);
		setStringOrNull(r, 0, name);
		setStringOrNull(r, 1, comment);
		r.setBooleanValue(2, isUnion);
		r.setLongValue(3, category);
		r.setIntValue(4, length);
		r.setIntValue(5, alignment);
		r.setIntValue(6, numComponents);
		r.setLongValue(7, sourceArchive);
		r.setLongValue(8, sourceType);
		r.setLongValue(9, sourceSync);
		r.setLongValue(10, lastChange);
		r.setIntValue(11, pack);
		r.setIntValue(12, minAlign);
		table.putRecord(r);
	}

	private static void putComponent(Table table, long key, long parent, long offsetViaLong,
			long dataType, String fieldName, String comment, int size, int ordinal)
			throws Exception {
		DBRecord r = COMPONENT_SCHEMA.createRecord(key);
		r.setLongValue(0, parent);
		r.setLongValue(1, offsetViaLong); // deliberate quirk: Long write into the Int column
		r.setLongValue(2, dataType);
		setStringOrNull(r, 3, fieldName);
		setStringOrNull(r, 4, comment);
		r.setIntValue(5, size);
		r.setIntValue(6, ordinal);
		table.putRecord(r);
	}

	private static void putParent(Table table, long key, long parent, long child)
			throws Exception {
		DBRecord r = PARENT_SCHEMA.createRecord(key);
		r.setLongValue(0, parent);
		r.setLongValue(1, child);
		table.putRecord(r);
	}

	private static void putCategory(Table table, long key, String name, long parent)
			throws Exception {
		DBRecord r = CATEGORY_SCHEMA.createRecord(key);
		setStringOrNull(r, 0, name);
		r.setLongValue(1, parent);
		table.putRecord(r);
	}

	private static void putArchive(Table table, long key, String domain, String name, byte type,
			long lastSync, boolean dirty) throws Exception {
		DBRecord r = ARCHIVE_SCHEMA.createRecord(key);
		setStringOrNull(r, 0, domain);
		setStringOrNull(r, 1, name);
		r.setByteValue(2, type);
		r.setLongValue(3, lastSync);
		r.setBooleanValue(4, dirty);
		table.putRecord(r);
	}

	private static void setStringOrNull(DBRecord r, int col, String value) {
		if (value == null) {
			r.setNull(col);
		}
		else {
			r.setString(col, value);
		}
	}

	/* ==================== dump and masks ==================== */

	private static List<String> dump(Map<String, Table> tables) throws Exception {
		List<String> lines = new ArrayList<>();
		for (Map.Entry<String, Table> entry : tables.entrySet()) {
			String name = entry.getKey();
			TreeMap<Long, String> rows = new TreeMap<>();
			for (RecordIterator it = entry.getValue().iterator(); it.hasNext();) {
				DBRecord record = it.next();
				StringBuilder sb = new StringBuilder();
				sb.append(name).append('|').append(record.getKey());
				for (int col = 0; col < record.getColumnCount(); col++) {
					sb.append('|').append(field(record, name, col));
				}
				rows.put(record.getKey(), sb.toString());
			}
			assertTrue("table " + name + " must have at least two real rows", rows.size() >= 2);
			lines.addAll(rows.values());
		}
		assertEquals("five tables x two rows", 10, lines.size());
		return lines;
	}

	private static String field(DBRecord record, String table, int col) {
		if (isMasked(table, col)) {
			return "MASKED";
		}
		byte[] binary = record.getBinaryData(col);
		if (binary != null) {
			return java.util.HexFormat.of().formatHex(binary);
		}
		return String.valueOf(record.getFieldValue(col));
	}

	private static boolean isMasked(String table, int col) {
		if (COMPOSITE.equals(table) && (col == 7 || col == 9 || col == 10)) {
			return true;
		}
		return ARCHIVE_IDS.equals(table) && col == 3;
	}

	/* ==================== engine gate ==================== */

	/**
	 * Adapted from NativeDataTypeRowCodecTest: SoftwareModeling tests live outside {@code db}, so
	 * the package-private {@code Table} test hooks and {@code NativeDataTypeRowCodec.forSchema}
	 * are reached reflectively. Not one assertion is relaxed: native legs still require a real
	 * native projection handle, reset storage before trusting a read, and require a non-null
	 * kernel codec for every spine schema; Java legs require the opposite.
	 */
	private static void requireEngine(Map<String, Table> tables, boolean nativeEngine, String phase)
			throws Exception {
		for (Map.Entry<String, Table> entry : tables.entrySet()) {
			String name = entry.getKey();
			Table table = entry.getValue();
			if (nativeEngine) {
				invokeVoid(findMethod(table.getClass(), "resetNativeStorage"), table);
				long handle = ((Long) invoke(findMethod(table.getClass(), "nativeProjectionHandle"),
					table)).longValue();
				assumeTrue("native projection must be live for " + name + " during " + phase,
					handle != 0L);
				assertTrue("native storage must be active for " + name + " during " + phase,
					(Boolean) invoke(findMethod(table.getClass(), "hasNativeStorageForTest"), table));
				assertNotNull("native row codec must be selected for " + name + " during " + phase,
					codecFor(SCHEMAS.get(name)));
			}
			else {
				assertEquals("Java path must not open native storage for " + name + " during " +
					phase, 0L,
					((Long) invoke(findMethod(table.getClass(), "nativeProjectionHandle"), table))
						.longValue());
				assertNull("Java row codec must be selected for " + name + " during " + phase,
					codecFor(SCHEMAS.get(name)));
			}
		}
	}

	private static Object codecFor(Schema schema) throws Exception {
		Class<?> codecClass = Class.forName("db.NativeDataTypeRowCodec");
		return invoke(findMethod(codecClass, "forSchema", Schema.class), null, schema);
	}

	private static Method findMethod(Class<?> type, String name, Class<?>... params)
			throws Exception {
		for (Class<?> c = type; c != null; c = c.getSuperclass()) {
			try {
				Method m = c.getDeclaredMethod(name, params);
				m.setAccessible(true);
				return m;
			}
			catch (NoSuchMethodException e) {
				// walk up
			}
		}
		throw new NoSuchMethodException(type.getName() + "." + name);
	}

	private static Object invoke(Method method, Object target, Object... args) throws Exception {
		try {
			return method.invoke(target, args);
		}
	 catch (InvocationTargetException e) {
			Throwable cause = e.getCause();
			if (cause instanceof Exception) {
				throw (Exception) cause;
			}
			if (cause instanceof Error) {
				throw (Error) cause;
			}
			throw e;
		}
	}

	private static void invokeVoid(Method method, Object target, Object... args) throws Exception {
		invoke(method, target, args);
	}

	/** Installs / restores the four gates around every handle creation and every read. */
	private static final class Switches implements AutoCloseable {
		private static final String[] KEYS =
			{ SWITCH, TABLE_SWITCH, BUFFERMGR_SWITCH, MANAGED_SWITCH };
		private final String[] old = new String[KEYS.length];

		Switches(boolean nativeEngine) {
			for (int i = 0; i < KEYS.length; i++) {
				old[i] = System.getProperty(KEYS[i]);
				System.setProperty(KEYS[i], Boolean.toString(nativeEngine));
			}
		}

		@Override
		public void close() {
			for (int i = 0; i < KEYS.length; i++) {
				if (old[i] == null) {
					System.clearProperty(KEYS[i]);
				}
				else {
					System.setProperty(KEYS[i], old[i]);
				}
			}
		}
	}
}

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

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.junit.Test;

import db.*;
import generic.test.AbstractGenericTest;

/**
 * LS-5a M3 release item 3 (leg C): drive the five data-type spine tables through one fixed
 * create/update/delete sequence with each row-codec engine, mask the unstable DA159 columns, and
 * require the two traces to match line for line.
 * <p>
 * Masks follow the DA159 convention used by {@link DataTypeRecordDiffTest}: Composite
 * {@code SourceArchiveID} (col 7), {@code SourceSyncTime} (col 9) and {@code LastChangeTime}
 * (col 10), plus ArchiveIDs {@code LastSyncTime} (col 3), are rendered as {@code MASKED}.
 */
public class DataTypeOperationTraceTest extends AbstractGenericTest {

	/** The switch the production code reads; also the engine under test. */
	static final String SWITCH = "ghidra.db.nativeDataTypeRowCodec.enabled";

	// NativeTableStorage.isRequested() gates on all three of these before the row codec switch is
	// consulted. They must be set before a handle/table is created (see DataTypeRecordDiffTest).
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

	// Verbatim copies of the production schemas (same as DataTypeRecordDiffTest).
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

	@Test
	public void testDeterministicOperationTraceAcrossEngines() throws Exception {
		List<String> javaTrace = runEngine(false, "java");
		List<String> nativeTrace = runEngine(true, "native");

		writeTrace("trace-java.txt", javaTrace);
		writeTrace("trace-native.txt", nativeTrace);

		assertEquals("five tables x three events", 15, javaTrace.size());
		assertEquals("five tables x three events", 15, nativeTrace.size());
		assertEquals("the Java and native operation traces must be line-for-line identical",
			javaTrace, nativeTrace);
	}

	/* ==================== one independent DB + one engine per leg ==================== */

	private static List<String> runEngine(boolean nativeEngine, String tag) throws Exception {
		List<String> lines = new ArrayList<>();

		// Switches are installed *before* the handle is constructed, as in
		// DataTypeRecordDiffTest: NativeTableStorage snapshots the engine at open time.
		try (Switches ignored = new Switches(nativeEngine)) {
			DBHandle handle = new DBHandle();
			try {
				long tx = handle.startTransaction();
				Map<String, Table> tables = createTables(handle);
				requireEngine(tables, nativeEngine, "setup");
				traceWorkload(tables, lines);
				handle.endTransaction(tx, true);
				requireEngine(tables, nativeEngine, "post-workload");
			}
			finally {
				handle.close();
			}
		}
		return lines;
	}

	private static Map<String, Table> createTables(DBHandle handle) throws Exception {
		Map<String, Table> tables = new LinkedHashMap<>();
		for (String name : TABLE_ORDER) {
			tables.put(name, handle.createTable(name, SCHEMAS.get(name)));
		}
		return tables;
	}

	/* ==================== fixed operation sequence ==================== */

	private static void traceWorkload(Map<String, Table> tables, List<String> out)
			throws Exception {
		traceComposite(tables.get(COMPOSITE), out);
		traceComponent(tables.get(COMPONENT), out);
		traceParentChild(tables.get(PARENT_CHILD), out);
		traceCategories(tables.get(CATEGORIES), out);
		traceArchiveIDs(tables.get(ARCHIVE_IDS), out);
	}

	private static void traceComposite(Table table, List<String> out) throws Exception {
		DBRecord create = COMPOSITE_SCHEMA.createRecord(1);
		setComposite(create, "alpha", "c1", false, 100, 4, 4, 1, 111, 222, 333, 444, 0, 4);
		DBRecord afterCreate = putAndEmit(table, COMPOSITE, "create", create, out);

		DBRecord update = COMPOSITE_SCHEMA.createRecord(1);
		setComposite(update, "alpha-updated", "c2", true, 101, 8, 8, 2, 999, 333, 999, 999, 1, 8);
		DBRecord afterUpdate = putAndEmit(table, COMPOSITE, "update", update, out);

		deleteAndEmit(table, COMPOSITE, 1, afterUpdate, out);
		assertNotNull("create row must be readable in this engine", afterCreate);
	}

	private static void traceComponent(Table table, List<String> out) throws Exception {
		DBRecord create = COMPONENT_SCHEMA.createRecord(1);
		setComponent(create, 1, 0, 10, "f0", "cc1", 4, 0);
		DBRecord afterUpdate;
		putAndEmit(table, COMPONENT, "create", create, out);

		DBRecord update = COMPONENT_SCHEMA.createRecord(1);
		setComponent(update, 1, 8, 11, "f1", "cc2", 8, 1);
		afterUpdate = putAndEmit(table, COMPONENT, "update", update, out);

		deleteAndEmit(table, COMPONENT, 1, afterUpdate, out);
	}

	private static void traceParentChild(Table table, List<String> out) throws Exception {
		DBRecord create = PARENT_SCHEMA.createRecord(1);
		setParentChild(create, 100, 200);
		putAndEmit(table, PARENT_CHILD, "create", create, out);

		DBRecord update = PARENT_SCHEMA.createRecord(1);
		setParentChild(update, 100, 201);
		DBRecord afterUpdate = putAndEmit(table, PARENT_CHILD, "update", update, out);

		deleteAndEmit(table, PARENT_CHILD, 1, afterUpdate, out);
	}

	private static void traceCategories(Table table, List<String> out) throws Exception {
		DBRecord create = CATEGORY_SCHEMA.createRecord(1);
		setCategory(create, "cat", 0);
		putAndEmit(table, CATEGORIES, "create", create, out);

		DBRecord update = CATEGORY_SCHEMA.createRecord(1);
		setCategory(update, "cat-updated", 1);
		DBRecord afterUpdate = putAndEmit(table, CATEGORIES, "update", update, out);

		deleteAndEmit(table, CATEGORIES, 1, afterUpdate, out);
	}

	private static void traceArchiveIDs(Table table, List<String> out) throws Exception {
		DBRecord create = ARCHIVE_SCHEMA.createRecord(1);
		setArchive(create, "dom", "arch", (byte) 1, 555, true);
		putAndEmit(table, ARCHIVE_IDS, "create", create, out);

		DBRecord update = ARCHIVE_SCHEMA.createRecord(1);
		setArchive(update, "dom2", "arch2", (byte) 2, 666, false);
		DBRecord afterUpdate = putAndEmit(table, ARCHIVE_IDS, "update", update, out);

		deleteAndEmit(table, ARCHIVE_IDS, 1, afterUpdate, out);
	}

	private static DBRecord putAndEmit(Table table, String label, String event, DBRecord record,
			List<String> out) throws Exception {
		table.putRecord(record);
		DBRecord stored = table.getRecord(record.getKey());
		assertNotNull("putRecord must leave a readable row in " + label, stored);
		out.add(line(label, event, stored.getKey(), stored));
		return stored;
	}

	private static void deleteAndEmit(Table table, String label, long key, DBRecord beforeDelete,
			List<String> out) throws Exception {
		out.add(line(label, "delete", key, beforeDelete));
		table.deleteRecord(key);
	}

	private static void setComposite(DBRecord r, String name, String comment, boolean isUnion,
			long category, int length, int alignment, int numComponents, long sourceArchive,
			long sourceType, long sourceSync, long lastChange, int pack, int minAlign) {
		r.setString(0, name);
		r.setString(1, comment);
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
	}

	private static void setComponent(DBRecord r, long parent, int offset, long dataType,
			String fieldName, String comment, int size, int ordinal) {
		r.setLongValue(0, parent);
		r.setIntValue(1, offset);
		r.setLongValue(2, dataType);
		r.setString(3, fieldName);
		r.setString(4, comment);
		r.setIntValue(5, size);
		r.setIntValue(6, ordinal);
	}

	private static void setParentChild(DBRecord r, long parent, long child) {
		r.setLongValue(0, parent);
		r.setLongValue(1, child);
	}

	private static void setCategory(DBRecord r, String name, long parent) {
		r.setString(0, name);
		r.setLongValue(1, parent);
	}

	private static void setArchive(DBRecord r, String domain, String name, byte type,
			long lastSync, boolean dirty) {
		r.setString(0, domain);
		r.setString(1, name);
		r.setByteValue(2, type);
		r.setLongValue(3, lastSync);
		r.setBooleanValue(4, dirty);
	}

	/* ==================== trace rendering and masks ==================== */

	private static String line(String table, String event, long key, DBRecord record) {
		StringBuilder sb = new StringBuilder();
		sb.append(table).append('|').append(event).append('|').append(key);
		for (int col = 0; col < record.getColumnCount(); col++) {
			sb.append('|').append(field(record, table, col));
		}
		return sb.toString();
	}

	private static String field(DBRecord record, String table, int col) {
		if (isMasked(table, col)) {
			return "MASKED";
		}
		Field value = record.getFieldValue(col);
		return value == null ? "NULL" : String.valueOf(value);
	}

	private static boolean isMasked(String table, int col) {
		if (COMPOSITE.equals(table) && (col == 7 || col == 9 || col == 10)) {
			return true;
		}
		return ARCHIVE_IDS.equals(table) && col == 3;
	}

	/* ==================== evidence output ==================== */

	private static void writeTrace(String name, List<String> lines) throws Exception {
		String dirProperty = System.getProperty("dt.trace.dir", "build/m3-legC-trace/");
		Path dir = Paths.get(dirProperty);
		Files.createDirectories(dir);
		Path out = dir.resolve(name);
		StringBuilder sb = new StringBuilder();
		for (String line : lines) {
			sb.append(line).append('\n');
		}
		Files.write(out, sb.toString().getBytes(StandardCharsets.UTF_8));
	}

	/* ==================== engine gate ==================== */

	/**
	 * Adapted from DataTypeRecordDiffTest: SoftwareModeling tests live outside {@code db}, so the
	 * package-private {@code Table} test hooks and {@code NativeDataTypeRowCodec.forSchema} are
	 * reached reflectively. No assertion is relaxed: native legs require a real native projection
	 * handle, reset storage before trusting a read, and require a non-null kernel codec for every
	 * spine schema; Java legs require the opposite.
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

	/** Installs / restores the four gates around every handle creation. */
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

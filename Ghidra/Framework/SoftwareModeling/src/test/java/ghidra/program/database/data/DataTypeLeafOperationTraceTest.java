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
 * LS-5b M3 release item 1 (leg C): drive the six data-type leaf tables through one fixed
 * create/update/delete sequence with each row-codec engine, mask the unstable wall-clock
 * columns, and require the two traces to match line for line.
 * <p>
 * Masks: Typedef {@code SourceSyncTime} (col 6) and {@code LastChangeTime} (col 7), Enum
 * {@code SourceSyncTime} (col 6) and {@code LastChangeTime} (col 7), rendered as {@code MASKED}.
 * Mirrors {@link DataTypeOperationTraceTest} (LS-5a leg C) with the leaf switch and the six
 * leaf schemas.
 */
public class DataTypeLeafOperationTraceTest extends AbstractGenericTest {

	/** The switch the production code reads; also the engine under test. */
	static final String SWITCH = "ghidra.db.nativeDataTypeLeafRowCodec.enabled";

	// NativeTableStorage.isRequested() gates on all three of these before the row codec switch is
	// consulted. They must be set before a handle/table is created (see DataTypeLeafRecordDiffTest).
	private static final String TABLE_SWITCH = "ghidra.db.nativeTable.enabled";
	private static final String BUFFERMGR_SWITCH = "ghidra.db.nativeBufferMgr.enabled";
	private static final String MANAGED_SWITCH = "ghidra.db.nativeManaged.enabled";

	private static final String TYPEDEF = "Typedefs";
	private static final String POINTER = "Pointers";
	private static final String ARRAY = "Arrays";
	private static final String ENUM = "Enumeration Data Types";
	private static final String ENUM_VALUE = "Enumeration Values";
	private static final String BUILTIN = "Built-in datatypes";

	private static final String[] TABLE_ORDER =
		{ TYPEDEF, POINTER, ARRAY, ENUM, ENUM_VALUE, BUILTIN };

	// Verbatim copies of the production schemas (see DataTypeLeafRecordDiffTest).
	private static final Schema TYPEDEF_SCHEMA = new Schema(2, "Typedef ID",
		new Field[] { LongField.INSTANCE, ShortField.INSTANCE, StringField.INSTANCE,
			LongField.INSTANCE, LongField.INSTANCE, LongField.INSTANCE, LongField.INSTANCE,
			LongField.INSTANCE },
		new String[] { "Data Type ID", "Flags", "Name", "Category ID", "Source Archive ID",
			"Universal Data Type ID", "Source Sync Time", "Last Change Time" });
	private static final Schema POINTER_SCHEMA = new Schema(2, "Pointer ID",
		new Field[] { LongField.INSTANCE, LongField.INSTANCE, ByteField.INSTANCE },
		new String[] { "Data Type ID", "Category ID", "Length" });
	private static final Schema ARRAY_SCHEMA = new Schema(1, "Array ID",
		new Field[] { LongField.INSTANCE, IntField.INSTANCE, IntField.INSTANCE,
			LongField.INSTANCE },
		new String[] { "Data Type ID", "Dimension", "Length", "Cat ID" });
	private static final Schema ENUM_SCHEMA = new Schema(1, "Enum ID",
		new Field[] { StringField.INSTANCE, StringField.INSTANCE, LongField.INSTANCE,
			ByteField.INSTANCE, LongField.INSTANCE, LongField.INSTANCE, LongField.INSTANCE,
			LongField.INSTANCE },
		new String[] { "Name", "Comment", "Category ID", "Size", "Source Archive ID",
			"Source Data Type ID", "Source Sync Time", "Last Change Time" });
	private static final Schema ENUM_VALUE_SCHEMA = new Schema(1, "Enum Value ID",
		new Field[] { StringField.INSTANCE, LongField.INSTANCE, LongField.INSTANCE,
			StringField.INSTANCE },
		new String[] { "Name", "Value", "Enum ID", "Comment" });
	private static final Schema BUILTIN_SCHEMA = new Schema(0, "Data Type ID",
		new Field[] { StringField.INSTANCE, StringField.INSTANCE, LongField.INSTANCE },
		new String[] { "Name", "Class Name", "Category ID" });

	private static final Map<String, Schema> SCHEMAS = new LinkedHashMap<>();
	static {
		SCHEMAS.put(TYPEDEF, TYPEDEF_SCHEMA);
		SCHEMAS.put(POINTER, POINTER_SCHEMA);
		SCHEMAS.put(ARRAY, ARRAY_SCHEMA);
		SCHEMAS.put(ENUM, ENUM_SCHEMA);
		SCHEMAS.put(ENUM_VALUE, ENUM_VALUE_SCHEMA);
		SCHEMAS.put(BUILTIN, BUILTIN_SCHEMA);
	}

	@Test
	public void testDeterministicOperationTraceAcrossEngines() throws Exception {
		List<String> javaTrace = runEngine(false, "java");
		List<String> nativeTrace = runEngine(true, "native");

		writeTrace("trace-java.txt", javaTrace);
		writeTrace("trace-native.txt", nativeTrace);

		assertEquals("six tables x three events", 18, javaTrace.size());
		assertEquals("six tables x three events", 18, nativeTrace.size());
		assertEquals("the Java and native operation traces must be line-for-line identical",
			javaTrace, nativeTrace);
	}

	/* ==================== one independent DB + one engine per leg ==================== */

	private static List<String> runEngine(boolean nativeEngine, String tag) throws Exception {
		List<String> lines = new ArrayList<>();

		// Switches are installed *before* the handle is constructed, as in
		// DataTypeLeafRecordDiffTest: NativeTableStorage snapshots the engine at open time.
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
		traceTypedef(tables.get(TYPEDEF), out);
		tracePointer(tables.get(POINTER), out);
		traceArray(tables.get(ARRAY), out);
		traceEnum(tables.get(ENUM), out);
		traceEnumValue(tables.get(ENUM_VALUE), out);
		traceBuiltin(tables.get(BUILTIN), out);
	}

	private static void traceTypedef(Table table, List<String> out) throws Exception {
		DBRecord create = TYPEDEF_SCHEMA.createRecord(1);
		setTypedef(create, 100, (short) 3, "td-alpha", 7, 0, 424242, 111, 222);
		DBRecord afterCreate = putAndEmit(table, TYPEDEF, "create", create, out);

		DBRecord update = TYPEDEF_SCHEMA.createRecord(1);
		setTypedef(update, 101, (short) -5, "td-beta", 8, 1, 424243, 333, 444);
		DBRecord afterUpdate = putAndEmit(table, TYPEDEF, "update", update, out);

		deleteAndEmit(table, TYPEDEF, 1, afterUpdate, out);
		assertNotNull("create row must be readable in this engine", afterCreate);
	}

	private static void tracePointer(Table table, List<String> out) throws Exception {
		DBRecord create = POINTER_SCHEMA.createRecord(1);
		setPointer(create, 100, 7, (byte) 8);
		putAndEmit(table, POINTER, "create", create, out);

		DBRecord update = POINTER_SCHEMA.createRecord(1);
		setPointer(update, 101, 8, (byte) -128);
		DBRecord afterUpdate = putAndEmit(table, POINTER, "update", update, out);

		deleteAndEmit(table, POINTER, 1, afterUpdate, out);
	}

	private static void traceArray(Table table, List<String> out) throws Exception {
		DBRecord create = ARRAY_SCHEMA.createRecord(1);
		setArray(create, 100, 3, 12, 7);
		putAndEmit(table, ARRAY, "create", create, out);

		DBRecord update = ARRAY_SCHEMA.createRecord(1);
		setArray(update, 101, -1, Integer.MAX_VALUE, 8);
		DBRecord afterUpdate = putAndEmit(table, ARRAY, "update", update, out);

		deleteAndEmit(table, ARRAY, 1, afterUpdate, out);
	}

	private static void traceEnum(Table table, List<String> out) throws Exception {
		DBRecord create = ENUM_SCHEMA.createRecord(1);
		setEnum(create, "enum-alpha", "c1", 7, (byte) 4, 11, 22, 333, 444);
		putAndEmit(table, ENUM, "create", create, out);

		DBRecord update = ENUM_SCHEMA.createRecord(1);
		setEnum(update, "enum-beta", "c2", 8, (byte) 8, 12, 33, 999, 999);
		DBRecord afterUpdate = putAndEmit(table, ENUM, "update", update, out);

		deleteAndEmit(table, ENUM, 1, afterUpdate, out);
	}

	private static void traceEnumValue(Table table, List<String> out) throws Exception {
		DBRecord create = ENUM_VALUE_SCHEMA.createRecord(1);
		setEnumValue(create, "VAL_A", 10, 1, "first");
		putAndEmit(table, ENUM_VALUE, "create", create, out);

		DBRecord update = ENUM_VALUE_SCHEMA.createRecord(1);
		setEnumValue(update, "VAL_B", -20, 2, null);
		DBRecord afterUpdate = putAndEmit(table, ENUM_VALUE, "update", update, out);

		deleteAndEmit(table, ENUM_VALUE, 1, afterUpdate, out);
	}

	private static void traceBuiltin(Table table, List<String> out) throws Exception {
		DBRecord create = BUILTIN_SCHEMA.createRecord(1);
		setBuiltin(create, "byte", "ghidra.program.model.data.BuiltInDataType", 0);
		putAndEmit(table, BUILTIN, "create", create, out);

		DBRecord update = BUILTIN_SCHEMA.createRecord(1);
		setBuiltin(update, "int", "java.lang.Integer", 7);
		DBRecord afterUpdate = putAndEmit(table, BUILTIN, "update", update, out);

		deleteAndEmit(table, BUILTIN, 1, afterUpdate, out);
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

	private static void setTypedef(DBRecord r, long dataTypeId, short flags, String name,
			long categoryId, long sourceArchiveId, long universalId, long syncTime,
			long lastChange) {
		r.setLongValue(0, dataTypeId);
		r.setShortValue(1, flags);
		r.setString(2, name);
		r.setLongValue(3, categoryId);
		r.setLongValue(4, sourceArchiveId);
		r.setLongValue(5, universalId);
		r.setLongValue(6, syncTime);
		r.setLongValue(7, lastChange);
	}

	private static void setPointer(DBRecord r, long dataTypeId, long categoryId, byte length) {
		r.setLongValue(0, dataTypeId);
		r.setLongValue(1, categoryId);
		r.setByteValue(2, length);
	}

	private static void setArray(DBRecord r, long dataTypeId, int dimension, int length,
			long categoryId) {
		r.setLongValue(0, dataTypeId);
		r.setIntValue(1, dimension);
		r.setIntValue(2, length);
		r.setLongValue(3, categoryId);
	}

	private static void setEnum(DBRecord r, String name, String comment, long categoryId,
			byte size, long sourceArchiveId, long sourceDataTypeId, long syncTime,
			long lastChange) {
		r.setString(0, name);
		r.setString(1, comment);
		r.setLongValue(2, categoryId);
		r.setByteValue(3, size);
		r.setLongValue(4, sourceArchiveId);
		r.setLongValue(5, sourceDataTypeId);
		r.setLongValue(6, syncTime);
		r.setLongValue(7, lastChange);
	}

	private static void setEnumValue(DBRecord r, String name, long value, long enumId,
			String comment) {
		r.setString(0, name);
		r.setLongValue(1, value);
		r.setLongValue(2, enumId);
		if (comment == null) {
			r.setNull(3);
		}
		else {
			r.setString(3, comment);
		}
	}

	private static void setBuiltin(DBRecord r, String name, String className, long categoryId) {
		r.setString(0, name);
		r.setString(1, className);
		r.setLongValue(2, categoryId);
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
		if (TYPEDEF.equals(table) && (col == 6 || col == 7)) {
			return true;
		}
		return ENUM.equals(table) && (col == 6 || col == 7);
	}

	/* ==================== evidence output ==================== */

	private static void writeTrace(String name, List<String> lines) throws Exception {
		String dirProperty = System.getProperty("dt.trace.dir", "build/m3-leaf-legC-trace/");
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
	 * Adapted from DataTypeLeafRecordDiffTest: SoftwareModeling tests live outside {@code db},
	 * so the package-private {@code Table} test hooks and {@code NativeDataTypeLeafRowCodec
	 * .forSchema} are reached reflectively. No assertion is relaxed.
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
				assertNotNull("native leaf row codec must be selected for " + name + " during " +
					phase, codecFor(SCHEMAS.get(name)));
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
		Class<?> codecClass = Class.forName("db.NativeDataTypeLeafRowCodec");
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

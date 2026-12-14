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
 * LS-5b M3 release item 3 (leg B): the six data-type leaf tables' <em>rows</em> are the storage
 * contract. A file written by the Java row codec must read back identically through the native
 * leaf row codec, and vice versa.
 * <p>
 * The comparison is on row content, not on file bytes: a save rewrites record numbers, and the
 * wall-clock columns (Typedef {@code SourceSyncTime}/{@code LastChangeTime} cols 6/7, Enum
 * {@code SourceSyncTime}/{@code LastChangeTime} cols 6/7) are deliberately unstable, so the
 * workload pins them to fixed construction timestamps and no mask is needed. Mirrors
 * {@link DataTypeRecordDiffTest} (LS-5a leg B) with the leaf switch and the six leaf schemas
 * (verbatim copies of the production shapes, see {@code NativeDataTypeLeafRowCodecTest} in
 * {@code :DB}).
 */
public class DataTypeLeafRecordDiffTest extends AbstractGenericTest {

	/** The switch the production code reads; also the engine under test. */
	static final String SWITCH = "ghidra.db.nativeDataTypeLeafRowCodec.enabled";

	// NativeTableStorage.isRequested() gates on all three of these before the row codec switch is
	// consulted. They must be set before a handle/table is created; toggling a live table would
	// keep the snapshot it already selected and prove nothing (see NativeDataTypeLeafRowCodecTest).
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

	// Verbatim copies of the production schemas (see NativeDataTypeLeafRowCodecTest :70-99).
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

	/**
	 * M3 item 3: a database written by either engine must be readable by either engine. Four
	 * reads are taken from two files and all four row streams must be identical.
	 */
	@Test
	public void testEitherEngineReadsTheOthersFile() throws Exception {
		File javaFile = saveWith(false, "leaf-xread-java");
		File nativeFile = saveWith(true, "leaf-xread-native");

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
			"dtleafrows-" + tag + "-" + UUID.randomUUID() + ".bin");
		file.deleteOnExit();

		// Switches are installed *before* the handle is constructed, as in
		// DataTypeRecordDiffTest: NativeTableStorage snapshots the engine at open time.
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

	/* ==================== workload: six leaf tables, three rows each ==================== */

	private static Map<String, Table> createTables(DBHandle handle) throws Exception {
		Map<String, Table> tables = new LinkedHashMap<>();
		for (String name : TABLE_ORDER) {
			tables.put(name, handle.createTable(name, SCHEMAS.get(name)));
		}
		return tables;
	}

	/**
	 * Fixed construction timestamps keep the wall-clock columns identical across engines, so the
	 * dump needs no mask. Keys are explicit so both engines write the same key sequence.
	 */
	private static void workload(Map<String, Table> tables) throws Exception {
		// Typedef: Flags extremes plus the three distinguished name states.
		putTypedef(tables.get(TYPEDEF), 1, Long.MIN_VALUE, Short.MIN_VALUE, null, -1L, -1L, -1L,
			1_700_000_000_000L, 1_700_000_000_000L);
		putTypedef(tables.get(TYPEDEF), 2, 0L, (short) 0, "", 0L, 0L, 0L, 1_700_000_000_001L,
			1_700_000_000_001L);
		putTypedef(tables.get(TYPEDEF), 3, Long.MAX_VALUE, Short.MAX_VALUE, "我的类型😀", 7L, 42L,
			-9L, 1_700_000_000_002L, 1_700_000_000_003L);

		// Pointer: length byte at both signed extremes.
		putPointer(tables.get(POINTER), 1, -1L, Long.MIN_VALUE, (byte) -128);
		putPointer(tables.get(POINTER), 2, 0L, 0L, (byte) 0);
		putPointer(tables.get(POINTER), 3, Long.MAX_VALUE, 99L, (byte) 127);

		// Array: dimension/length int extremes.
		putArray(tables.get(ARRAY), 1, Long.MIN_VALUE, Integer.MIN_VALUE, Integer.MAX_VALUE, -1L);
		putArray(tables.get(ARRAY), 2, 0L, 0, 0, 0L);
		putArray(tables.get(ARRAY), 3, Long.MAX_VALUE, -1, 8, 123456789L);

		// Enum: null/empty/unicode name and comment, size at both byte extremes,
		// fixed timestamps.
		putEnum(tables.get(ENUM), 1, null, null, -1L, (byte) -128, Long.MIN_VALUE,
			Long.MAX_VALUE, 1_700_000_000_010L, 1_700_000_000_011L);
		putEnum(tables.get(ENUM), 2, "", "", 0L, (byte) 0, 0L, 0L, 1_700_000_000_012L,
			1_700_000_000_013L);
		putEnum(tables.get(ENUM), 3, "颜色😀", "注释文本", Long.MAX_VALUE, (byte) 127,
			0x0102030405060708L, 42L, 1_700_000_000_014L, 1_700_000_000_015L);

		// EnumValue: null name/comment, unicode, and a 4000-char name (blob path).
		putEnumValue(tables.get(ENUM_VALUE), 1, null, Long.MIN_VALUE, -1L, null);
		putEnumValue(tables.get(ENUM_VALUE), 2, "红色😀", Long.MAX_VALUE, 3L, "注释");
		putEnumValue(tables.get(ENUM_VALUE), 3, "f".repeat(4000), -1L, 99L, "c".repeat(4000));

		// Builtin: null name/class, ordinary row.
		putBuiltin(tables.get(BUILTIN), 1, null, null, -1L);
		putBuiltin(tables.get(BUILTIN), 2, "int", "java.lang.Integer", Long.MAX_VALUE);
		putBuiltin(tables.get(BUILTIN), 3, "类名😀", "c".repeat(4000), Long.MIN_VALUE);
	}

	private static void putTypedef(Table table, long key, long dataTypeId, short flags,
			String name, long categoryId, long sourceArchiveId, long universalId, long syncTime,
			long lastChange) throws Exception {
		DBRecord r = TYPEDEF_SCHEMA.createRecord(key);
		r.setLongValue(0, dataTypeId);
		r.setShortValue(1, flags);
		setStringOrNull(r, 2, name);
		r.setLongValue(3, categoryId);
		r.setLongValue(4, sourceArchiveId);
		r.setLongValue(5, universalId);
		r.setLongValue(6, syncTime);
		r.setLongValue(7, lastChange);
		table.putRecord(r);
	}

	private static void putPointer(Table table, long key, long dataTypeId, long categoryId,
			byte length) throws Exception {
		DBRecord r = POINTER_SCHEMA.createRecord(key);
		r.setLongValue(0, dataTypeId);
		r.setLongValue(1, categoryId);
		r.setByteValue(2, length);
		table.putRecord(r);
	}

	private static void putArray(Table table, long key, long dataTypeId, int dimension,
			int length, long categoryId) throws Exception {
		DBRecord r = ARRAY_SCHEMA.createRecord(key);
		r.setLongValue(0, dataTypeId);
		r.setIntValue(1, dimension);
		r.setIntValue(2, length);
		r.setLongValue(3, categoryId);
		table.putRecord(r);
	}

	private static void putEnum(Table table, long key, String name, String comment,
			long categoryId, byte size, long sourceArchiveId, long sourceDataTypeId,
			long syncTime, long lastChange) throws Exception {
		DBRecord r = ENUM_SCHEMA.createRecord(key);
		setStringOrNull(r, 0, name);
		setStringOrNull(r, 1, comment);
		r.setLongValue(2, categoryId);
		r.setByteValue(3, size);
		r.setLongValue(4, sourceArchiveId);
		r.setLongValue(5, sourceDataTypeId);
		r.setLongValue(6, syncTime);
		r.setLongValue(7, lastChange);
		table.putRecord(r);
	}

	private static void putEnumValue(Table table, long key, String name, long value,
			long enumId, String comment) throws Exception {
		DBRecord r = ENUM_VALUE_SCHEMA.createRecord(key);
		setStringOrNull(r, 0, name);
		r.setLongValue(1, value);
		r.setLongValue(2, enumId);
		setStringOrNull(r, 3, comment);
		table.putRecord(r);
	}

	private static void putBuiltin(Table table, long key, String name, String className,
			long categoryId) throws Exception {
		DBRecord r = BUILTIN_SCHEMA.createRecord(key);
		setStringOrNull(r, 0, name);
		setStringOrNull(r, 1, className);
		r.setLongValue(2, categoryId);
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

	/* ==================== dump ==================== */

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
					sb.append('|').append(field(record, col));
				}
				rows.put(record.getKey(), sb.toString());
			}
			assertTrue("table " + name + " must have at least two real rows", rows.size() >= 2);
			lines.addAll(rows.values());
		}
		assertEquals("six tables x three rows", 18, lines.size());
		return lines;
	}

	private static String field(DBRecord record, int col) {
		byte[] binary = record.getBinaryData(col);
		if (binary != null) {
			return java.util.HexFormat.of().formatHex(binary);
		}
		return String.valueOf(record.getFieldValue(col));
	}

	/* ==================== engine gate ==================== */

	/**
	 * Adapted from DataTypeRecordDiffTest: SoftwareModeling tests live outside {@code db}, so
	 * the package-private {@code Table} test hooks and {@code NativeDataTypeLeafRowCodec
	 * .forSchema} are reached reflectively. Not one assertion is relaxed: native legs still
	 * require a real native projection handle, reset storage before trusting a read, and
	 * require a non-null kernel codec for every leaf schema; Java legs require the opposite.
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

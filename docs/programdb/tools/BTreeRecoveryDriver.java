// Persistent B+ tree baseline/read-only verification for the B2 crash matrix.
// One phase per JVM. Seed is the only phase permitted to change ProgramDB.
// db.* is reached through the Program classloader because script classes are isolated.
// @category ProgramDB / Validation

import java.lang.reflect.Array;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.Arrays;
import java.util.Objects;

import ghidra.app.script.GhidraScript;
import ghidra.app.script.GhidraState;
import ghidra.framework.model.DomainFile;
import ghidra.framework.model.Project;
import ghidra.util.datastruct.IntObjectHashtable;
import ghidra.util.task.TaskMonitor;

public class BTreeRecoveryDriver extends GhidraScript {
	private static final String L0 = "ghidra.db.nativeBufferMgr.enabled";
	private static final String B1 = "ghidra.db.nativeManaged.enabled";
	private static final String T1 = "ghidra.db.nativeTable.enabled";
	private static final String FIXED = "RecoveryFixed";
	private static final String VARIABLE = "RecoveryVariable";
	// ProgramDB uses 16 KiB buffers: a fixed body is 4 bytes and its leaf entry is
	// 12 bytes, so a leaf holds 1363 records. Exceed that capacity deterministically.
	private static final int FIXED_COUNT = 1600;
	private static final long[] VARIABLE_KEYS = { 100, 200, 300, 400, 500, 600, 700, 800 };
	private Object fixedSchema;
	private Object variableSchema;
	private ClassLoader dbLoader;
	private int variableDirectLimit;

	@Override
	public void run() throws Exception {
		String mode = scriptArg("mode", null);
		if (!"seed".equals(mode) && !"verify".equals(mode)) {
			throw new IllegalArgumentException("unknown mode " + mode);
		}
		openRecoverable();
		Object db = handle();
		dbLoader = db.getClass().getClassLoader();
		initializeSchemas();
		inspectManager(db);
		if ("seed".equals(mode)) {
			seed(db);
		}
		else {
			int expectedFixedRoot = Integer.parseInt(scriptArg("expectedFixedRoot", "-1"));
			int expectedVariableRoot = Integer.parseInt(scriptArg("expectedVariableRoot", "-1"));
			verify(db, expectedFixedRoot, expectedVariableRoot);
		}
		println("BTREE_RECOVERY_" + mode.toUpperCase() + " PASS");
	}

	private void openRecoverable() throws Exception {
		if (currentProgram != null) return;
		Project project = state.getProject();
		if (project == null) throw new IllegalStateException("no project in script state");
		DomainFile file = project.getProjectData().getFile("/WinHelloCPP.exe");
		if (file == null) throw new IllegalStateException("missing /WinHelloCPP.exe");
		if (file.isVersioned() && !file.isCheckedOut()) file.checkout(true, monitor);
		currentProgram = (ghidra.program.model.listing.Program)
			file.getDomainObject(this, true, true, monitor);
		state = new GhidraState(state.getTool(), project, currentProgram, null, null, null);
	}

	private void initializeSchemas() throws Exception {
		Class<?> schemaClass = dbClass("Schema");
		Class<?> fieldClass = dbClass("Field");
		Object longField = dbClass("LongField").getField("INSTANCE").get(null);
		Object intField = dbClass("IntField").getField("INSTANCE").get(null);
		Object stringField = dbClass("StringField").getField("INSTANCE").get(null);
		Object binaryField = dbClass("BinaryField").getField("INSTANCE").get(null);
		Object fixedFields = Array.newInstance(fieldClass, 1);
		Array.set(fixedFields, 0, intField);
		Object variableFields = Array.newInstance(fieldClass, 4);
		Array.set(variableFields, 0, stringField);
		Array.set(variableFields, 1, binaryField);
		Array.set(variableFields, 2, stringField);
		Array.set(variableFields, 3, binaryField);
		fixedSchema = schemaClass.getConstructor(int.class, fieldClass, String.class,
			fixedFields.getClass(), String[].class, int[].class).newInstance(0, longField, "Key",
				fixedFields, new String[] { "indexedValue" }, null);
		variableSchema = schemaClass.getConstructor(int.class, fieldClass, String.class,
			variableFields.getClass(), String[].class, int[].class).newInstance(0, longField, "Key",
				variableFields, new String[] { "text", "bytes", "sparseText", "sparseBytes" },
				new int[] { 2, 3 });
	}

	private void seed(Object db) throws Exception {
		long tx = ((Number) call(db, "startTransaction")).longValue();
		try {
			if (call(db, "getTable", new Class<?>[] { String.class }, FIXED) == null) {
				Object table = call(db, "createTable", new Class<?>[] { String.class,
					dbClass("Schema"), int[].class }, FIXED, fixedSchema, new int[] { 0 });
				for (int key = 0; key < FIXED_COUNT; key++) {
					call(table, "putRecord", new Class<?>[] { dbClass("DBRecord") }, fixedRecord(key));
				}
			}
			if (call(db, "getTable", new Class<?>[] { String.class }, VARIABLE) == null) {
				Object table = call(db, "createTable", new Class<?>[] { String.class,
					dbClass("Schema"), int[].class }, VARIABLE, variableSchema, new int[] { 0 });
				for (long key : VARIABLE_KEYS) {
					call(table, "putRecord", new Class<?>[] { dbClass("DBRecord") }, variableRecord(key));
				}
			}
		}
		finally { call(db, "endTransaction", new Class<?>[] { long.class, boolean.class }, tx, true); }
		verify(db, -1, -1);
		Object bufferMgr = bufferMgr(db);
		require((Boolean) call(bufferMgr, "atCheckpoint") && lockCount(bufferMgr) == 0,
			"seed was not clean before save");
		currentProgram.save("B+ tree crash recovery baseline", monitor);
		verify(db, -1, -1);
		require((Boolean) call(bufferMgr, "atCheckpoint") &&
			(Boolean) call(bufferMgr, "isChanged") == false && lockCount(bufferMgr) == 0,
			"seed was not clean after save");
		printState(db);
	}

	private void verify(Object db, int expectedFixedRoot, int expectedVariableRoot) throws Exception {
		Object fixed = requiredTable(db, FIXED), variable = requiredTable(db, VARIABLE);
		for (Object table : new Object[] { fixed, variable }) {
			call(table, "hasRecord", new Class<?>[] { long.class }, Long.MIN_VALUE);
			require(hasNativeStorage(table), "native storage not selected for " + tableName(table));
			require(Arrays.equals(new int[] { 0 }, (int[]) call(table, "getIndexedColumns")),
				"secondary index columns changed for " + tableName(table));
			require((Boolean) call(table, "isConsistent", new Class<?>[] { TaskMonitor.class },
				TaskMonitor.DUMMY), "inconsistent tree " + tableName(table));
		}
		require(((Number) field(call(fixed, "getStatistics"), "interiorNodeCnt")).intValue() > 0,
			"fixed baseline did not exercise an interior split");
		require(((Number) call(fixed, "getRecordCount")).intValue() == FIXED_COUNT, "fixed count mismatch");
		require(((Number) call(fixed, "getMaxKey")).longValue() == FIXED_COUNT - 1, "fixed max-key mismatch");
		require(expectedFixedRoot < 0 || rootBufferId(fixed) == expectedFixedRoot,
			"fixed root changed: expected=" + expectedFixedRoot + " actual=" + rootBufferId(fixed));
		for (int key = 0; key < FIXED_COUNT; key++) {
			Object actual = call(fixed, "getRecord", new Class<?>[] { long.class }, (long) key);
			require(Objects.equals(fixedRecord(key), actual) &&
				(Boolean) call(fixed, "hasRecord", new Class<?>[] { long.class }, (long) key),
				"fixed record mismatch at " + key);
			require(indexContains(fixed, actual), "fixed secondary index mismatch at " + key);
		}
		require(((Number) call(variable, "getRecordCount")).intValue() == VARIABLE_KEYS.length,
			"variable count mismatch");
		require(((Number) call(variable, "getMaxKey")).longValue() == 800, "variable max-key mismatch");
		require(((Number) field(call(variable, "getStatistics"), "chainedBufferCnt")).intValue() == 2,
			"variable baseline must contain exactly two indirect records");
		require(expectedVariableRoot < 0 || rootBufferId(variable) == expectedVariableRoot,
			"variable root changed: expected=" + expectedVariableRoot + " actual=" + rootBufferId(variable));
		for (long key : VARIABLE_KEYS) {
			Object actual = call(variable, "getRecord", new Class<?>[] { long.class }, key);
			require(Objects.equals(variableRecord(key), actual) &&
				(Boolean) call(variable, "hasRecord", new Class<?>[] { long.class }, key),
				"variable record mismatch at " + key);
			require(indexContains(variable, actual), "variable secondary index mismatch at " + key);
		}
		require(lockCount(bufferMgr(db)) == 0, "verification leaked native pins");
		printState(db);
	}

	private void printState(Object db) throws Exception {
		Object fixed = call(db, "getTable", new Class<?>[] { String.class }, FIXED);
		Object variable = call(db, "getTable", new Class<?>[] { String.class }, VARIABLE);
		println("BTREE_RECOVERY_STATE fixedRoot=" + rootBufferId(fixed) +
			" variableRoot=" + rootBufferId(variable) +
			" fixedCount=" + call(fixed, "getRecordCount") +
			" variableCount=" + call(variable, "getRecordCount") +
			" fixedMax=" + call(fixed, "getMaxKey") + " variableMax=" + call(variable, "getMaxKey") +
			" fixedInterior=" + field(call(fixed, "getStatistics"), "interiorNodeCnt") +
			" variableChained=" + field(call(variable, "getStatistics"), "chainedBufferCnt") +
			" pins=" + lockCount(bufferMgr(db)));
	}

	private void inspectManager(Object db) throws Exception {
		for (String property : new String[] { L0, B1, T1 }) {
			require("true".equals(System.getProperty(property)), "native switch not true: " + property);
		}
		Object manager = bufferMgr(db);
		// VarLeaf.max_record_length: ((bufferSize - 13) >> 2) - 13.
		variableDirectLimit = ((((Number) call(manager, "getBufferSize")).intValue() - 13) >> 2) - 13;
		require("NATIVE".equals(String.valueOf(field(manager, "impl"))), "BufferMgr is not NATIVE");
		require(((Number) call(manager, "getNativeHandle")).longValue() > 0,
			"native BufferMgr handle missing");
		require(handleCalls(db) > 0, "native handle traffic missing");
		println("BTREE_RECOVERY_SWITCHES L0=true B1=true T1=true impl=NATIVE");
	}

	private Object handle() throws Exception {
		return currentProgram.getClass().getMethod("getDBHandle").invoke(currentProgram);
	}
	private long handleCalls(Object db) throws Exception {
		Object manager = bufferMgr(db);
		if (!"NATIVE".equals(String.valueOf(field(manager, "impl")))) return 0;
		long retired = ((Number) field(manager, "retiredNativeHandleCalls")).longValue();
		long nativeHandle = ((Number) field(manager, "nativeHandle")).longValue();
		if (nativeHandle == 0) return retired;
		Object backend = field(manager, "nativeMgr");
		return retired + ((Number) call(backend, "handleCalls", new Class<?>[] { long.class }, nativeHandle)).longValue();
	}
	private Object bufferMgr(Object db) throws Exception {
		Method method = findMethod(db.getClass(), "getBufferMgr");
		method.setAccessible(true);
		return method.invoke(db);
	}
	private int lockCount(Object manager) throws Exception {
		return ((Number) call(manager, "getLockCount")).intValue();
	}
	private Object requiredTable(Object db, String name) throws Exception {
		Object table = call(db, "getTable", new Class<?>[] { String.class }, name);
		require(table != null, "missing baseline table " + name);
		return table;
	}
	private String tableName(Object table) throws Exception { return (String) call(table, "getName"); }
	private Object fixedRecord(int key) throws Exception {
		Object record = call(fixedSchema, "createRecord", new Class<?>[] { long.class }, (long) key);
		call(record, "setIntValue", new Class<?>[] { int.class, int.class }, 0, key * 31 + 1);
		return record;
	}
	private Object variableRecord(long key) throws Exception {
		Object record = call(variableSchema, "createRecord", new Class<?>[] { long.class }, key);
		int target = key == 500 || key == 700 ? variableDirectLimit + 1 : variableDirectLimit;
		call(record, "setString", new Class<?>[] { int.class, String.class }, 0, "recovery-key-" + key);
		call(record, "setBinaryData", new Class<?>[] { int.class, byte[].class }, 1,
			new byte[] { (byte) key, 0, (byte) 0xff });
		call(record, "setString", new Class<?>[] { int.class, String.class }, 2,
			key % 2 == 0 ? "sparse-" + key : null);
		call(record, "setBinaryData", new Class<?>[] { int.class, byte[].class }, 3,
			key % 3 == 0 ? new byte[0] : null);
		int baseLength = encode(variableSchema, record).length;
		require(baseLength <= target, "variable boundary fixture exceeds target");
		call(record, "setString", new Class<?>[] { int.class, String.class }, 0,
			(String) call(record, "getString", new Class<?>[] { int.class }, 0) + "x".repeat(target - baseLength));
		require(encode(variableSchema, record).length == target, "codec boundary mismatch at key " + key);
		return record;
	}
	private boolean indexContains(Object table, Object record) throws Exception {
		Field field = dbClass("Table").getDeclaredField("secondaryIndexes");
		field.setAccessible(true);
		IntObjectHashtable<?> indexes = (IntObjectHashtable<?>) field.get(table);
		Object index = indexes.get(0);
		if (index == null) return false;
		Method find = findMethod(index.getClass(), "findPrimaryKeys", dbClass("Field"));
		find.setAccessible(true);
		Object value = call(record, "getFieldValue", new Class<?>[] { int.class }, 0);
		return Arrays.asList((Object[]) find.invoke(index, value)).contains(call(record, "getKeyField"));
	}
	private boolean hasNativeStorage(Object table) throws Exception {
		Method method = findMethod(table.getClass(), "hasNativeStorageForTest");
		method.setAccessible(true);
		return (Boolean) method.invoke(table);
	}
	private int rootBufferId(Object table) throws Exception {
		Method method = findMethod(table.getClass(), "getRootBufferIdForTest");
		method.setAccessible(true);
		return ((Number) method.invoke(table)).intValue();
	}
	private byte[] encode(Object schema, Object record) throws Exception {
		Class<?> codec = Class.forName("db.DBRecordCodec", true, dbLoader);
		Method method = codec.getDeclaredMethod("encode", dbClass("Schema"), dbClass("DBRecord"));
		method.setAccessible(true);
		return (byte[]) method.invoke(null, schema, record);
	}
	private Class<?> dbClass(String simpleName) throws Exception {
		return Class.forName("db." + simpleName, true, dbLoader);
	}
	private static Object call(Object target, String name) throws Exception {
		return findMethod(target.getClass(), name).invoke(target);
	}
	private static Object call(Object target, String name, Class<?>[] types, Object... args) throws Exception {
		return findMethod(target.getClass(), name, types).invoke(target, args);
	}
	private static Method findMethod(Class<?> type, String name, Class<?>... types) throws Exception {
		for (Class<?> current = type; current != null; current = current.getSuperclass()) {
			try { return current.getDeclaredMethod(name, types); }
			catch (NoSuchMethodException ignored) { }
		}
		throw new NoSuchMethodException(type.getName() + "." + name + Arrays.toString(types));
	}
	private static Object field(Object target, String name) throws Exception {
		Field field = target.getClass().getDeclaredField(name);
		field.setAccessible(true);
		return field.get(target);
	}
	private static void require(boolean condition, String message) {
		if (!condition) throw new AssertionError(message);
	}
	private String scriptArg(String name, String fallback) {
		String[] args = getScriptArgs();
		for (int i = 0; i < args.length; i++) {
			if (("-" + name).equals(args[i]) && i + 1 < args.length) return args[i + 1];
		}
		return fallback;
	}
}

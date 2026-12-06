// B1 real ProgramDB open-cycle acceptance driver.
// Run as an analyzeHeadless -postScript against a copy of a versioned project.
// @category ProgramDB / Validation

import java.lang.reflect.Field;
import java.lang.reflect.Method;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Listing;

public class B1OpenCycleScript extends GhidraScript {
	// Unique per invocation so rerunning against a previously saved project still creates
	// a real change that can be undone and redone.
	private final String comment = "L1-B1 native managed open-cycle acceptance " + System.nanoTime();
	private static final String L0 = "ghidra.db.nativeBufferMgr.enabled";
	private static final String B1 = "ghidra.db.nativeManaged.enabled";
	private static final String T1 = "ghidra.db.nativeTable.enabled";

	@Override
	public void run() throws Exception {
		long g6Start = System.nanoTime();
		boolean expectNative = Boolean.parseBoolean(arg("expectNative"));
		boolean expectNativeTable = Boolean.parseBoolean(optionalArg("expectNativeTable", "false"));
		boolean defaultsProbe = Boolean.parseBoolean(optionalArg("defaultsProbe", "false"));
		boolean importPhase = Boolean.parseBoolean(optionalArg("importPhase", "false"));
		if (!defaultsProbe && expectNative && !"true".equals(System.getProperty(L0))) {
			throw new AssertionError("native-positive run requires " + L0 + "=true");
		}
		if (!defaultsProbe && expectNative && !"true".equals(System.getProperty(B1))) {
			throw new AssertionError("native-positive run requires " + B1 + "=true");
		}
		if (!defaultsProbe && expectNativeTable && !"true".equals(System.getProperty(T1))) {
			throw new AssertionError("native-table run requires " + T1 + "=true");
		}
		if (!defaultsProbe && !expectNative && "false".equals(System.getProperty(L0))) {
			// G6 OFF must be genuinely Java/zero-native without triggering the deliberate
			// L0=true/B1=false unsupported-source fallback warning. Keep the same full
			// functional/save workload as native ON and require all three switches off.
			if (!"false".equals(System.getProperty(B1)) ||
					!"false".equals(System.getProperty(T1))) {
				throw new AssertionError("all-off negative run requires B1/T1=false");
			}
		}
		else if (!defaultsProbe && !expectNative && !"true".equals(System.getProperty(L0))) {
			throw new AssertionError("negative run requires an explicit " + L0 + " value");
		}
		else if (!defaultsProbe && !expectNative && !"false".equals(System.getProperty(B1))) {
			throw new AssertionError("negative run requires " + B1 + "=false");
		}

		Class<?> dbHandleClass = Class.forName("db.DBHandle", true,
			currentProgram.getClass().getClassLoader());
		Method getHandle = currentProgram.getClass().getMethod("getDBHandle");
		Object dbh = getHandle.invoke(currentProgram);
		Field managerField = dbHandleClass.getDeclaredField("bufferMgr");
		managerField.setAccessible(true);
		Object manager = managerField.get(dbh);
		Class<?> managerClass = manager.getClass();
		String impl = String.valueOf(field(manager, "impl"));
		Object source = field(manager, "sourceFile");
		String sourceClass = source == null ? "null" : source.getClass().getName();
		long calls = handleCalls(manager);
		if (defaultsProbe) {
			for (String property : new String[] { L0, B1, T1 }) {
				if ("true".equals(System.getProperty(property))) {
					throw new AssertionError("defaults probe unexpectedly enabled " + property);
				}
			}
			if (!"JAVA".equals(impl) || calls != 0) {
				throw new AssertionError("defaults probe is not Java/zero-traffic");
			}
			int nativeTables = inspectNativeTables(dbh, false);
			if (nativeTables != 0) {
				throw new AssertionError("defaults probe selected " + nativeTables + " native tables");
			}
			println("B1_DEFAULTS L0=false B1=false T1=false impl=JAVA nativeHandleCalls=0 nativeTables=0");
			return;
		}

		System.setProperty("ghidra.native.kernel.enabled", "true");
		println("B1_OPEN impl=" + impl + " sourceClass=" + sourceClass + " handleCalls=" + calls);
		println("B1_SWITCHES L0=" + System.getProperty(L0) + " B1=" + System.getProperty(B1) +
			" T1=" + System.getProperty(T1));
		println("B1_DB_CODE_SOURCE=" + managerClass.getProtectionDomain().getCodeSource().getLocation());
		Class<?> loaderClass = Class.forName("db.buffers.NativeKernelLoader", true,
			managerClass.getClassLoader());
		Object loader = loaderClass.getMethod("load").invoke(null);
		println("B1_KERNEL available=" + loaderClass.getMethod("isAvailable").invoke(loader) +
			" abi=0x" + Integer.toHexString(((Integer) loaderClass.getMethod("abi").invoke(loader))));
		if (!"db.buffers.LocalManagedBufferFile".equals(sourceClass) &&
			!(importPhase && source == null)) {
			throw new AssertionError("not the ProgramDB managed source: " + sourceClass);
		}
		if (expectNativeTable) {
			inspectNativeTables(dbh, true);
		}
		if (expectNative) {
			if (!"NATIVE".equals(impl) || calls <= 0) {
				throw new AssertionError("positive per-instance identity/traffic gate failed");
			}
		}
		else if (!"JAVA".equals(impl) || calls != 0) {
			throw new AssertionError("negative Java/zero-traffic gate failed");
		}
		println("B1_TIMING phase=identity elapsedMs=" + ((System.nanoTime() - g6Start) / 1_000_000));
		if (!expectNativeTable && inspectNativeTables(dbh, false) != 0) {
			throw new AssertionError("negative run selected native tables");
		}

		Listing listing = currentProgram.getListing();
		Address address = currentProgram.getMinAddress();
		if (address == null) {
			throw new AssertionError("program has no address");
		}
		String previousComment = listing.getComment(CommentType.PLATE, address);
		int tx = currentProgram.startTransaction("B1 comment acceptance");
		try {
			listing.setComment(address, CommentType.PLATE, comment);
		}
		finally {
			currentProgram.endTransaction(tx, true);
		}
		if (!comment.equals(listing.getComment(CommentType.PLATE, address))) {
			throw new AssertionError("read/write failed");
		}
		// GhidraScript keeps a transaction open around run(). Commit it before undo().
		end(true);
		currentProgram.undo();
		if (!java.util.Objects.equals(previousComment,
			listing.getComment(CommentType.PLATE, address))) {
			throw new AssertionError("undo failed");
		}
		currentProgram.redo();
		if (!comment.equals(listing.getComment(CommentType.PLATE, address))) {
			throw new AssertionError("redo failed");
		}
		println("B1_FUNCTIONAL readWrite=true undo=true redo=true");
		println("B1_TIMING phase=functional elapsedMs=" + ((System.nanoTime() - g6Start) / 1_000_000));
		if (importPhase) {
			println("B1_RESULT PASS expectNative=" + expectNative +
				" expectNativeTable=" + expectNativeTable + " importPhase=true");
			return;
		}

		println("B1_TIMING phase=beforeSave elapsedMs=" + ((System.nanoTime() - g6Start) / 1_000_000));
		currentProgram.save("L1 B1 open-cycle acceptance", monitor);
		println("B1_TIMING phase=afterSave elapsedMs=" + ((System.nanoTime() - g6Start) / 1_000_000));
		boolean atCheckpoint = (boolean) managerClass.getMethod("atCheckpoint").invoke(manager);
		boolean hasUndo = (boolean) managerClass.getMethod("hasUndoCheckpoints").invoke(manager);
		boolean hasRedo = (boolean) managerClass.getMethod("hasRedoCheckpoints").invoke(manager);
		boolean changed = (boolean) managerClass.getMethod("isChanged").invoke(manager);
		if (!atCheckpoint || hasUndo || hasRedo || changed) {
			throw new AssertionError("save did not flatten checkpoints and clear change state");
		}
		Object savedSource = field(manager, "sourceFile");
		String savedSourceClass = savedSource == null ? "null" : savedSource.getClass().getName();
		if (!"db.buffers.LocalManagedBufferFile".equals(savedSourceClass)) {
			throw new AssertionError("save did not select the ProgramDB managed source: " + savedSourceClass);
		}
		java.io.File savedFile = (java.io.File) savedSource.getClass().getMethod("getFile")
			.invoke(savedSource);
		if (!savedFile.isFile()) {
			throw new AssertionError("saved buffer file is missing: " + savedFile);
		}
		Object fileManager = field(savedSource, "bfMgr");
		Object mapFile = fileManager.getClass().getMethod("getChangeMapFile").invoke(fileManager);
		// A normal (non-checkout) ProgramDB has no cumulative change-map file. Checkout
		// copies do; ChangeMapFile itself is exercised by the dual-mode JUnit suite.
		if (mapFile != null &&
			(!(mapFile instanceof java.io.File) || !((java.io.File) mapFile).isFile())) {
			throw new AssertionError("saved change map is missing: " + mapFile);
		}
		println("B1_SAVE_FLAT atCheckpoint=true hasUndo=false hasRedo=false isChanged=false " +
			"bufferFile=" + savedFile + " changeMap=" + mapFile);
		println("B1_AFTER_SAVE impl=" + field(manager, "impl") +
			" sourceClass=" + field(manager, "sourceFile").getClass().getName() +
			" handleCalls=" + handleCalls(manager));
		if (expectNativeTable) {
			inspectNativeTables(dbh, true);
		}
		println("B1_RESULT PASS expectNative=" + expectNative + " expectNativeTable=" + expectNativeTable +
			" importPhase=" + importPhase);
	}

	private String arg(String name) {
		String[] args = getScriptArgs();
		for (int i = 0; i < args.length; i++) {
			if (!args[i].startsWith("-")) {
				return args[i];
			}
			if (i + 1 < args.length && name.equals(args[i])) {
				return args[i + 1];
			}
		}
		throw new IllegalArgumentException("missing script arg " + name);
	}

	private String optionalArg(String name, String fallback) {
		String[] args = getScriptArgs();
		for (int i = 0; i < args.length; i++) {
			if (("-" + name).equals(args[i]) && i + 1 < args.length) return args[i + 1];
		}
		return fallback;
	}

	private int inspectNativeTables(Object dbh, boolean requireNative) throws Exception {
		Class<?> dbHandleClass = dbh.getClass();
		Class<?> tableClass = Class.forName("db.Table", true, dbHandleClass.getClassLoader());
		Class<?> schemaClass = Class.forName("db.Schema", true, dbHandleClass.getClassLoader());
		Class<?> codecClass = Class.forName("db.DBRecordCodec", true, dbHandleClass.getClassLoader());
		Method isSupported = codecClass.getDeclaredMethod("isSupported", schemaClass);
		isSupported.setAccessible(true);
		Method masterSchema = Class.forName("db.TableRecord", true, dbHandleClass.getClassLoader())
			.getDeclaredMethod("getTableRecordSchema");
		masterSchema.setAccessible(true);
		Object master = masterSchema.invoke(null);
		Field storageField = tableClass.getDeclaredField("nativeStorage");
		storageField.setAccessible(true);
		Object[] tables = (Object[]) dbHandleClass.getMethod("getTables").invoke(dbh);
		java.util.Arrays.sort(tables, java.util.Comparator.comparing(t -> {
			try { return (String) tableClass.getMethod("getName").invoke(t); }
			catch (ReflectiveOperationException e) { throw new RuntimeException(e); }
		}));
		int eligible = 0;
		int nativeCount = 0;
		long tableCalls = 0;
		for (Object table : tables) {
			Object schema = tableClass.getMethod("getSchema").invoke(table);
			boolean supported = schema != master && Boolean.TRUE.equals(isSupported.invoke(null, schema));
			if (requireNative && supported) {
				// saveAs/reload resets storage selection lazily; force the real routed read
				// before inspecting the selected backend instance.
				tableClass.getMethod("hasRecord", long.class).invoke(table, Long.MIN_VALUE);
			}
			Object storage = storageField.get(table);
			String storageClass = storage == null ? "JAVA" : storage.getClass().getName();
			if (supported) {
				eligible++;
				if (requireNative && !"db.NativeTableStorage".equals(storageClass)) {
					throw new AssertionError("eligible ProgramDB table is not NativeTableStorage: " +
						tableClass.getMethod("getName").invoke(table) + " storage=" + storageClass);
				}
				if ("db.NativeTableStorage".equals(storageClass)) {
					nativeCount++;
					long handle = ((Number) field(storage, "tableHandle")).longValue();
					long calls = ((Number) field(storage, "calls")).longValue();
					if (handle <= 0) throw new AssertionError("native table handle is not live");
					tableCalls += calls;
				}
			}
			else if (storage != null) {
				throw new AssertionError("out-of-scope table unexpectedly selected native storage");
			}
			println("B1_TABLE name=" + tableClass.getMethod("getName").invoke(table) +
				" supported=" + supported + " storage=" + storageClass);
		}
		if (requireNative && (eligible == 0 || nativeCount != eligible || tableCalls <= 0)) {
			throw new AssertionError("native table coverage/traffic failed: eligible=" + eligible +
				" native=" + nativeCount + " tableCalls=" + tableCalls);
		}
		println("B1_NATIVE_TABLES eligible=" + eligible + " native=" + nativeCount +
			" tableCalls=" + tableCalls);
		return nativeCount;
	}

	private static Object field(Object target, String name) throws Exception {
		Field f = target.getClass().getDeclaredField(name);
		f.setAccessible(true);
		return f.get(target);
	}

	private static long handleCalls(Object manager) throws Exception {
		if (!"NATIVE".equals(String.valueOf(field(manager, "impl")))) {
			return 0;
		}
		long retired = ((Number) field(manager, "retiredNativeHandleCalls")).longValue();
		long handle = ((Number) field(manager, "nativeHandle")).longValue();
		if (handle == 0) {
			return retired;
		}
		Object backend = field(manager, "nativeMgr");
		Method calls = backend.getClass().getMethod("handleCalls", long.class);
		return retired + ((Number) calls.invoke(backend, handle)).longValue();
	}
}

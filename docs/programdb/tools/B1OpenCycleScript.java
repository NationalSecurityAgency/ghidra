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

	@Override
	public void run() throws Exception {
		boolean expectNative = Boolean.parseBoolean(arg("expectNative"));
		if (expectNative && !"true".equals(System.getProperty(L0))) {
			throw new AssertionError("native-positive run requires " + L0 + "=true");
		}
		if (expectNative && !"true".equals(System.getProperty(B1))) {
			throw new AssertionError("native-positive run requires " + B1 + "=true");
		}
		if (!expectNative && !"true".equals(System.getProperty(L0))) {
			throw new AssertionError("negative run requires " + L0 + "=true");
		}
		if (!expectNative && !"false".equals(System.getProperty(B1))) {
			throw new AssertionError("negative run requires " + B1 + "=false");
		}

		System.setProperty("ghidra.native.kernel.enabled", "true");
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
		println("B1_OPEN impl=" + impl + " sourceClass=" + sourceClass + " handleCalls=" + calls);
		println("B1_DB_CODE_SOURCE=" + managerClass.getProtectionDomain().getCodeSource().getLocation());
		Class<?> loaderClass = Class.forName("db.buffers.NativeKernelLoader", true,
			managerClass.getClassLoader());
		Object loader = loaderClass.getMethod("load").invoke(null);
		println("B1_KERNEL available=" + loaderClass.getMethod("isAvailable").invoke(loader) +
			" abi=0x" + Integer.toHexString(((Integer) loaderClass.getMethod("abi").invoke(loader))));
		if (!"db.buffers.LocalManagedBufferFile".equals(sourceClass)) {
			throw new AssertionError("not the ProgramDB managed source: " + sourceClass);
		}
		if (expectNative) {
			if (!"NATIVE".equals(impl) || calls <= 0) {
				throw new AssertionError("positive per-instance identity/traffic gate failed");
			}
		}
		else if (!"JAVA".equals(impl) || calls != 0) {
			throw new AssertionError("negative Java/zero-traffic gate failed");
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

		currentProgram.save("L1 B1 open-cycle acceptance", monitor);
		boolean atCheckpoint = (boolean) managerClass.getMethod("atCheckpoint").invoke(manager);
		boolean hasUndo = (boolean) managerClass.getMethod("hasUndoCheckpoints").invoke(manager);
		boolean hasRedo = (boolean) managerClass.getMethod("hasRedoCheckpoints").invoke(manager);
		boolean changed = (boolean) managerClass.getMethod("isChanged").invoke(manager);
		if (!atCheckpoint || hasUndo || hasRedo || changed) {
			throw new AssertionError("save did not flatten checkpoints and clear change state");
		}
		Object savedSource = field(manager, "sourceFile");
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
		println("B1_RESULT PASS expectNative=" + expectNative);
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

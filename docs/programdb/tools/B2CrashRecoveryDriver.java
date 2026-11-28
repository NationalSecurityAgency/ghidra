// B2 real ProgramDB crash-recovery acceptance driver (test-only, no production hooks).
// Opens DomainFile with okToRecover=true because analyzeHeadless -process hardcodes false.
// @category ProgramDB / Validation

import java.io.File;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Objects;

import ghidra.app.script.GhidraScript;
import ghidra.app.script.GhidraState;
import ghidra.framework.model.DomainFile;
import ghidra.framework.model.Project;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Listing;
import ghidra.util.task.TaskMonitor;
import ghidra.util.task.TaskMonitorAdapter;

public class B2CrashRecoveryDriver extends GhidraScript {
	private static final String L0 = "ghidra.db.nativeBufferMgr.enabled";
	private static final String B1 = "ghidra.db.nativeManaged.enabled";
	private String runDir;
	private boolean nativeExpected = true;
	private boolean gateArmed;

	@Override
	public void run() throws Exception {
		String mode = scriptArg("mode", null);
		runDir = scriptArg("runDir", null);
		nativeExpected = Boolean.parseBoolean(scriptArg("expectNative", "true"));
		if (runDir == null) throw new IllegalArgumentException("missing -runDir");
		Files.createDirectories(new File(runDir).toPath());
		if (currentProgram == null) {
			Project project = state.getProject();
			if (project == null) throw new IllegalStateException("no project in script state");
			DomainFile file = project.getProjectData().getFile("/WinHelloCPP.exe");
			if (file == null) throw new IllegalStateException("missing /WinHelloCPP.exe");
			if (file.isVersioned() && !file.isCheckedOut()) file.checkout(true, monitor);
			currentProgram = (ghidra.program.model.listing.Program)
				file.getDomainObject(this, true, true, monitor);
			state = new GhidraState(state.getTool(), project, currentProgram, null, null, null);
		}
		inspectManager(mode);
		switch (mode) {
			case "prepare": prepare(); break;
			// The Java control runs headless, so it must not wait for a parent gate.
			case "snapshot": snapshot(nativeExpected ? "snapshot" : null); break;
			case "defaults-probe": break;
			case "ab-write": abWrite(scriptArg("slot", "A")); break;
			case "presave": preSave(); break;
						case "change-data": changeData(); break;
			case "save-rename": saveRename(); break;
			case "source-switch": sourceSwitch(); break;
			case "lock-fail": injection("lock-fail"); break;
			case "delete-fail": injection("delete-fail"); break;
			case "rename-fail": injection("rename-fail"); break;
			case "verify": verify(); break;
			default: throw new IllegalArgumentException("unknown mode " + mode);
		}
	}

	private void prepare() throws Exception {
		edit(scriptArg("comment", null), scriptArg("batchComment", null));
		end(true);
		currentProgram.save("B2 prepared v2", monitor);
		println("B2_PREPARE_SAVED version=" + version());
	}

	private Object changes() throws Exception {
		return currentProgram.getClass().getMethod("getChanges").invoke(currentProgram);
	}

	private void snapshot(String gate) throws Exception {
		edit(scriptArg("comment", null), scriptArg("batchComment", null));
		end(true);
		Class<?> changeSetClass = Class.forName("db.DBChangeSet", true, handle().getClass().getClassLoader());
		Method takeSnapshot = handle().getClass().getMethod("takeRecoverySnapshot", changeSetClass, TaskMonitor.class);
		if (!(Boolean) takeSnapshot.invoke(handle(), changes(), monitor)) {
			throw new AssertionError("snapshot was not taken");
		}
		println("B2_COMMENT " + scriptArg("comment", null));
		if (scriptArg("batchComment", null) != null) println("B2_BATCH_COMMENT " + scriptArg("batchComment", null));
		println("B2_VERSION " + version());
		File snap = recoveryFile();
		if (snap == null || !snapshotValid(snap)) throw new AssertionError("completed snapshot is not valid");
		println("B2_SNAPSHOT_DONE " + snap);
		println("B2_RECOVERY_FILE " + snap);
		println("B2_SNAPSHOT_PROGRESS " + progressJson());
		if (gate != null) {
			println("B2_STAGE " + gate);
			gate(gate);
		}
	}

	private void abWrite(String slot) throws Exception {
		String comment = scriptArg("comment", null);
		String batch = scriptArg("batchComment", null);
		edit(comment, null);
		end(true);
		TaskMonitorAdapter gateMonitor = new TaskMonitorAdapter() {
			@Override
			public void setProgress(long value) {
				super.setProgress(value);
				if (!gateArmed) {
					gateArmed = true;
					println("B2_STAGE ab-" + slot.toLowerCase() + "-write");
					try { println("B2_SNAPSHOT_PROGRESS " + progressJson()); }
					catch (Exception e) { throw new RuntimeException(e); }
					gate("ab-" + slot.toLowerCase() + "-write");
				}
			}
		};
		Class<?> changeSetClass = Class.forName("db.DBChangeSet", true, handle().getClass().getClassLoader());
		Method takeSnapshot = handle().getClass().getMethod("takeRecoverySnapshot", changeSetClass, TaskMonitor.class);
		Object changeSet = changes();
		if ("B".equals(slot)) {
			if (!(Boolean) takeSnapshot.invoke(handle(), changeSet, new TaskMonitorAdapter())) {
				throw new AssertionError("predecessor snapshot was not taken");
			}
			edit(comment, batch);
			end(true);
			changeSet = changes();
		}
		if (!(Boolean) takeSnapshot.invoke(handle(), changeSet, gateMonitor)) {
			throw new AssertionError("snapshot was not taken");
		}
		throw new AssertionError("snapshot progress gate was not reached");
	}

	private void preSave() throws Exception {
		snapshot(null);
		TaskMonitorAdapter gateMonitor = new TaskMonitorAdapter() {
			@Override
			public void setMessage(String message) {
				super.setMessage(message);
				// BufferMgr.save always emits this after the pre-save file exists and
				// before handing the save file over, so the kill window is provable.
				if (!gateArmed && "Waiting for pre-save to complete...".equals(message)) {
					gateArmed = true;
					println("B2_STAGE presave");
					gate("presave");
				}
			}
		};
		currentProgram.save("B2 presave", gateMonitor);
		throw new AssertionError("pre-save gate was not reached");
	}

	private void changeData() throws Exception {
		snapshot(null);
		TaskMonitorAdapter gateMonitor = new TaskMonitorAdapter() {
			@Override
			public void setMessage(String message) {
				super.setMessage(message);
				// Reached after change.data.gbf.tmp is fully written and before the
				// main database is renamed or the recovery snapshot is cleared.
				if (!gateArmed && "Completing file save...".equals(message)) {
					gateArmed = true;
					println("B2_STAGE change-data");
					gate("change-data");
				}
			}
		};
		currentProgram.save("B2 change-data", gateMonitor);
		throw new AssertionError("change-data gate was not reached");
	}

	private void saveRename() throws Exception {
		snapshot(null);
		int before = version();
		currentProgram.save("B2 save rename", TaskMonitor.DUMMY);
		if (version() != before + 1 || !sourceFile(managedSource()).getName().equals("db." + version() + ".gbf")) {
			throw new AssertionError("actual new generation transition not observed by driver");
		}
		println("B2_STAGE save-rename-post");
		println("B2_VERSION_BEFORE_COMMIT " + before);
		println("B2_VERSION_AFTER_COMMIT " + version());
		println("B2_NEW_DB " + sourceFile(managedSource()));
		gate("save-rename-post");
	}

	private void sourceSwitch() throws Exception {
		snapshot(null);
		Class<?> managerClass = manager().getClass();
		Class<?> sourceClass = managedSource().getClass();
		Class<?> fileManagerClass = Class.forName("db.buffers.BufferFileManager", true, managerClass.getClassLoader());
		Object bfMgr = field(managedSource(), "bfMgr");
		long checkout = ((Number) field(managedSource(), "checkinId")).longValue();
		Object target = sourceClass.getConstructor(fileManagerClass, boolean.class,
			int.class, long.class).newInstance(bfMgr, false, -1, checkout);
		Method direct = managerClass.getMethod("setDBVersionedSourceFile", sourceClass);
		println("B2_SWITCH_ENTRY reflected BufferMgr.setDBVersionedSourceFile direct=true");
		println("B2_STAGE source-switch-entry");
		gate("source-switch-entry");
		try {
			// Parent holds snapshot without FileShare.Delete: invalidation must succeed,
			// deletion must fail. This widens valid->invalid for external byte inspection.
			direct.invoke(manager(), target);
			throw new AssertionError("expected externally held delete lock to abort switch");
		}
		catch (InvocationTargetException e) {
			if (!(unwrap(e) instanceof java.io.IOException)) throw e;
			println("B2_SWITCH_DELETE_FAILURE " + unwrap(e));
		}
		File invalid = recoveryFile();
		if (invalid == null || snapshotValid(invalid)) throw new AssertionError("snapshot was not invalidated");
		println("B2_SWITCH_INVALID " + invalid);
		println("B2_STAGE source-switch-invalid");
		gate("source-switch-invalid");
		// Parent has externally recorded valid->invalid and released the delete lock.
		direct.invoke(manager(), target);
		if (recoveryFile() != null) throw new AssertionError("stale snapshot after switch");
		println("B2_SWITCH_DONE version=" + version());
		println("B2_STAGE source-switch-deleted");
		gate("source-switch-deleted");
	}

	private void injection(String kind) throws Exception {
		snapshot(null);
		println("B2_STAGE " + kind + "-ready");
		gate(kind + "-ready");
		Exception caught = null;
		try {
			if ("lock-fail".equals(kind) || "delete-fail".equals(kind)) {
				currentProgram.save("B2 " + kind, monitor);
			}
			else {
				TaskMonitorAdapter gateMonitor = new TaskMonitorAdapter() {
					@Override
					public void setMessage(String message) {
						super.setMessage(message);
						if ("Completing file save...".equals(message)) {
							println("B2_STAGE rename-fail-completing");
							gate("rename-fail-completing");
						}
					}
				};
				currentProgram.save("B2 rename-fail", gateMonitor);
			}
		}
		catch (Exception e) { caught = unwrap(e); }
		if (caught == null) throw new AssertionError(kind + " did not fail");
		println("B2_INJECTION_FAILURE " + kind + " " + caught.getClass().getName() + ": " + caught.getMessage());
		if ("lock-fail".equals(kind) || "delete-fail".equals(kind)) {
			File snap = recoveryFile();
			boolean valid = snap != null && snapshotValid(snap);
			// clearChecked() durably invalidates before deleting. FileShare.None blocks
			// the invalidation itself (snapshot stays valid); a delete-only denial lets
			// invalidation through (snapshot becomes invalid) before the delete fails.
			boolean expectedValid = "lock-fail".equals(kind);
			if (valid != expectedValid) throw new AssertionError("wrong snapshot validity after failure");
			println("B2_SNAPSHOT_AFTER_FAILURE valid=" + valid);
		}
		println("B2_INJECTION_DONE " + kind);
		gate(kind + "-unlock");
		// Keep JVM alive after unlock; parent must still hard-kill this candidate.
		println("B2_STAGE " + kind + "-postunlock");
		gate(kind + "-postunlock");
	}

	private void verify() throws Exception {
		String expectedComment = scriptArg("comment", "BASE");
		String expectedBatch = scriptArg("batchComment", null);
		boolean expectRecovery = Boolean.parseBoolean(scriptArg("expectRecovery", "false"));
		int expectedVersion = Integer.parseInt(scriptArg("expectedVersion", "2"));
		Listing listing = currentProgram.getListing();
		String actual = listing.getComment(CommentType.PLATE, currentProgram.getMinAddress());
		boolean commentOk = "BASE".equals(expectedComment)
			? "B2-PREPARED-v2".equals(actual) : expectedComment.equals(actual);
		if (!commentOk) throw new AssertionError("plate comment expected=" + expectedComment + " actual=" + actual);
		boolean batchOk = expectedBatch == null
			? listing.getComment(CommentType.PLATE, currentProgram.getMinAddress().add(1)) == null
			: expectedBatch.equals(listing.getComment(CommentType.PLATE, currentProgram.getMinAddress().add(1)));
		if (!batchOk) throw new AssertionError("batch plate comment mismatch");
		Object recoveryMgr = field(manager(), "recoveryMgr");
		Method recoveredMethod = recoveryMgr == null ? null : recoveryMgr.getClass().getDeclaredMethod("recovered");
		if (recoveredMethod != null) recoveredMethod.setAccessible(true);
		boolean recovered = recoveryMgr != null && (Boolean) recoveredMethod.invoke(recoveryMgr);
		if (recovered != expectRecovery) throw new AssertionError("recovery expected=" + expectRecovery + " actual=" + recovered);
		if (version() != expectedVersion) throw new AssertionError("version expected=" + expectedVersion + " actual=" + version());
		end(true);
		boolean hasUndo = (Boolean) manager().getClass().getMethod("hasUndoCheckpoints").invoke(manager());
		String beforeUndo = actual;
		currentProgram.undo();
		String afterUndo = listing.getComment(CommentType.PLATE, currentProgram.getMinAddress());
		currentProgram.redo();
		String afterRedo = listing.getComment(CommentType.PLATE, currentProgram.getMinAddress());
		boolean undoChanged = !Objects.equals(beforeUndo, afterUndo);
		if (hasUndo && !undoChanged) throw new AssertionError("undo checkpoint did not change comment");
		if (!hasUndo && undoChanged) throw new AssertionError("undo without checkpoint changed comment");
		if (!Objects.equals(beforeUndo, afterRedo)) throw new AssertionError("redo failed");
		if ((Boolean) manager().getClass().getMethod("hasUndoCheckpoints").invoke(manager())) throw new AssertionError("redo left undo checkpoint");
		// This script is run without -process so it can open with okToRecover=true.
		// Persist the verified recovered/base state for the following export invocation.
		currentProgram.save("B2 verified state", monitor);
		println("B2_UNDO_REDO hasUndo=" + hasUndo + " undoChanged=" + undoChanged + " redo=true");
		println("B2_VERIFY commentOk=" + commentOk + " batchOk=" + batchOk + " recovered=" + recovered + " version=" + version());
		println("B2_RESULT PASS expectNative=" + nativeExpected + " expectRecovery=" + expectRecovery);
	}

	private void edit(String comment, String batch) throws Exception {
		if (comment == null) throw new IllegalArgumentException("missing -comment");
		Listing listing = currentProgram.getListing();
		int tx = currentProgram.startTransaction("B2 crash recovery acceptance");
		try {
			listing.setComment(currentProgram.getMinAddress(), CommentType.PLATE, comment);
			if (batch != null) listing.setComment(currentProgram.getMinAddress().add(1), CommentType.PLATE, batch);
		}
		finally { currentProgram.endTransaction(tx, true); }
	}

	private void inspectManager(String mode) throws Exception {
		String impl = String.valueOf(field(manager(), "impl"));
		Object source = field(manager(), "sourceFile");
		String sourceClass = source == null ? "null" : source.getClass().getName();
		long calls = handleCalls();
		String l0 = System.getProperty(L0);
		String b1 = System.getProperty(B1);
		println("B2_IMPL " + impl + " sourceClass=" + sourceClass + " handleCalls=" + calls);
		println("B2_SWITCHES L0=" + l0 + " B1=" + b1);
		if (!"db.buffers.LocalManagedBufferFile".equals(sourceClass)) throw new AssertionError("not a real managed ProgramDB: " + sourceClass);
		if ("defaults-probe".equals(mode)) {
			// Fresh JVM with both switches unset: probe semantics win over -expectNative.
			if (l0 != null || b1 != null || !"JAVA".equals(impl) || calls != 0) throw new AssertionError("both-unset defaults gate failed");
			println("B2_DEFAULTS L0=false B1=false impl=JAVA nativeHandleCalls=0");
			println("B2_RESULT PASS defaults");
			return;
		}
		if (nativeExpected) {
			if (!"true".equals(l0) || !"true".equals(b1) || !"NATIVE".equals(impl) || calls <= 0) throw new AssertionError("native identity/traffic gate failed");
		}
		else if (!"JAVA".equals(impl) || calls != 0) throw new AssertionError("Java/zero-traffic gate failed");
	}

	private Object handle() throws Exception {
		return currentProgram.getClass().getMethod("getDBHandle").invoke(currentProgram);
	}
	private Object manager() throws Exception { return field(handle(), "bufferMgr"); }
	private Object managedSource() throws Exception { return field(manager(), "sourceFile"); }
	private int version() throws Exception { return ((Number) managedSource().getClass().getMethod("getVersion").invoke(managedSource())).intValue(); }
	private File sourceFile(Object source) throws Exception { return (File) source.getClass().getMethod("getFile").invoke(source); }
	private File recoveryFile() throws Exception {
		File dir = sourceFile(managedSource()).getParentFile();
		File a = new File(dir, "snapshotA.grf"), b = new File(dir, "snapshotB.grf");
		if (a.exists() && b.exists()) return a.lastModified() >= b.lastModified() ? a : b;
		return a.exists() ? a : b.exists() ? b : null;
	}
	private boolean snapshotValid(File file) throws Exception {
		ClassLoader dbLoader = handle().getClass().getClassLoader();
		Class<?> rfClass = Class.forName("db.buffers.RecoveryFile", true, dbLoader);
		Class<?> sourceClass = Class.forName("db.buffers.LocalBufferFile", true, dbLoader);
		java.lang.reflect.Constructor<?> ctor = rfClass.getDeclaredConstructor(sourceClass, File.class);
		ctor.setAccessible(true);
		Object rf = ctor.newInstance(managedSource(), file);
		Method isValid = rfClass.getDeclaredMethod("isValid");
		isValid.setAccessible(true);
		Method close = rfClass.getDeclaredMethod("close");
		close.setAccessible(true);
		try { return (Boolean) isValid.invoke(rf); }
		finally { close.invoke(rf); }
	}
	private String progressJson() throws Exception {
		File f = recoveryFile();
		StringBuilder sb = new StringBuilder("{\"snapshot\":");
		sb.append(f == null ? "null" : "\"" + f.getName() + "\"");
		if (f != null) sb.append(",\"length\":").append(f.length()).append(",\"mtime\":").append(f.lastModified());
		return sb.append('}').toString();
	}
	private long handleCalls() throws Exception {
		if (!"NATIVE".equals(String.valueOf(field(manager(), "impl")))) return 0;
		long retired = ((Number) field(manager(), "retiredNativeHandleCalls")).longValue();
		long handle = ((Number) field(manager(), "nativeHandle")).longValue();
		if (handle == 0) return retired;
		Object backend = field(manager(), "nativeMgr");
		return retired + ((Number) backend.getClass().getMethod("handleCalls", long.class).invoke(backend, handle)).longValue();
	}
	private void gate(String name) {
		File start = new File(runDir, name + ".stage"), release = new File(runDir, name + ".release");
		try {
			Files.write(start.toPath(), (name + "\n").getBytes(StandardCharsets.UTF_8));
			long deadline = System.currentTimeMillis() + 120000;
			while (!release.isFile()) {
				if (System.currentTimeMillis() > deadline) throw new IllegalStateException("gate timeout " + name);
				Thread.sleep(20);
			}
		}
		catch (Exception e) { throw new RuntimeException(e); }
	}
	private String scriptArg(String name, String fallback) {
		String[] args = getScriptArgs();
		for (int i = 0; i < args.length; i++) if (("-" + name).equals(args[i]) && i + 1 < args.length) return args[i + 1];
		return fallback;
	}
	private static Object field(Object target, String name) throws Exception {
		Field f = target.getClass().getDeclaredField(name); f.setAccessible(true); return f.get(target);
	}
	private static Exception unwrap(Exception e) {
		while (e instanceof InvocationTargetException && e.getCause() instanceof Exception) e = (Exception) e.getCause();
		return e;
	}
}

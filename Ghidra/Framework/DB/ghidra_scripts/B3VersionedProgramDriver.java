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
// L1 B3 versioned ProgramDB acceptance driver (test-only, no production hooks).
//
// Proves design 9.5: an older version of a real program database, reconstructed
// through the .ver.N.gbf chain, opens as a ProgramDB whose exported state is
// byte-comparable with the native version handler on and off. The store is built
// here from the project program, the old version is exported through the same
// ExportStateScript used by the B1/B2 gates, and compare-db.ps1 does the diff.
//
// Modes (arguments are "-name value" pairs):
//   -mode build  -store <dir>
//       Snapshot the open project program (WinHelloCPP.exe) with
//       DBHandle.saveAs(LocalBufferFile, false, monitor), make version 1 with a
//       VersionedDatabase + test VersionedDBListener, then rewrite one fixed
//       buffer index through openBufferFileForUpdate(0).getSaveFile() and
//       saveCompleted(true) to create version 2. Prints
//       "B3_BUILD store=<dir> versions=<n>".
//   -mode export -store <dir> -version <n> -jsonOut <path>
//       VersionedDatabase.openBufferFile(n, -1) -> DBHandle -> ProgramDB
//       (OpenMode.IMMUTABLE) and export the program state JSON. Prints
//       "B3_IMPL impl=<NATIVE|JAVA> calls=<n>" and
//       "B3_EXPORT version=<n> functions=<n> decompiled=<n>".
//   -mode defaults -store <dir> [-version <n>]
//       Fresh JVM, both native switches unset: the old-version open must install
//       the Java handler. Prints "B3_DEFAULTS".
//   -mode probe-one -store <dir> [-version <n>]
//       Exactly one native switch on: the old-version open must still be Java.
//
// Markers (exact):
//   B3_BUILD store=<dir> versions=<n>
//   B3_EXPORT version=<v> functions=<n> decompiled=<n>
//   B3_IMPL impl=NATIVE|JAVA calls=<n>
//   B3_DEFAULTS
//   B3_RESULT PASS
//
// Build layout: <store>/program.gbf is the saveAs snapshot which seeds version 1
// and <store>/db is the VersionedDatabase (db.<n>.gbf + ver.<n>.gbf); export and
// the probes read <store>/db.
//
// Notes:
// - This tree has no OpenMode.READ_ONLY; IMMUTABLE is the read-only open mode
//   (ProgramDB sets the transaction manager immutable at the end of its ctor).
// - ExportStateScript is driven through set() + run(), not execute():
//   GhidraScript.execute() starts a script transaction and an immutable program
//   rejects it with "Transaction not permitted: read-only".
// - B3VersionedProgramDriver.java and ExportStateScript.java must be staged in the
//   same script directory; a Ghidra Java source bundle compiles the directory as
//   one unit, which is what makes the direct ExportStateScript reference valid.
// - Test-only reflection observes db.buffers internals exactly like the B2 driver
//   (versionFileHandler field, impl()/nativeCalls(), NativeVersionBackend.tryLoad).
//   It is never used by production code.
//
// @category ProgramDB / Validation

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Arrays;

import db.DBHandle;
import db.buffers.BufferFileBlock;
import db.buffers.DataBuffer;
import db.buffers.LocalBufferFile;
import db.buffers.LocalManagedBufferFile;
import db.buffers.ManagedBufferFile;
import ghidra.app.script.GhidraScript;
import ghidra.app.script.GhidraState;
import ghidra.app.script.ScriptControls;
import ghidra.framework.data.OpenMode;
import ghidra.framework.model.DomainFile;
import ghidra.framework.model.Project;
import ghidra.framework.store.db.VersionedDatabase;
import ghidra.framework.store.db.VersionedDBListener;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;
import utilities.util.FileUtilities;

public class B3VersionedProgramDriver extends GhidraScript {

	private static final String L0 = "ghidra.db.nativeBufferMgr.enabled";
	private static final String B1 = "ghidra.db.nativeManaged.enabled";

	/** Subdirectory of -store which holds the VersionedDatabase (db.*.gbf/ver.*.gbf). */
	private static final String DB_DIR = "db";
	/** SaveAs snapshot of the project program which becomes version 1. */
	private static final String SOURCE_FILE = "program.gbf";

	/** Buffer index rewritten to create version 2 (recorded by ver.1.gbf). */
	private static final int WRITE_INDEX = 2;
	/** LocalBufferFile block prefix: one flags byte, then a big-endian buffer id. */
	private static final int BLOCK_PREFIX = 5;
	/** Buffer id written with WRITE_INDEX; arbitrary but far from real db buffer ids. */
	private static final int WRITE_BUFFER_ID = 0x7B300002;
	/** Fill byte of the written buffer; only its presence matters to the gate. */
	private static final byte WRITE_FILL = (byte) 0xB3;

	@Override
	public void run() throws Exception {
		String mode = scriptArg("mode", null);
		if (mode == null) {
			throw new IllegalArgumentException("missing -mode (build|export|defaults|probe-one)");
		}
		switch (mode) {
			case "build": build(); break;
			case "export": export(); break;
			case "dump-old": dumpOld(); break;
			case "defaults": probe(true); break;
			case "probe-one": probe(false); break;
			default: throw new IllegalArgumentException("unknown mode " + mode);
		}
	}

	// ------------------------------------------------------------------ build

	private void build() throws Exception {
		File store = storeArg();
		File dbDir = new File(store, DB_DIR);
		if (store.exists() && !FileUtilities.deleteDir(store)) {
			throw new IOException("unable to clear store " + store);
		}
		Files.createDirectories(store.toPath());

		Program program = projectProgram();
		DBHandle dbh = ((ProgramDB) program).getDBHandle();
		if (dbh == null) {
			throw new IllegalStateException("project program has no database handle");
		}

		TestListener listener = new TestListener();
		VersionedDatabase db;
		// saveAs(outFile, associateWithNewFile=false) writes the whole database and
		// leaves dst read-only, so the same file object seeds version 1.
		LocalBufferFile dst = new LocalBufferFile(new File(store, SOURCE_FILE),
			dbh.getBufferSize());
		try {
			// The postScript runs inside a transaction; DBHandle.saveAs refuses to
			// save while one is open (B2 driver ends it the same way).
			end(true);
			dbh.saveAs(dst, false, monitor);
			db = new VersionedDatabase(dbDir, dst, listener, 0, "L1 B3 v1", monitor);
		}
		finally {
			dst.close();
		}
		if (db.getCurrentVersion() != 1) {
			throw new AssertionError("version 1 expected, got " + db.getCurrentVersion());
		}
		if (listener.versions != 1 || listener.getCheckoutVersion(0) != 1) {
			throw new AssertionError("listener must see version 1 and check out version 1; got "
				+ listener.versions);
		}

		writeSecondVersion(db);

		int versions = db.getCurrentVersion();
		if (versions != 2) {
			throw new AssertionError("version 2 expected, got " + versions);
		}
		if (!versionFile(dbDir, 1).isFile()) {
			throw new AssertionError("creating version 2 must write ver.1.gbf");
		}
		println("B3_BUILD store=" + dbDir.getAbsolutePath() + " versions=" + versions);
		println("B3_RESULT PASS");
	}

	/**
	 * Create version 2 by rewriting one fixed buffer index, exactly like
	 * VersionedDatabaseVersionFileTest does. The buffer id/fill are arbitrary: only
	 * ver.1.gbf's old copy of this index is read back, and version 1 is exported.
	 */
	private void writeSecondVersion(VersionedDatabase db) throws Exception {
		LocalManagedBufferFile bf = db.openBufferFileForUpdate(0);
		try {
			ManagedBufferFile saveFile = bf.getSaveFile();
			if (saveFile == null) {
				throw new AssertionError("openBufferFileForUpdate returned no save file");
			}
			try {
				int count = saveFile.getIndexCount();
				if (count <= WRITE_INDEX) {
					throw new AssertionError("database has only " + count +
						" buffers; cannot rewrite index " + WRITE_INDEX);
				}
				saveFile.put(fixedBuffer(saveFile.getBufferSize()), WRITE_INDEX);
				bf.saveCompleted(true);
			}
			finally {
				saveFile.close();
			}
		}
		finally {
			bf.close();
		}
	}

	private static DataBuffer fixedBuffer(int bufferSize) {
		byte[] block = new byte[BLOCK_PREFIX + bufferSize];
		block[0] = 0; // not an empty block
		block[1] = (byte) (WRITE_BUFFER_ID >>> 24);
		block[2] = (byte) (WRITE_BUFFER_ID >>> 16);
		block[3] = (byte) (WRITE_BUFFER_ID >>> 8);
		block[4] = (byte) WRITE_BUFFER_ID;
		Arrays.fill(block, BLOCK_PREFIX, block.length, WRITE_FILL);
		// Public block conversion; DataBuffer's own mutators are package-private.
		return LocalBufferFile.getDataBuffer(new BufferFileBlock(1, block));
	}

	// -------------------------------------------------------------- dump-old

	/** Diagnostic only: dump every reconstructed old-version buffer, native vs Java. */
	private void dumpOld() throws Exception {
		File store = storeArg();
		int version = integerArg("version", 1);
		String out = scriptArg("dumpOut", null);
		if (out == null) {
			throw new IllegalArgumentException("missing -dumpOut");
		}
		VersionedDatabase db = new VersionedDatabase(new File(store, DB_DIR), new TestListener());
		requireOlderVersion(db, version);
		StringBuilder sb = new StringBuilder();
		LocalManagedBufferFile bf = null;
		try {
			bf = db.openBufferFile(version, -1);
			ObservedHandler handler = observeHandler(bf);
			sb.append("IMPL ").append(handler.impl).append(" calls=").append(handler.calls).append('\n');
			sb.append("META count=").append(bf.getIndexCount())
				.append(" size=").append(bf.getBufferSize())
				.append(" free=").append(Arrays.toString(bf.getFreeIndexes()))
				.append('\n');
			String[] pnames = bf.getParameterNames();
			Arrays.sort(pnames);
			for (String pn : pnames) {
				sb.append("PARAM ").append(pn).append('=').append(bf.getParameter(pn)).append('\n');
			}
			int count = bf.getIndexCount();
			for (int i = 0; i < count; i++) {
				DataBuffer buf = new DataBuffer();
				bf.get(buf, i);
				int len = buf.length();
				byte[] bytes = len == 0 ? new byte[0] : buf.get(0, len);
				sb.append("IDX ").append(i)
					.append(" id=").append(buf.getId())
					.append(" empty=").append(buf.isEmpty())
					.append(" len=").append(len)
					.append(" hash=").append(Arrays.hashCode(bytes))
					.append(" head=").append(hex(bytes, 16))
					.append('\n');
			}
			println("DUMP_OLD impl=" + handler.impl + " count=" + count + " out=" + out);
		}
		finally {
			if (bf != null) {
				bf.dispose();
			}
		}
		Files.write(new File(out).toPath(), sb.toString().getBytes(StandardCharsets.UTF_8));
	}

	private static String hex(byte[] bytes, int max) {
		StringBuilder sb = new StringBuilder();
		for (int i = 0; i < Math.min(max, bytes.length); i++) {
			sb.append(String.format("%02x", bytes[i] & 0xff));
		}
		return sb.toString();
	}

	// ----------------------------------------------------------------- export

	private void export() throws Exception {
		File store = storeArg();
		int version = integerArg("version", 1);
		String jsonOut = scriptArg("jsonOut", null);
		if (jsonOut == null) {
			throw new IllegalArgumentException("missing -jsonOut");
		}
		File dbDir = new File(store, DB_DIR);
		VersionedDatabase db = new VersionedDatabase(dbDir, new TestListener());
		requireOlderVersion(db, version);

		LocalManagedBufferFile bf = null;
		DBHandle dbh = null;
		ProgramDB program = null;
		try {
			try {
				bf = db.openBufferFile(version, -1);
			}
			catch (IOException e) {
				// A native handler is selected before it parses anything, so a corrupt
				// chain still proves "no Java fallback": report the selection without a
				// handler (calls=0 - construction never completed) and rethrow verbatim.
				println("B3_IMPL impl=" + (nativeBackendLoaded() ? "NATIVE" : "JAVA") + " calls=0");
				throw e;
			}
			ObservedHandler handler = observeHandler(bf);
			println("B3_IMPL impl=" + handler.impl + " calls=" + handler.calls);

			dbh = new DBHandle(bf);
			program = new ProgramDB(dbh, OpenMode.IMMUTABLE, monitor, this);
			ExportCounts counts = exportState(program, jsonOut);
			println("B3_EXPORT version=" + version + " functions=" + counts.functions +
				" decompiled=" + counts.decompiled);
			println("B3_RESULT PASS");
		}
		finally {
			if (program != null) {
				program.release(this);
			}
			if (dbh != null) {
				dbh.close();
			}
			if (bf != null) {
				bf.dispose();
			}
		}
	}

	/**
	 * Export the reconstructed program through the B2 JSON exporter. ExportStateScript
	 * is run directly (its run() is public): GhidraScript.execute() starts a script
	 * transaction and this program is immutable, so execute() would fail before any
	 * section is written.
	 * @return the counts the exporter reported for the functions/decompiled sections
	 */
	private ExportCounts exportState(ProgramDB program, String jsonOut) throws Exception {
		ByteArrayOutputStream captured = new ByteArrayOutputStream();
		ExportStateScript exporter = new ExportStateScript();
		exporter.setScriptArgs(new String[] { "-jsonOut", jsonOut });
		exporter.set(
			new GhidraState(state.getTool(), state.getProject(), program, null, null, null),
			new ScriptControls(captured, captured, monitor));
		exporter.run();

		String log = captured.toString(StandardCharsets.UTF_8.name());
		long functions = -1;
		long decompiled = -1;
		for (String line : log.split("\\R")) {
			if (line.startsWith("EXPORT functions ")) {
				functions = Long.parseLong(line.substring("EXPORT functions ".length()).trim());
			}
			else if (line.startsWith("EXPORT decompiled ")) {
				decompiled = Long.parseLong(line.substring("EXPORT decompiled ".length()).trim());
			}
			if (line.startsWith("EXPORT ")) {
				println(line);
			}
		}
		if (functions <= 0) {
			throw new AssertionError("export reported no functions (log:\n" + log + ")");
		}
		if (decompiled != functions) {
			throw new AssertionError("decompiled total " + decompiled + " != functions " +
				functions + "; the JSON decompiled section must not be capped");
		}

		File out = new File(jsonOut).getAbsoluteFile();
		if (!out.isFile() || out.length() == 0) {
			throw new AssertionError("missing export JSON " + out);
		}
		String json = new String(Files.readAllBytes(out.toPath()), StandardCharsets.UTF_8);
		if (!json.contains("\"schema\": \"ghidra-program-state/1\"")) {
			throw new AssertionError("unexpected export schema in " + out);
		}
		if (!json.contains("\"truncatedSections\": []")) {
			throw new AssertionError("exported state has truncated sections: " + out);
		}
		return new ExportCounts(functions, decompiled);
	}

	// ------------------------------------------------------ defaults/probe-one

	/**
	 * Negative selection gates: the old-version open must install the Java handler
	 * and make zero native calls.
	 * @param defaults true for a fresh JVM with both switches unset, false for
	 * exactly one switch on
	 */
	private void probe(boolean defaults) throws Exception {
		String l0 = System.getProperty(L0);
		String b1 = System.getProperty(B1);
		if (defaults) {
			if (l0 != null || b1 != null) {
				throw new AssertionError("both native switches must be unset; L0=" + l0 +
					" B1=" + b1);
			}
		}
		else if (switchOn(L0) == switchOn(B1)) {
			throw new IllegalArgumentException(
				"probe-one needs exactly one native switch on; L0=" + l0 + " B1=" + b1);
		}

		File dbDir = new File(storeArg(), DB_DIR);
		int version = integerArg("version", 1);
		VersionedDatabase db = new VersionedDatabase(dbDir, new TestListener());
		requireOlderVersion(db, version);

		LocalManagedBufferFile bf = db.openBufferFile(version, -1);
		ObservedHandler handler;
		try {
			handler = observeHandler(bf);
		}
		finally {
			bf.dispose();
		}
		println("B3_IMPL impl=" + handler.impl + " calls=" + handler.calls);
		if (!"JAVA".equals(handler.impl)) {
			throw new AssertionError("Java handler expected, got " + handler.impl);
		}
		if (handler.calls != 0) {
			throw new AssertionError("Java handler made native calls: " + handler.calls);
		}
		if (defaults) {
			println("B3_DEFAULTS");
		}
		println("B3_RESULT PASS");
	}

	// ---------------------------------------------------------------- helpers

	private Program projectProgram() throws Exception {
		if (currentProgram != null) {
			return currentProgram;
		}
		Project project = state.getProject();
		if (project == null) {
			throw new IllegalStateException("no project in script state");
		}
		DomainFile file = project.getProjectData().getFile("/WinHelloCPP.exe");
		if (file == null) {
			throw new IllegalStateException("missing /WinHelloCPP.exe");
		}
		// Same open as the B2 driver: analyzeHeadless -process hardcodes
		// okToRecover=false and this driver must not depend on recovery state.
		if (file.isVersioned() && !file.isCheckedOut()) {
			file.checkout(true, monitor);
		}
		Program program = (Program) file.getDomainObject(this, true, true, monitor);
		state = new GhidraState(state.getTool(), project, program, null, null, null);
		return program;
	}

	private static void requireOlderVersion(VersionedDatabase db, int version) {
		if (version >= db.getCurrentVersion()) {
			throw new IllegalArgumentException("version " + version +
				" is not older than the current version " + db.getCurrentVersion() +
				"; only version-file reconstructed opens install a handler");
		}
	}

	private static File versionFile(File dbDir, int version) {
		return new File(dbDir, "ver." + version + ".gbf");
	}

	private ObservedHandler observeHandler(Object bf) throws Exception {
		Object handler = field(bf, "versionFileHandler");
		if (handler == null) {
			throw new AssertionError("an older-version open must install a version file handler");
		}
		Method implMethod = handler.getClass().getDeclaredMethod("impl");
		implMethod.setAccessible(true);
		Method callsMethod = handler.getClass().getDeclaredMethod("nativeCalls");
		callsMethod.setAccessible(true);
		String impl = (String) implMethod.invoke(handler);
		long calls = ((Number) callsMethod.invoke(handler)).longValue();
		return new ObservedHandler(impl, calls);
	}

	/**
	 * Selection probe used when the chain cannot be opened: VersionHandlers picks the
	 * native handler only when NativeVersionBackend.tryLoad() succeeds (both switches
	 * are already checked there), and it never retries with Java afterwards.
	 */
	private static boolean nativeBackendLoaded() {
		try {
			Class<?> c = Class.forName("db.buffers.NativeVersionBackend");
			Method tryLoad = c.getDeclaredMethod("tryLoad");
			tryLoad.setAccessible(true);
			return tryLoad.invoke(null) != null;
		}
		catch (Exception | LinkageError e) {
			return false;
		}
	}

	private static boolean switchOn(String name) {
		String value = System.getProperty(name);
		if (value == null) {
			return false;
		}
		value = value.trim();
		return value.equalsIgnoreCase("true") || value.equals("1");
	}

	private File storeArg() {
		String store = scriptArg("store", null);
		if (store == null) {
			throw new IllegalArgumentException("missing -store");
		}
		File dir = new File(store).getAbsoluteFile();
		if (dir.getParentFile() == null) {
			throw new IllegalArgumentException("refusing to use a filesystem root as -store: " + dir);
		}
		return dir;
	}

	private int integerArg(String name, int fallback) {
		String value = scriptArg(name, null);
		if (value == null) {
			return fallback;
		}
		try {
			return Integer.parseInt(value.trim());
		}
		catch (NumberFormatException e) {
			throw new IllegalArgumentException("-" + name + " must be an integer: " + value);
		}
	}

	private String scriptArg(String name, String fallback) {
		String[] args = getScriptArgs();
		for (int i = 0; i < args.length; i++) {
			if (("-" + name).equals(args[i]) && i + 1 < args.length) {
				return args[i + 1];
			}
		}
		return fallback;
	}

	private static Object field(Object target, String name) throws Exception {
		Field f = target.getClass().getDeclaredField(name);
		f.setAccessible(true);
		return f.get(target);
	}

	private static final class ObservedHandler {
		final String impl;
		final long calls;

		ObservedHandler(String impl, long calls) {
			this.impl = impl;
			this.calls = calls;
		}
	}

	private static final class ExportCounts {
		final long functions;
		final long decompiled;

		ExportCounts(long functions, long decompiled) {
			this.functions = functions;
			this.decompiled = decompiled;
		}
	}

	/**
	 * Test checkout listener: version 1 is created from checkoutId 0, and every
	 * created version advances the checkout version so the next save is based on it.
	 */
	private static final class TestListener implements VersionedDBListener {

		int versions;

		@Override
		public void versionsChanged(int minVersion, int currentVersion) {
			// not used
		}

		@Override
		public boolean versionCreated(VersionedDatabase db, int version, long time, String comment,
				long checkinId) {
			versions = version;
			return true;
		}

		@Override
		public void versionDeleted(int version) {
			// not used
		}

		@Override
		public int getCheckoutVersion(long checkoutId) {
			// 0 before version 1 exists (source-based ctor), 1 when version 2 is saved.
			return versions;
		}

		@Override
		public void checkinCompleted(long checkoutId) {
			// not used
		}
	}
}
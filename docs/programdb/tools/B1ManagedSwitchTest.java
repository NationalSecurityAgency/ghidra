// Controlled B1 source-switch and checkpoint-flattening gate.
// Compile against the worktree DB/Generic/Utility jars, then run once per mode.
// @category ProgramDB / Validation

package db.buffers;

import java.io.File;
import java.lang.reflect.Field;
import java.nio.file.Files;
import java.util.Arrays;

import db.buffers.BufferFileManager;
import db.buffers.BufferMgr;
import db.buffers.DataBuffer;
import db.buffers.LocalManagedBufferFile;

public class B1ManagedSwitchTest {
	private static final int SIZE = 1024;
	private static final String L0 = "ghidra.db.nativeBufferMgr.enabled";
	private static final String B1 = "ghidra.db.nativeManaged.enabled";

	public static void main(String[] args) throws Exception {
		if (args.length != 1) {
			throw new IllegalArgumentException("usage: B1ManagedSwitchTest <scratch-dir>");
		}
		File dir = new File(args[0]);
		deleteRecursively(dir);
		if (!dir.mkdirs()) {
			throw new IllegalStateException("cannot create " + dir);
		}
		boolean nativeMode = Boolean.parseBoolean(System.getProperty(B1));
		FilesManager sourceFiles = new FilesManager(dir, "source");
		create(sourceFiles, 111, new byte[] { 11, 12, 13 }, new int[] { 1 });
		LocalManagedBufferFile source = new LocalManagedBufferFile(sourceFiles, true, -1, 1);
		BufferMgr manager = new BufferMgr(source);
		try {
			assertImpl(manager, nativeMode ? "NATIVE" : "JAVA");
			DataBuffer changed = manager.createBuffer();
			changed.put(0, new byte[] { 21, 22, 23 });
			int changedId = changed.getId();
			manager.releaseBuffer(changed);
			manager.checkpoint();
			check(manager.hasUndoCheckpoints(), "checkpoint must be undoable before switch");

			FilesManager targetFiles = new FilesManager(dir, "target");
			create(targetFiles, 222, new byte[] { 31, 32, 33 }, new int[] { 3, 1, 2 });
			LocalManagedBufferFile target = new LocalManagedBufferFile(targetFiles, false, -1, 1);
			manager.setDBVersionedSourceFile(target);

			check(manager.atCheckpoint(), "source switch must land at checkpoint");
			check(!manager.hasUndoCheckpoints(), "source switch must clear undo");
			check(!manager.hasRedoCheckpoints(), "source switch must clear redo");
			check(!manager.isChanged(), "source switch must clear changed state");
			DataBuffer read = manager.getBuffer(0);
			try {
				check(Arrays.equals(new byte[] { 31, 32, 33 }, read.get(0, 3)),
					"source switch must read replacement buffer");
			}
			finally {
				manager.releaseBuffer(read);
			}
			LocalManagedBufferFile adopted = (LocalManagedBufferFile) manager.getSourceFile();
			int[] freeIndexes = adopted.getFreeIndexes();
			int[] expectedFreeIndexes = { 1, 2, 3 };
			check(Arrays.equals(expectedFreeIndexes, freeIndexes),
				"replacement free list must retain exact sorted order: expected=" +
					Arrays.toString(expectedFreeIndexes) + " actual=" + Arrays.toString(freeIndexes));
			System.out.println("B1_SWITCH impl=" + impl(manager) + " atCheckpoint=true hasUndo=false " +
				"hasRedo=false isChanged=false replacementRead=true freeList=true freeIndexes=" +
				Arrays.toString(freeIndexes) + " changedId=" + changedId);
			System.out.println("B1_RESULT PASS nativeMode=" + nativeMode);
		}
		finally {
			manager.dispose();
			deleteRecursively(dir);
		}
	}

	private static void create(FilesManager files, long id, byte[] data, int[] freeIndexes)
			throws Exception {
		LocalManagedBufferFile file = new LocalManagedBufferFile(SIZE, files, 1);
		try {
			file.setFileId(id);
			DataBuffer buffer = new DataBuffer(SIZE);
			buffer.put(0, data);
			file.put(buffer, 0);
			int maxFreeIndex = freeIndexes[0];
			for (int freeIndex : freeIndexes) {
				maxFreeIndex = Math.max(maxFreeIndex, freeIndex);
			}
			DataBuffer spare = new DataBuffer(SIZE);
			spare.put(0, new byte[] { 41, 42, 43 });
			file.put(spare, maxFreeIndex);
			file.setFreeIndexes(freeIndexes);
			file.setParameter("B1.Order", 7);
		}
		finally {
			file.close();
		}
	}

	private static String impl(BufferMgr manager) throws Exception {
		Field field = BufferMgr.class.getDeclaredField("impl");
		field.setAccessible(true);
		return String.valueOf(field.get(manager));
	}

	private static void assertImpl(BufferMgr manager, String expected) throws Exception {
		check(expected.equals(impl(manager)), "expected impl=" + expected + " actual=" + impl(manager));
	}

	private static void check(boolean condition, String message) {
		if (!condition) {
			throw new AssertionError(message);
		}
	}

	private static void deleteRecursively(File file) {
		if (file == null || !file.exists()) {
			return;
		}
		File[] children = file.listFiles();
		if (children != null) {
			for (File child : children) {
				deleteRecursively(child);
			}
		}
		file.delete();
	}

	private static class FilesManager implements BufferFileManager {
		private final File dir;
		private final String name;
		private int version;

		FilesManager(File dir, String name) {
			this.dir = dir;
			this.name = name;
		}

		@Override
		public int getCurrentVersion() {
			return version;
		}

		@Override
		public File getBufferFile(int version) {
			return new File(dir, name + version + ".bf");
		}

		@Override
		public File getVersionFile(int version) {
			return null;
		}

		@Override
		public File getChangeDataFile(int version) {
			return null;
		}

		@Override
		public File getChangeMapFile() {
			return new File(dir, name + ".map");
		}

		@Override
		public void versionCreated(int version, String comment, long checkinId) {
			this.version = version;
		}

		@Override
		public void updateEnded(long checkinId) {
		}
	}
}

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
package db.buffers;

import java.io.File;
import java.util.Arrays;

/**
 * Standalone driver for the {@link LocalBufferFile#renameFile(File)} contract.
 * <p>
 * {@code LocalManagedBufferFile.saveCompleted} renames the saved buffer file into place and
 * then calls {@link LocalBufferFile#setReadOnly()}.  The buffer file must keep working against
 * the new path after the rename, in both the pure-Java and the native-backed
 * ({@code -Dghidra.db.nativeBuffers.enabled=true}) plane.  This driver is compiled and run
 * outside the build tree (see docs/programdb/NATIVE-RENAME-FIX.md); it exits non-zero on
 * failure so it can be used as a red/green gate.
 * <p>
 * Usage: {@code java db.buffers.LocalBufferFileRenameTest run <workDir>}
 */
public class LocalBufferFileRenameTest {

	private static final int BUFFER_SIZE = 4091;
	private static final int BLOCK_PAYLOAD = BUFFER_SIZE;

	private static int failures = 0;

	public static void main(String[] args) throws Exception {
		if (args.length != 2 || !"run".equals(args[0])) {
			System.out.println("usage: LocalBufferFileRenameTest run <workDir>");
			System.exit(2);
		}
		File work = new File(args[1]);
		if (!work.isDirectory() && !work.mkdirs()) {
			System.out.println("cannot create work dir " + work);
			System.exit(2);
		}

		renameThenSetReadOnly(work);
		renameThenReadWriteDelete(work);

		System.out.println("RESULT " + (failures == 0 ? "PASS" : "FAIL"));
		System.out.println("FAILURES=" + failures);
		System.exit(failures == 0 ? 0 : 1);
	}

	/**
	 * The exact saveCompleted sequence: write, rename into place, make read-only, then keep
	 * reading blocks through the renamed file.
	 * @param work work directory
	 * @throws Exception on unexpected failure
	 */
	private static void renameThenSetReadOnly(File work) throws Exception {
		File oldFile = new File(work, "rename-ro-old.gbf");
		File newFile = new File(work, "rename-ro-new.gbf");
		deleteStale(oldFile, newFile);

		LocalBufferFile bf = new LocalBufferFile(oldFile, BUFFER_SIZE);
		boolean nativeBacked = bf.isNativeBacked();
		System.out.println("NATIVE_BACKED_RENAME_RO=" + nativeBacked);

		byte[] payload0 = filled(0x11);
		byte[] payload1 = filled(0x22);
		putPayload(bf, 0, 101, payload0);
		putPayload(bf, 1, 102, payload1);

		boolean renamed = bf.renameFile(newFile);
		step("1-rename-into-place", renamed && !oldFile.exists() && newFile.exists(),
			"renamed=" + renamed + " oldExists=" + oldFile.exists() + " newExists="
					+ newFile.exists());

		boolean readOnly = false;
		Throwable failure = null;
		try {
			readOnly = bf.setReadOnly();
		}
		catch (Throwable t) {
			failure = t;
		}
		step("1-set-readonly-after-rename", failure == null && readOnly,
			failure == null ? "readOnly=" + readOnly : failure.toString());

		if (failure == null) {
			boolean blocksOK = hasPayload(bf, 0, 101, payload0)
					&& hasPayload(bf, 1, 102, payload1);
			step("1-get-after-set-readonly", blocksOK, "blocks=0,1");
		}
		bf.close();

		// Reopening the renamed file must see the committed data at the new path.
		LocalBufferFile reopened = new LocalBufferFile(newFile, true);
		System.out.println("NATIVE_BACKED_RENAME_RO_REOPEN=" + reopened.isNativeBacked());
		step("1-reopen-new-path", hasPayload(reopened, 0, 101, payload0)
				&& hasPayload(reopened, 1, 102, payload1), "path=" + newFile.getName());
		reopened.close();
	}

	/**
	 * Rename a writable buffer file, then continue reading and writing through it, then
	 * delete it without closing first (the save-failure cleanup path).
	 * @param work work directory
	 * @throws Exception on unexpected failure
	 */
	private static void renameThenReadWriteDelete(File work) throws Exception {
		File oldFile = new File(work, "rename-rw-old.gbf");
		File newFile = new File(work, "rename-rw-new.gbf");
		deleteStale(oldFile, newFile);

		LocalBufferFile bf = new LocalBufferFile(oldFile, BUFFER_SIZE);
		System.out.println("NATIVE_BACKED_RENAME_RW=" + bf.isNativeBacked());

		byte[] payload0 = filled(0x33);
		byte[] payload1 = filled(0x44);
		putPayload(bf, 0, 201, payload0);

		boolean renamed = bf.renameFile(newFile);
		step("2-rename", renamed && newFile.exists(), "renamed=" + renamed);

		step("2-get-after-rename", hasPayload(bf, 0, 201, payload0), "block=0");

		putPayload(bf, 1, 202, payload1);
		step("2-put-after-rename", hasPayload(bf, 1, 202, payload1), "block=1");

		boolean deleted = bf.delete();
		step("2-delete-after-rename", deleted && !newFile.exists() && !oldFile.exists(),
			"deleted=" + deleted + " newExists=" + newFile.exists() + " oldExists="
					+ oldFile.exists());
	}

	private static void putPayload(LocalBufferFile bf, int index, int id, byte[] payload)
			throws Exception {
		DataBuffer buf = new DataBuffer(BUFFER_SIZE);
		buf.setData(payload);
		buf.setId(id);
		buf.setEmpty(false);
		bf.put(buf, index);
	}

	private static boolean hasPayload(LocalBufferFile bf, int index, int id, byte[] payload)
			throws Exception {
		DataBuffer buf = new DataBuffer(BUFFER_SIZE);
		bf.get(buf, index);
		return !buf.isEmpty() && buf.getId() == id && Arrays.equals(buf.getData(), payload);
	}

	private static byte[] filled(int value) {
		byte[] payload = new byte[BLOCK_PAYLOAD];
		Arrays.fill(payload, (byte) value);
		return payload;
	}

	private static void deleteStale(File... files) {
		for (File f : files) {
			if (f.exists() && !f.delete()) {
				throw new IllegalStateException("cannot delete " + f);
			}
		}
	}

	private static void step(String name, boolean pass, String detail) {
		if (!pass) {
			failures++;
		}
		System.out.println("STEP " + name + " " + (pass ? "PASS" : "FAIL") + " " + detail);
	}
}
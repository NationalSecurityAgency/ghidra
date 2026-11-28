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
package ghidra.framework.store.db;

import static org.junit.Assert.*;

import java.io.File;
import java.io.IOException;
import java.util.Arrays;

import org.junit.*;

import db.buffers.*;
import generic.test.AbstractGenericTest;
import ghidra.util.task.TaskMonitor;
import utilities.util.FileUtilities;

/**
 * L1 B3 gate on the real local {@link VersionedDatabase} flows: opening an older
 * version and merging a checked-out {@link PrivateDatabase} from a newer version
 * must go through the {@code .ver.N.gbf} handler facade and must behave
 * identically with the native handler on and off.
 * <p>
 * Fixture: a temporary 40-buffer source file (buffer size 1024, parameters
 * {@code A/B/C}, free indexes {3,7}) becomes version 1. Two saves of the real
 * store produce the version file chain:
 * <ul>
 * <li>version 2 rewrites index 2 and sets {@code A=0x12}; {@code ver.1.gbf} is
 * written by the Java write side ({@code VersionFile}) and holds version 1's
 * parameters, free list, buffer count, file id and the old copy of index 2,</li>
 * <li>version 3 rewrites index 15 and sets {@code B=0x23}; {@code ver.2.gbf}
 * holds version 2's metadata and the old copy of index 15.</li>
 * </ul>
 * Contents are a function of the index ({@code id = 100+i},
 * {@code fill = 0x10+i}), so every expected buffer, parameter and free list
 * below is computed from this scenario and never from the other JVM mode.
 * <p>
 * The handler installed by {@code LocalManagedBufferFile} is observed through
 * its private {@code versionFileHandler} field (test reflection only, no product
 * hook); the mode is decided by the same two system properties as
 * {@code VersionFileNativeTest}, and the test asserts the mode-appropriate
 * implementation instead of skipping.
 */
public class VersionedDatabaseVersionFileTest extends AbstractGenericTest {

	private static final String L0_PROP = "ghidra.db.nativeBufferMgr.enabled";
	private static final String B1_PROP = "ghidra.db.nativeManaged.enabled";

	private static final int BUFFER_SIZE = 1024;
	private static final int BUFFER_COUNT = 40;
	/** Buffer file block prefix: one flags byte followed by the big-endian buffer id. */
	private static final int BLOCK_PREFIX = 5;

	/** Indexes that are free in version 1 and stay empty in every version. */
	private static final int[] FREE_INDEXES = { 3, 7 };
	/** Index rewritten by version 2 (recorded in {@code ver.1.gbf}). */
	private static final int V2_INDEX = 2;
	/** Index rewritten by version 3 (recorded in {@code ver.2.gbf}). */
	private static final int V3_INDEX = 15;
	/** Index written locally in the checkout before the merge. */
	private static final int LOCAL_INDEX = 5;

	private static final int V1_A = 0x11;
	private static final int V1_B = 0x22;
	private static final int V1_C = 0x33;
	private static final int V2_A = 0x12;
	private static final int V2_B = 0x22;
	private static final int V2_C = 0x33;
	private static final int V3_A = 0x12;
	private static final int V3_B = 0x23;
	private static final int V3_C = 0x33;

	private File testDir;
	private File dbDir;
	private File destDir;
	private TestListener listener;
	private VersionedDatabase db;

	@Before
	public void setUp() throws Exception {
		testDir = new File(getTestDirectoryPath(), "VersionedDatabaseVersionFileTest");
		FileUtilities.deleteDir(testDir);
		assertTrue(testDir.mkdir());
		dbDir = new File(testDir, "versioned");
		destDir = new File(testDir, "checkout");

		listener = new TestListener();
		LocalBufferFile src = createSourceFile();
		try {
			db = new VersionedDatabase(dbDir, src, listener, 0, "v1", TaskMonitor.DUMMY);
		}
		finally {
			src.close();
		}

		assertEquals("version 1 must be the first version", 1, db.getCurrentVersion());
		assertEquals("creating version 1 must be notified", 1, listener.versions);
		assertEquals("a checkout is based on version 1", 1, listener.checkoutVersion);
		assertFalse("the first version has no predecessor version file", versionFile(1).exists());

		saveNewVersion(V2_INDEX, 202, 0xE2, V2_A, V2_B, V2_C);
		assertEquals("version 2 must be created", 2, listener.versions);
		assertEquals(2, db.getCurrentVersion());
		assertEquals("the checkout version must track the latest version", 2,
			listener.checkoutVersion);
		assertTrue("saving version 2 must write ver.1.gbf", versionFile(1).isFile());

		saveNewVersion(V3_INDEX, 215, 0xE3, V3_A, V3_B, V3_C);
		assertEquals("version 3 must be created", 3, listener.versions);
		assertEquals(3, db.getCurrentVersion());
		assertEquals(3, listener.checkoutVersion);
		assertTrue("saving version 3 must write ver.2.gbf", versionFile(2).isFile());
	}

	@After
	public void tearDown() throws Exception {
		db = null;
		assertTrue("File handles may have failed to close properly",
			FileUtilities.deleteDir(testDir));
	}

	/**
	 * Both old versions of the real store are rebuilt through the facade: every
	 * buffer, the parameters, the free list and the buffer count must match the
	 * version that was saved, and the installed handler must be the one selected
	 * by the current native switches.
	 */
	@Test
	public void testOldVersionOpen() throws Exception {
		LocalManagedBufferFile v1 = db.openBufferFile(1, -1);
		try {
			assertHandler("version 1", v1);
			assertEquals("v1 buffer count", BUFFER_COUNT, v1.getIndexCount());
			assertArrayEquals("v1 free indexes", FREE_INDEXES, v1.getFreeIndexes());
			assertParameters("v1", v1, V1_A, V1_B, V1_C);
			for (int index = 0; index < BUFFER_COUNT; index++) {
				assertVersionBuffer("v1", v1, 1, index);
			}
		}
		finally {
			v1.close();
		}

		LocalManagedBufferFile v2 = db.openBufferFile(2, -1);
		try {
			assertHandler("version 2", v2);
			assertEquals("v2 buffer count", BUFFER_COUNT, v2.getIndexCount());
			// Version 2 was saved without a free list, so the reconstruction must
			// report the original version's empty list, not version 1's {3,7}.
			assertEquals("v2 free list", 0, v2.getFreeIndexes().length);
			assertParameters("v2", v2, V2_A, V2_B, V2_C);
			for (int index = 0; index < BUFFER_COUNT; index++) {
				assertVersionBuffer("v2", v2, 2, index);
			}
		}
		finally {
			v2.close();
		}

		// Only an older version is rebuilt from version files; the current version
		// is read directly and must not install a handler.
		LocalManagedBufferFile latest = db.openBufferFile(-1, -1);
		try {
			assertNull("the current version is not reconstructed from version files",
				getInstanceField("versionFileHandler", latest));
			assertParameters("latest", latest, V3_A, V3_B, V3_C);
			for (int index = 0; index < BUFFER_COUNT; index++) {
				assertVersionBuffer("latest", latest, 3, index);
			}
		}
		finally {
			latest.close();
		}
	}

	/**
	 * Merge of a version 1 checkout into version 3: the local write (index 5) and
	 * every buffer version 3 changed since version 1 (indexes 2 and 15) must all
	 * survive, while untouched indexes keep their version 1 content. The merge
	 * also rewrites the header from the source, so the merged file carries
	 * version 3's parameters and free list.
	 */
	@Test
	public void testMergeBlocks() throws Exception {
		LocalManagedBufferFile oldV1 = db.openBufferFile(1, -1);
		PrivateDatabase dest;
		try {
			assertHandler("checkout base version 1", oldV1);
			dest = new PrivateDatabase(destDir, oldV1, false, TaskMonitor.DUMMY);
		}
		finally {
			oldV1.close();
		}

		// Local modification of the checkout, saved as a private version
		LocalManagedBufferFile local = dest.openBufferFileForUpdate();
		try {
			ManagedBufferFile localSave = local.getSaveFile();
			assertNotNull("local save file", localSave);
			try {
				localSave.put(data(505, 0xD5), LOCAL_INDEX);
				// The real save flow (BufferMgr) copies parameters onto the save file
				localSave.setParameter("A", V1_A);
				localSave.setParameter("B", V1_B);
				localSave.setParameter("C", V1_C);
				local.saveCompleted(true);
			}
			finally {
				localSave.close();
			}
		}
		finally {
			local.close();
		}

		LocalManagedBufferFile v3 = db.openBufferFile(3, -1);
		try {
			// The merge is driven by the forward mod map, which the same facade call
			// rebuilds from the chain: only indexes 2 and 15 changed between v1 and v3.
			assertArrayEquals("forward mod map from version 1 to version 3",
				new byte[] { 0x04, (byte) 0x80, 0, 0, 0 }, v3.getForwardModMapData(1));

			LocalManagedBufferFile merged = dest.openBufferFileForUpdate();
			try {
				merged.updateFrom(v3, 1, TaskMonitor.DUMMY);
			}
			finally {
				merged.close();
			}
		}
		finally {
			v3.close();
		}

		LocalManagedBufferFile result = dest.openBufferFile();
		try {
			assertEquals("merged buffer count", BUFFER_COUNT, result.getIndexCount());
			// copyFile transfers the header from version 3, which replaces the
			// checkout's own free list.
			assertEquals("merged free list comes from version 3", 0,
				result.getFreeIndexes().length);
			assertParameters("merged", result, V3_A, V3_B, V3_C);

			// The union of the two change sets: the source-owned indexes (2, 15) take
			// version 3's content, the local-only index (5) keeps the checkout's.
			assertData("merged index 2 must come from version 3", result, V2_INDEX, 202, 0xE2);
			assertData("merged index 15 must come from version 3", result, V3_INDEX, 215, 0xE3);
			assertData("merged index 5 must be the local write", result, LOCAL_INDEX, 505, 0xD5);

			for (int index = 0; index < BUFFER_COUNT; index++) {
				if (index == V2_INDEX || index == V3_INDEX || index == LOCAL_INDEX) {
					continue; // covered above
				}
				assertVersionBuffer("merged", result, 1, index);
			}
		}
		finally {
			result.close();
		}
	}

	// ------------------------------------------------------------------ fixture

	private File versionFile(int version) {
		return new File(dbDir, "ver." + version + ".gbf");
	}

	/**
	 * Build the 40-buffer, read-only source file which becomes version 1.
	 * @return open read-only source buffer file
	 * @throws IOException if the file cannot be written
	 */
	private LocalBufferFile createSourceFile() throws IOException {
		LocalBufferFile src = new LocalBufferFile(new File(testDir, "source.gbf"), BUFFER_SIZE);
		try {
			for (int index = 0; index < BUFFER_COUNT; index++) {
				src.put(expectedVersionBuffer(1, index), index);
			}
			src.setFreeIndexes(FREE_INDEXES);
			src.setParameter("A", V1_A);
			src.setParameter("B", V1_B);
			src.setParameter("C", V1_C);
			assertTrue("source file must accept the read-only transition", src.setReadOnly());
		}
		catch (IOException | RuntimeException e) {
			src.close();
			throw e;
		}
		return src;
	}

	/**
	 * Save the next version of the store, rewriting one index and setting all
	 * three parameters.
	 * @param index index to rewrite
	 * @param id buffer id of the rewritten index
	 * @param fill fill byte of the rewritten index
	 * @param a parameter A value
	 * @param b parameter B value
	 * @param c parameter C value
	 * @throws IOException if the save fails
	 */
	private void saveNewVersion(int index, int id, int fill, int a, int b, int c)
			throws IOException {
		LocalManagedBufferFile bf = db.openBufferFileForUpdate(0);
		try {
			ManagedBufferFile saveFile = bf.getSaveFile();
			assertNotNull("save file", saveFile);
			try {
				saveFile.put(data(id, fill), index);
				saveFile.setParameter("A", a);
				saveFile.setParameter("B", b);
				saveFile.setParameter("C", c);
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

	// ------------------------------------------------------------- expectations

	private static boolean isFreeIndex(int index) {
		return index == 3 || index == 7;
	}

	/** Expected id of {@code index} in a saved version, from the scenario. */
	private static int expectedId(int version, int index) {
		if (index == V2_INDEX) {
			return version < 2 ? 102 : 202;
		}
		if (index == V3_INDEX) {
			return version < 3 ? 115 : 215;
		}
		return 100 + index;
	}

	/** Expected fill byte of {@code index} in a saved version, from the scenario. */
	private static int expectedFill(int version, int index) {
		if (index == V2_INDEX) {
			return version < 2 ? 0x12 : 0xE2;
		}
		if (index == V3_INDEX) {
			return version < 3 ? 0x1F : 0xE3;
		}
		return 0x10 + index;
	}

	private static DataBuffer expectedVersionBuffer(int version, int index) {
		return isFreeIndex(index) ? empty() : data(expectedId(version, index),
			expectedFill(version, index));
	}

	/**
	 * Build a storable buffer with the given id and uniform fill byte through the
	 * public block conversion ({@link DataBuffer}'s mutators are protected).
	 * @param id buffer id
	 * @param fill fill byte
	 * @return new buffer
	 */
	private static DataBuffer data(int id, int fill) {
		byte[] block = new byte[BLOCK_PREFIX + BUFFER_SIZE];
		block[0] = 0; // not empty
		block[1] = (byte) (id >>> 24);
		block[2] = (byte) (id >>> 16);
		block[3] = (byte) (id >>> 8);
		block[4] = (byte) id;
		Arrays.fill(block, BLOCK_PREFIX, block.length, (byte) fill);
		return LocalBufferFile.getDataBuffer(new BufferFileBlock(1, block));
	}

	private static DataBuffer empty() {
		byte[] block = new byte[BLOCK_PREFIX + BUFFER_SIZE];
		block[0] = 0x01; // empty block flag
		return LocalBufferFile.getDataBuffer(new BufferFileBlock(1, block));
	}

	// ---------------------------------------------------------------- asserters

	private static void assertEmpty(String where, BufferFile bf, int index) throws IOException {
		DataBuffer actual = bf.get(new DataBuffer(), index);
		assertTrue(where + ": must be empty", actual.isEmpty());
		assertEquals(where + ": empty buffer id", -1, actual.getId());
	}

	private static void assertData(String where, BufferFile bf, int index, int id, int fill)
			throws IOException {
		DataBuffer actual = bf.get(new DataBuffer(), index);
		assertFalse(where + ": must not be empty", actual.isEmpty());
		assertEquals(where + ": id", id, actual.getId());
		assertEquals(where + ": length", BUFFER_SIZE, actual.length());
		byte[] expected = new byte[BUFFER_SIZE];
		Arrays.fill(expected, (byte) fill);
		assertArrayEquals(where + ": content", expected, actual.get(0, BUFFER_SIZE));
	}

	private static void assertVersionBuffer(String where, BufferFile bf, int version, int index)
			throws IOException {
		String at = where + " index " + index;
		if (isFreeIndex(index)) {
			assertEmpty(at, bf, index);
		}
		else {
			assertData(at, bf, index, expectedId(version, index), expectedFill(version, index));
		}
	}

	private static void assertParameters(String where, BufferFile bf, int a, int b, int c)
			throws IOException {
		assertEquals(where + ": parameter count", 3, bf.getParameterNames().length);
		assertEquals(where + ": parameter A", a, bf.getParameter("A"));
		assertEquals(where + ": parameter B", b, bf.getParameter("B"));
		assertEquals(where + ": parameter C", c, bf.getParameter("C"));
	}

	/**
	 * Assert that an old-version open installed the handler selected by the
	 * current native switches. Reflection is used so the test stays in its own
	 * package without adding a product accessor.
	 * @param where description of the opened file
	 * @param bf old-version buffer file
	 */
	private void assertHandler(String where, LocalManagedBufferFile bf) {
		Object handler = getInstanceField("versionFileHandler", bf);
		assertNotNull(where + ": old-version open must install a version file handler", handler);
		assertEquals(where + ": handler implementation", switchesOn() ? "NATIVE" : "JAVA",
			invokeInstanceMethod("impl", handler));
		long calls = ((Number) invokeInstanceMethod("nativeCalls", handler)).longValue();
		if (switchesOn()) {
			assertTrue(where + ": native handler must have made native calls, got " + calls,
				calls > 0);
		}
		else {
			assertEquals(where + ": Java handler makes no native calls", 0L, calls);
		}
	}

	// ------------------------------------------------------------------- helpers

	private static boolean switchesOn() {
		return enabled(L0_PROP) && enabled(B1_PROP);
	}

	private static boolean enabled(String property) {
		String value = System.getProperty(property);
		return value != null && (value.trim().equalsIgnoreCase("true") || value.trim().equals("1"));
	}

	/**
	 * Checkout listener: counts created versions and moves the checkout version to
	 * the latest version so that each save is based on the version it followed.
	 */
	private static class TestListener implements VersionedDBListener {

		int versions;
		/**
		 * Version a checkout would be based upon. The source-based constructor of
		 * {@link VersionedDatabase} requires 0 before the first version exists;
		 * {@link #versionCreated} then advances it to every created version.
		 */
		int checkoutVersion = 0;

		@Override
		public void versionsChanged(int minVersion, int currentVersion) {
			// not used
		}

		@Override
		public boolean versionCreated(VersionedDatabase db, int version, long time, String comment,
				long checkinId) {
			++versions;
			checkoutVersion = version;
			return true;
		}

		@Override
		public void versionDeleted(int version) {
			// not used
		}

		@Override
		public int getCheckoutVersion(long checkoutId) {
			return checkoutVersion;
		}

		@Override
		public void checkinCompleted(long checkoutId) {
			// not used
		}
	}
}
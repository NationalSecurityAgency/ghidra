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

import static org.junit.Assert.*;

import java.io.File;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.lang.reflect.Field;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.util.Arrays;
import java.util.NoSuchElementException;

import org.junit.After;
import org.junit.Assume;
import org.junit.Before;
import org.junit.Test;

import generic.test.AbstractGenericTest;
import ghidra.framework.Application;
import utilities.util.FileUtilities;

/**
 * B3 selection facade, native backend and Java/native parity for the read-only
 * {@code .ver.N.gbf} chain.
 * <p>
 * The two native switches decide the expected mode: both on selects the native
 * handler, anything else selects the Java handler. Every parity test asserts the
 * selected handler against a directly constructed {@link VersionFileHandler}, so
 * it is meaningful in both modes and never skips.
 * <p>
 * Fixture: three version files written by the real Java write side
 * ({@link VersionFile}) over four generations of {@link LocalBufferFile}. The
 * first generation has 203 indexes, 128 of them free (two free-list blocks) and
 * 64 stored old buffers (two map blocks). Later generations grow past 203 so
 * {@code ver.1.gbf} maps indexes 205 and 210, which are outside the first file's
 * count; the forward mod map must ignore them (a naive bit set would overflow).
 */
public class VersionFileNativeTest extends AbstractGenericTest {

	private static final String L0_PROP = "ghidra.db.nativeBufferMgr.enabled";
	private static final String B1_PROP = "ghidra.db.nativeManaged.enabled";
	private static final String DLL_PROP = "ghidra.db.nativeBufferMgr.dll";
	/** Fallback path the backend also honours; a real run sets this to the tested DLL. */
	private static final String DLL_PROP_LEGACY = "ghidra.db.native.buffers.dll";

	/** Buffer size: 63 map and 127 free-list entries fit in one version-file block. */
	private static final int SIZE = 512;
	/** First-file index count; 203 % 8 == 3 leaves high bits set in the last map byte. */
	private static final int ORIGINAL_COUNT = 203;
	/** Indexes 0..127 are free in the first generation -> two free-list blocks. */
	private static final int FREE_COUNT = 128;
	/** Indexes 128..191 are old buffers in ver.0.gbf -> 64 entries -> two map blocks. */
	private static final int MAP_FROM = 128;
	private static final int MAP_TO = 191;
	private static final int GROWN_COUNT = 260;
	private static final int CHAIN_VERSION = 3;
	/** Stored block id of an old buffer in a version file; never the original index. */
	private static final int OLD_ID_BASE = 1000;

	private File dir;

	@Before
	public void setUp() throws Exception {
		dir = createTempDirectory(getClass().getSimpleName());
		buildChain(dir);
	}

	@After
	public void tearDown() throws Exception {
		FileUtilities.deleteDir(dir);
	}

	@Test
	public void testMetadataMatchesJava() throws Exception {
		TestMgr mgr = new TestMgr(dir);
		VersionHandler java = new VersionFileHandler(mgr, mgr.targetFileId(), CHAIN_VERSION, 0);
		VersionHandler selected = VersionHandlers.open(mgr, mgr.targetFileId(), CHAIN_VERSION, 0);
		try {
			assertEquals(switchesOn() ? "NATIVE" : "JAVA", selected.impl());
			assertEquals("original file id", java.getOriginalFileID(),
				selected.getOriginalFileID());
			assertEquals("original file id is the first generation's id",
				readFileId(genFile(dir, 0)), selected.getOriginalFileID());
			assertEquals("original buffer count", ORIGINAL_COUNT,
				selected.getOriginalBufferCount());
			assertEquals(java.getOriginalBufferCount(), selected.getOriginalBufferCount());
			assertArrayEquals("free index list", java.getFreeIndexList(),
				selected.getFreeIndexList());
			assertEquals("free index count", FREE_COUNT, selected.getFreeIndexList().length);
			assertArrayEquals("parameter names", java.getOldParameterNames(),
				selected.getOldParameterNames());
			if (switchesOn()) {
				assertTrue("native handler must have made native calls", selected.nativeCalls() > 0);
			}
			else {
				assertEquals("Java handler makes no native calls", 0, selected.nativeCalls());
			}
		}
		finally {
			selected.close();
			java.close();
		}
	}

	@Test
	public void testOldBuffersMatchJava() throws Exception {
		TestMgr mgr = new TestMgr(dir);
		VersionHandler java = new VersionFileHandler(mgr, mgr.targetFileId(), CHAIN_VERSION, 0);
		VersionHandler selected = VersionHandlers.open(mgr, mgr.targetFileId(), CHAIN_VERSION, 0);
		int hits = 0;
		int frees = 0;
		int misses = 0;
		try {
			for (int index = -1; index <= ORIGINAL_COUNT + 2; index++) {
				DataBuffer jbuf = java.getOldBuffer(new DataBuffer(), index);
				DataBuffer nbuf = selected.getOldBuffer(new DataBuffer(), index);
				String where = "index " + index;
				assertEquals(where + ": both must agree on null", jbuf == null, nbuf == null);
				if (jbuf == null) {
					misses++;
					continue;
				}
				assertEquals(where + ": id", jbuf.getId(), nbuf.getId());
				assertEquals(where + ": empty", jbuf.isEmpty(), nbuf.isEmpty());
				assertEquals(where + ": dirty", jbuf.isDirty(), nbuf.isDirty());
				assertArrayEquals(where + ": data", jbuf.getData(), nbuf.getData());
				if (jbuf.isEmpty()) {
					frees++;
					assertEquals(where + ": free id", -1, nbuf.getId());
					continue;
				}
				hits++;
				assertEquals(where + ": stored id comes from the version file block",
					OLD_ID_BASE + index, nbuf.getId());
			}
			assertEquals("map/free/unmapped classification", 207, hits + frees + misses);
			assertEquals("mapped indexes (128..191 plus 205 from ver.1)", 65, hits);
			assertEquals("free indexes", FREE_COUNT, frees);
			assertEquals("unmapped indexes", 14, misses);

			// A caller array of the wrong length is rejected by both implementations
			// before any payload read.
			assertEquals("Bad buffer size",
				illegalArgument(() -> java.getOldBuffer(new DataBuffer(SIZE / 2), MAP_FROM)));
			assertEquals("Bad buffer size",
				illegalArgument(() -> selected.getOldBuffer(new DataBuffer(SIZE / 2), MAP_FROM)));

			// A caller array of the right length is filled in place and reused.
			DataBuffer reuse = new DataBuffer(SIZE);
			assertSame(reuse, selected.getOldBuffer(reuse, MAP_FROM));
			assertArrayEquals(pattern(MAP_FROM, 1), reuse.getData());
		}
		finally {
			selected.close();
			java.close();
		}
	}

	@Test
	public void testParameterOrderMatchesJava() throws Exception {
		TestMgr mgr = new TestMgr(dir);
		VersionHandler java = new VersionFileHandler(mgr, mgr.targetFileId(), CHAIN_VERSION, 0);
		VersionHandler selected = VersionHandlers.open(mgr, mgr.targetFileId(), CHAIN_VERSION, 0);
		try {
			String[] jnames = java.getOldParameterNames();
			String[] nnames = selected.getOldParameterNames();
			// "Aa"/"BB" collide in Hashtable and exercise the two-layer order rebuild.
			assertArrayEquals("parameter names and order", jnames, nnames);
			assertEquals("user parameter count", 3, nnames.length);
			assertTrue("missing Aa: " + Arrays.toString(nnames),
				Arrays.asList(nnames).contains("Aa"));
			assertTrue("missing BB: " + Arrays.toString(nnames),
				Arrays.asList(nnames).contains("BB"));
			assertTrue("missing gamma: " + Arrays.toString(nnames),
				Arrays.asList(nnames).contains("gamma"));
			for (String name : nnames) {
				assertEquals(name, java.getOldParameter(name), selected.getOldParameter(name));
			}
			assertEquals(11, selected.getOldParameter("Aa"));
			assertEquals(22, selected.getOldParameter("BB"));
			assertEquals(33, selected.getOldParameter("gamma"));
			// First-file semantics: a reserved-looking user key is filtered and a
			// parameter that only the second version file knows is not reported.
			assertFalse("~VF. keys must stay filtered",
				Arrays.asList(nnames).contains("~VF.UserParm"));
			assertFalse("only the first version file's parameters count",
				Arrays.asList(nnames).contains("second"));

			Throwable javaMissing = failure(() -> java.getOldParameter("missing"));
			Throwable nativeMissing = failure(() -> selected.getOldParameter("missing"));
			assertEquals(NoSuchElementException.class, javaMissing.getClass());
			assertEquals("missing parameter exception type", javaMissing.getClass(),
				nativeMissing.getClass());
			assertEquals("missing parameter message", javaMissing.getMessage(),
				nativeMissing.getMessage());
		}
		finally {
			selected.close();
			java.close();
		}
	}

	@Test
	public void testForwardModMapMatchesJava() throws Exception {
		TestMgr mgr = new TestMgr(dir);
		VersionHandler java = new VersionFileHandler(mgr, mgr.targetFileId(), CHAIN_VERSION, 0);
		VersionHandler selected = VersionHandlers.open(mgr, mgr.targetFileId(), CHAIN_VERSION, 0);
		try {
			byte[] jmap = java.getForwardModMapData();
			byte[] nmap = selected.getForwardModMapData();
			assertArrayEquals("forward mod map bytes", jmap, nmap);
			assertEquals("bit map length is (count + 7) / 8", (ORIGINAL_COUNT + 7) / 8,
				nmap.length);
			for (int i = 0; i < 16; i++) {
				assertEquals("nothing below index 128 is mapped (byte " + i + ")", 0, nmap[i]);
			}
			assertEquals("indexes 128..135", (byte) 0xff, nmap[16]);
			assertEquals("indexes 184..191", (byte) 0xff, nmap[23]);
			assertEquals("indexes 192..199 are unmapped", 0, nmap[24]);
			// 203 % 8 == 3: the excess high bits of the last byte are set.
			assertEquals("indexes 200..202 plus excess bits", (byte) 0xf8, nmap[25]);
			// ver.1.gbf maps 205 and 210, both outside the first file's count; a
			// naive bit set would need bytes 25/26 and index 210 would overflow.
			assertEquals("out-of-range indexes must be dropped", 26, nmap.length);
		}
		finally {
			selected.close();
			java.close();
		}
	}

	@Test
	public void testCorruptMessagesMatchJava() throws Exception {
		// "Corrupt version file" is triggered by a missing reserved parameter rather
		// than a wrong magic value: the Java VersionFile.open() bad-magic path leaves
		// its LocalBufferFile open (pre-existing Java defect, out of B3 scope), which
		// would lock the fixture. The wrong-magic trigger is covered by
		// testNativeOpenFailureDoesNotFallBack and by the Rust FFI tests.
		File missingParam = copyChain("corrupt-param");
		removeRawParameter(versionFile(missingParam, 0), "~VF.OrigBufCnt");
		assertSameFailure(new TestMgr(missingParam), "Corrupt version file", IOException.class);

		File badMap = copyChain("corrupt-map");
		writeEmptyBlock(versionFile(badMap, 0), "~VF.MapIndex");
		assertSameFailure(new TestMgr(badMap), "Version file is corrupt - bad buffer map",
			IOException.class);

		File badFree = copyChain("corrupt-free");
		writeEmptyBlock(versionFile(badFree, 0), "~VF.FreeListIndex");
		assertSameFailure(new TestMgr(badFree), "Version file is corrupt - bad free list",
			IOException.class);

		// Splice the third version file of an unrelated chain into this one so the
		// chain file-id linkage breaks.
		File other = new File(dir, "other");
		assertTrue(other.mkdirs());
		buildChain(other);
		File wrongId = copyChain("corrupt-id");
		Files.copy(versionFile(other, 2).toPath(), versionFile(wrongId, 2).toPath(),
			StandardCopyOption.REPLACE_EXISTING);
		assertSameFailure(new TestMgr(wrongId), "Incorrect version file - wrong file ID",
			IOException.class);
	}

	@Test
	public void testMissingVersionFile() throws Exception {
		File copy = copyChain("missing");
		assertTrue("fixture version file must exist", versionFile(copy, 1).delete());
		TestMgr mgr = new TestMgr(copy);
		Throwable javaFailure =
			failure(() -> new VersionFileHandler(mgr, mgr.targetFileId(), CHAIN_VERSION, 0));
		assertEquals(FileNotFoundException.class, javaFailure.getClass());
		Throwable selectedFailure =
			failure(() -> VersionHandlers.open(mgr, mgr.targetFileId(), CHAIN_VERSION, 0));
		assertEquals("missing version file exception type", javaFailure.getClass(),
			selectedFailure.getClass());
	}

	@Test
	public void testImplMatchesSwitches() throws Exception {
		TestMgr mgr = new TestMgr(dir);
		VersionHandler selected = VersionHandlers.open(mgr, mgr.targetFileId(), CHAIN_VERSION, 0);
		try {
			String expected = switchesOn() ? "NATIVE" : "JAVA";
			assertEquals(expected, selected.impl());
			if (!switchesOn()) {
				assertEquals("switches off must not reach the native backend", 0,
					selected.nativeCalls());
			}
		}
		finally {
			selected.close();
		}
	}

	@Test
	public void testCloseIsIdempotent() throws Exception {
		TestMgr mgr = new TestMgr(dir);
		int handles = NativeVersionBackend.openHandleCount();
		VersionHandler selected = VersionHandlers.open(mgr, mgr.targetFileId(), CHAIN_VERSION, 0);
		boolean nativeMode = "NATIVE".equals(selected.impl());
		try {
			assertEquals(handles + (nativeMode ? 1 : 0), NativeVersionBackend.openHandleCount());
			selected.close();
			selected.close();
			assertEquals("close must release the native handle exactly once", handles,
				NativeVersionBackend.openHandleCount());
			if (nativeMode) {
				Throwable failure = failure(() -> selected.getOldBuffer(new DataBuffer(), 0));
				assertNotNull("calls after close must fail", failure);
				assertTrue("closed handler must report ClosedException, got " + failure,
					failure instanceof ghidra.util.exception.ClosedException);
			}
		}
		finally {
			selected.close();
		}
	}

	@Test
	public void testNativeOpenFailureDoesNotFallBack() throws Exception {
		Assume.assumeTrue("native mode and DLL/build-id required",
			switchesOn() && NativeVersionBackend.tryLoad() != null);
		File copy = copyChain("open-failure");
		setRawParameter(versionFile(copy, 0), "~VF.VersionFile", 0);
		TestMgr mgr = new TestMgr(copy);
		long attempts = NativeVersionBackend.nativeOpenAttempts();
		long javaConstructed = VersionFileHandler.constructedCount();
		int handles = NativeVersionBackend.openHandleCount();

		Throwable failure =
			failure(() -> VersionHandlers.open(mgr, mgr.targetFileId(), CHAIN_VERSION, 0));

		assertNotNull("a corrupt chain must fail", failure);
		assertEquals("native corruption text, verbatim", "Corrupt version file",
			failure.getMessage());
		assertTrue("the native open must have been attempted",
			NativeVersionBackend.nativeOpenAttempts() > attempts);
		assertEquals("a native-selected failure must not fall back to Java", javaConstructed,
			VersionFileHandler.constructedCount());
		assertEquals("a failed native open must not leak a handle", handles,
			NativeVersionBackend.openHandleCount());
	}

	/**
	 * Both switches on but the native backend unusable: selection must fall back to
	 * Java and an old version must still open and read.
	 * <p>
	 * Three test-only levers make the outcome the same in a native-on and a
	 * native-off JVM: the private static {@code NativeVersionBackend.current} cache is
	 * cleared (a previous test may have loaded it), the DLL property points at a
	 * nonexistent file, and the {@code Application} static is cleared for the probe
	 * because {@code locateDll()} otherwise resolves the staged build DLL through
	 * {@code Application.getOSFile}. Everything is restored in {@code finally}; the
	 * restored backend is not closed.
	 * @throws Exception if the fixture or reflection fails
	 */
	@Test
	public void testBackendUnavailableFallsBackToJava() throws Exception {
		File missingDll = new File(dir, "missing-ghidra_native.dll");
		assertFalse("the fallback probe DLL must not exist", missingDll.exists());
		String oldL0 = System.getProperty(L0_PROP);
		String oldB1 = System.getProperty(B1_PROP);
		String oldDll = System.getProperty(DLL_PROP);
		String oldLegacyDll = System.getProperty(DLL_PROP_LEGACY);
		Field currentField = NativeVersionBackend.class.getDeclaredField("current");
		currentField.setAccessible(true);
		Object cachedBackend = currentField.get(null);
		Field appField = Application.class.getDeclaredField("app");
		appField.setAccessible(true);
		Object application = appField.get(null);
		TestMgr mgr = new TestMgr(dir);
		long targetId = mgr.targetFileId();
		VersionHandler selected = null;
		boolean appCleared = false;
		try {
			currentField.set(null, null);
			appField.set(null, null);
			appCleared = true;
			System.setProperty(L0_PROP, "true");
			System.setProperty(B1_PROP, "true");
			System.setProperty(DLL_PROP, missingDll.getAbsolutePath());
			// The backend falls back to this property, which a real run sets to the
			// tested DLL; clear it so "missing DLL" means every lookup path is empty.
			System.clearProperty(DLL_PROP_LEGACY);
			assertNull("missing DLL and an empty cache must leave the backend unavailable",
				NativeVersionBackend.tryLoad());

			long javaConstructed = VersionFileHandler.constructedCount();
			selected = VersionHandlers.open(mgr, targetId, CHAIN_VERSION, 0);
			appField.set(null, application);
			appCleared = false;
			assertEquals("a missing backend must select the Java handler", "JAVA",
				selected.impl());
			assertEquals("no native call may be made without a backend", 0,
				selected.nativeCalls());
			assertEquals("the Java handler must have been constructed", javaConstructed + 1,
				VersionFileHandler.constructedCount());

			DataBuffer old = selected.getOldBuffer(new DataBuffer(), MAP_FROM);
			assertNotNull("a mapped old buffer must still open without the backend", old);
			assertEquals("stored id", OLD_ID_BASE + MAP_FROM, old.getId());
			assertFalse("stored old buffer is not empty", old.isEmpty());
			assertArrayEquals("payload", pattern(MAP_FROM, 1), old.getData());
		}
		finally {
			if (selected != null) {
				selected.close();
			}
			if (appCleared) {
				appField.set(null, application);
			}
			currentField.set(null, cachedBackend);
			restoreProperty(L0_PROP, oldL0);
			restoreProperty(B1_PROP, oldB1);
			restoreProperty(DLL_PROP, oldDll);
			restoreProperty(DLL_PROP_LEGACY, oldLegacyDll);
		}
	}

	// ----------------------------------------------------------------- fixture

	private void buildChain(File root) throws IOException {
		LocalBufferFile gen0 = new LocalBufferFile(genFile(root, 0), SIZE);
		try {
			for (int index = MAP_FROM; index < ORIGINAL_COUNT; index++) {
				gen0.put(dataBuffer(index, 1), index);
			}
			gen0.setFreeIndexes(freeIndexes());
			gen0.setParameter("Aa", 11);
			gen0.setParameter("BB", 22);
			gen0.setParameter("gamma", 33);
			gen0.setParameter("~VF.UserParm", 44);
		}
		finally {
			gen0.close();
		}

		writeGeneration(root, 1, new int[] { 0, 128, 205, GROWN_COUNT - 1 }, "second", 7);
		writeGeneration(root, 2, new int[] { 0, 150, GROWN_COUNT - 1 }, null, 0);
		writeGeneration(root, 3, new int[] { 0 }, null, 0);

		writeVersionFile(root, 0, indexRange(MAP_FROM, MAP_TO + 1));
		writeVersionFile(root, 1, new int[] { 128, 205, 210 });
		writeVersionFile(root, 2, new int[0]);
	}

	private void writeGeneration(File root, int version, int[] dataIndexes, String param,
			int value) throws IOException {
		LocalBufferFile file = new LocalBufferFile(genFile(root, version), SIZE);
		try {
			for (int index : dataIndexes) {
				file.put(dataBuffer(index, version), index);
			}
			if (param != null) {
				file.setParameter(param, value);
			}
		}
		finally {
			file.close();
		}
	}

	private void writeVersionFile(File root, int version, int[] oldIndexes) throws IOException {
		LocalBufferFile original = new LocalBufferFile(genFile(root, version), true);
		LocalBufferFile target = new LocalBufferFile(genFile(root, version + 1), true);
		try {
			VersionFile vfile = new VersionFile(original, target, versionFile(root, version));
			boolean success = false;
			try {
				for (int index : oldIndexes) {
					vfile.putOldBuffer(oldBuffer(index), index);
				}
				success = true;
			}
			finally {
				if (success) {
					vfile.close();
				}
				else {
					vfile.abort();
				}
			}
		}
		finally {
			original.close();
			target.close();
		}
	}

	private static int[] freeIndexes() {
		return indexRange(0, FREE_COUNT);
	}

	private static int[] indexRange(int from, int to) {
		int[] values = new int[to - from];
		for (int i = 0; i < values.length; i++) {
			values[i] = from + i;
		}
		return values;
	}

	private static File genFile(File root, int version) {
		return new File(root, "gen." + version + ".bf");
	}

	private static File versionFile(File root, int version) {
		return new File(root, "ver." + version + ".gbf");
	}

	private static long readFileId(File bufferFile) throws IOException {
		LocalBufferFile file = new LocalBufferFile(bufferFile, true);
		try {
			return file.getFileId();
		}
		finally {
			file.close();
		}
	}

	private static DataBuffer dataBuffer(int index, int seed) {
		DataBuffer buffer = new DataBuffer(SIZE);
		buffer.setId(index);
		buffer.put(0, pattern(index, seed));
		return buffer;
	}

	/** Old buffer as stored in a version file: block id differs from the index. */
	private static DataBuffer oldBuffer(int index) {
		DataBuffer buffer = new DataBuffer(SIZE);
		buffer.setId(OLD_ID_BASE + index);
		buffer.put(0, pattern(index, 1));
		return buffer;
	}

	private static byte[] pattern(int index, int seed) {
		byte[] data = new byte[SIZE];
		for (int i = 0; i < data.length; i++) {
			data[i] = (byte) (i * 17 + index * 3 + seed);
		}
		return data;
	}

	private File copyChain(String name) throws IOException {
		File target = new File(dir, name);
		assertTrue(target.mkdirs());
		for (File file : dir.listFiles()) {
			if (file.isFile()) {
				Files.copy(file.toPath(), new File(target, file.getName()).toPath(),
					StandardCopyOption.REPLACE_EXISTING);
			}
		}
		return target;
	}

	private void setRawParameter(File vfile, String name, int value) throws IOException {
		LocalBufferFile raw = new LocalBufferFile(vfile, false);
		try {
			raw.setParameter(name, value);
		}
		finally {
			raw.close();
		}
	}

	private void removeRawParameter(File vfile, String name) throws IOException {
		LocalBufferFile raw = new LocalBufferFile(vfile, false);
		try {
			String[] names = raw.getParameterNames();
			int[] values = new int[names.length];
			for (int i = 0; i < names.length; i++) {
				values[i] = raw.getParameter(names[i]);
			}
			raw.clearParameters();
			for (int i = 0; i < names.length; i++) {
				if (!name.equals(names[i])) {
					raw.setParameter(names[i], values[i]);
				}
			}
		}
		finally {
			raw.close();
		}
	}

	private void writeEmptyBlock(File vfile, String indexParam) throws IOException {
		LocalBufferFile raw = new LocalBufferFile(vfile, false);
		try {
			int index = raw.getParameter(indexParam);
			DataBuffer block = new DataBuffer(raw.getBufferSize());
			block.setId(index);
			block.setEmpty(true);
			raw.put(block, index);
		}
		finally {
			raw.close();
		}
	}

	// --------------------------------------------------------------- asserters

	private void assertSameFailure(TestMgr mgr, String expectedMessage,
			Class<? extends Throwable> expectedType) throws Exception {
		Throwable javaFailure =
			failure(() -> new VersionFileHandler(mgr, mgr.targetFileId(), CHAIN_VERSION, 0));
		assertNotNull("the Java handler must fail", javaFailure);
		assertEquals("the Java handler owns the verbatim text", expectedMessage,
			javaFailure.getMessage());
		assertEquals(expectedType, javaFailure.getClass());

		Throwable selectedFailure =
			failure(() -> VersionHandlers.open(mgr, mgr.targetFileId(), CHAIN_VERSION, 0));
		assertNotNull("the selected handler must fail", selectedFailure);
		assertEquals("exception type must match the Java handler", javaFailure.getClass(),
			selectedFailure.getClass());
		assertEquals("exception text must match the Java handler", javaFailure.getMessage(),
			selectedFailure.getMessage());
	}

	private static String illegalArgument(Action action) throws Exception {
		try {
			action.run();
			fail("expected IllegalArgumentException");
			return null;
		}
		catch (IllegalArgumentException e) {
			return e.getMessage();
		}
	}

	private static Throwable failure(Action action) {
		try {
			action.run();
			return null;
		}
		catch (Throwable t) {
			return t;
		}
	}

	private static boolean switchesOn() {
		return enabled(L0_PROP) && enabled(B1_PROP);
	}

	private static boolean enabled(String property) {
		String value = System.getProperty(property);
		return value != null && (value.trim().equalsIgnoreCase("true") || value.trim().equals("1"));
	}

	private static void restoreProperty(String property, String value) {
		if (value == null) {
			System.clearProperty(property);
		}
		else {
			System.setProperty(property, value);
		}
	}

	@FunctionalInterface
	private interface Action {
		void run() throws Exception;
	}

	private static class TestMgr implements BufferFileManager {
		private final File root;

		TestMgr(File root) {
			this.root = root;
		}

		long targetFileId() throws IOException {
			return readFileId(genFile(root, CHAIN_VERSION));
		}

		@Override
		public int getCurrentVersion() {
			return CHAIN_VERSION;
		}

		@Override
		public File getBufferFile(int version) {
			return genFile(root, version);
		}

		@Override
		public File getVersionFile(int version) {
			return versionFile(root, version);
		}

		@Override
		public File getChangeDataFile(int version) {
			return null;
		}

		@Override
		public File getChangeMapFile() {
			return null;
		}

		@Override
		public void versionCreated(int version, String comment, long checkinId) {
			// not used
		}

		@Override
		public void updateEnded(long checkinId) {
			// not used
		}
	}
}
/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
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
import java.io.IOException;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.lang.reflect.Field;
import java.nio.file.Files;

import org.junit.After;
import org.junit.Assume;
import org.junit.Before;
import org.junit.Test;

import generic.test.AbstractGenericTest;
import utilities.util.FileUtilities;

/** B1 native-managed gate, ChangeMapFile facade parity, and per-handle observability. */
public class ChangeMapFileNativeTest extends AbstractGenericTest {
	private static final String L0 = "ghidra.db.nativeBufferMgr.enabled";
	private static final String B1 = "ghidra.db.nativeManaged.enabled";
	private static final int SIZE = 1024;

	private File dir;
	private String oldL0;
	private String oldB1;
	private long lastOpenedHandle;

	@Before
	public void setUp() throws Exception {
		dir = createTempDirectory(getClass().getSimpleName());
		oldL0 = System.getProperty(L0);
		oldB1 = System.getProperty(B1);
		System.clearProperty(L0);
		System.clearProperty(B1);
	}

	@After
	public void tearDown() throws Exception {
		restore(L0, oldL0);
		restore(B1, oldB1);
		FileUtilities.deleteDir(dir);
	}

	@Test
	public void managedSourceWithB1OffUsesJavaFallback() throws Exception {
		LocalManagedBufferFile source = managed("source");
		try {
			System.setProperty(L0, "true");
			resetLog("fallbackIneligibleLogged");
			BufferMgr l0Only = new BufferMgr(source);
			try {
				assertEquals("JAVA", impl(l0Only));
				assertTrue(field("fallbackIneligibleLogged"));
			}
			finally {
				l0Only.dispose();
			}
		}
		finally {
			source.dispose();
		}
	}

	@Test
	public void managedSourceWithBothSwitchesUsesNative() throws Exception {
		Assume.assumeTrue("native DLL/build-id unavailable", nativeAvailable());
		LocalManagedBufferFile source = managed("source");
		try {
			resetLog("fallbackIneligibleLogged");
			resetLog("nativeManagedWarningLogged");
			System.setProperty(B1, "true");
			BufferMgr both = new BufferMgr(source);
			try {
				assertEquals("NATIVE", impl(both));
				assertTrue(field("nativeManagedWarningLogged"));
				assertEquals(0, handleCalls(both));
				assertFalse(field("fallbackIneligibleLogged"));
				DataBuffer b = both.createBuffer();
				both.releaseBuffer(b);
				assertTrue(handleCalls(both) > 0);
			}
			finally {
				both.dispose();
			}
		}
		finally {
			source.dispose();
		}
	}

	@Test
	public void nativeChangeMapMatchesJavaReadbackAndParameters() throws Exception {
		Assume.assumeTrue("native DLL/build-id unavailable", nativeAvailable());
		Fixture java = fixture("java", false);
		Fixture nativeFixture = fixture("native", true);
		assertEquals(java.bytes.length, nativeFixture.bytes.length);
		assertArrayEquals(java.names, nativeFixture.names);
		assertArrayEquals(java.data, nativeFixture.data);
	}

	@Test
	public void changeMapBytesMatchExceptForNondeterministicGbfFileId() throws Exception {
		Assume.assumeTrue("native DLL/build-id unavailable", nativeAvailable());
		Fixture java = byteFixture("bytes-java", false);
		Fixture nativeFixture = byteFixture("bytes-native", true);

		assertEquals(java.oldFileId, nativeFixture.oldFileId);
		assertEquals(java.targetFileId, nativeFixture.targetFileId);
		assertEquals(java.oldFileId, java.targetFileId);
		assertEquals(java.version, nativeFixture.version);
		assertEquals(java.indexCount, nativeFixture.indexCount);
		assertArrayEquals(java.data, nativeFixture.data);
		assertBytesDifferOnlyAtGbfFileId(java.bytes, nativeFixture.bytes);
	}

	@Test
	public void missingIndexCountParameterErrorsMatchInJavaAndNativeModes() throws Exception {
		Fixture java = fixture("missing-index", false);
		LocalBufferFile raw = new LocalBufferFile(java.map, false);
		try {
			String[] names = raw.getParameterNames();
			int[] values = new int[names.length];
			for (int i = 0; i < names.length; i++) {
				values[i] = raw.getParameter(names[i]);
			}
			// Keep the valid GBF layout and chained-buffer data, removing only the required count.
			raw.clearParameters();
			for (int i = 0; i < names.length; i++) {
				if (!"~MF.IndexCnt".equals(names[i])) {
					raw.setParameter(names[i], values[i]);
				}
			}
		}
		finally {
			raw.close();
		}
		String expected = "Required modification map paramater (~MF.IndexCnt) not found: " + java.map;
		String javaError = ioError(() -> openRead(java.map, java.target, false));
		assertEquals(expected, javaError);

		Assume.assumeTrue("native DLL/build-id unavailable", nativeAvailable());
		assertEquals(expected, ioError(() -> openRead(java.map, java.target, true)));
	}

	@Test
	public void canRecoverReportsDiskSnapshotAfterB1IsReenabled() throws Exception {
		System.setProperty(L0, "true");
		System.clearProperty(B1);
		BufferFileManager bfMgr = bufferFileManager("recovery-source");
		LocalManagedBufferFile source = managed("recovery-source", true, bfMgr);
		BufferMgr mgr = new BufferMgr(source);
		try {
			assertEquals("JAVA", impl(mgr));
			assertFalse(BufferMgr.canRecover(bfMgr));
			DataBuffer buffer = mgr.createBuffer();
			buffer.put(0, new byte[SIZE]);
			mgr.releaseBuffer(buffer);
			assertTrue("close the change checkpoint before requesting a recovery snapshot",
				mgr.checkpoint());
			assertTrue(mgr.takeRecoverySnapshot(null, ghidra.util.task.TaskMonitor.DUMMY));
			assertTrue(BufferMgr.canRecover(bfMgr));

			System.setProperty(B1, "true");
			assertTrue("the on-disk Java snapshot must remain visible with B1 enabled",
				BufferMgr.canRecover(bfMgr));
			mgr.dispose(true);
			assertTrue("the preserved snapshot must survive disposal of the Java fallback",
				BufferMgr.canRecover(bfMgr));
		}
		finally {
			mgr.dispose(true);
			source.dispose();
		}
	}

	@Test
	public void changeMapErrorsMatchInJavaAndNativeModes() throws Exception {
		Fixture java = fixture("errors", false);
		File bad = badFile();
		LocalManagedBufferFile wrong = managed("wrong");
		try {
			String javaBadMagic = error(() -> openRead(bad, java.target, false));
			assertEquals("Bad modification map file: " + bad, javaBadMagic);
			String javaTargetMismatch = error(() -> openRead(java.map, wrong, false));
			assertEquals("Modification map file does not correspond to target: " + java.map,
				javaTargetMismatch);

			Assume.assumeTrue("native DLL/build-id unavailable", nativeAvailable());
			assertEquals(javaBadMagic, error(() -> openRead(bad, java.target, true)));
			assertEquals(javaTargetMismatch, error(() -> openRead(java.map, wrong, true)));
		}
		finally {
			wrong.dispose();
		}
	}

	@Test
	public void existingMapUpdateUsesPersistedIndexCountAfterTruncateRegrow() throws Exception {
		byte[] javaData = updateAfterTruncateRegrow("update-java", false);
		assertEquals(3, javaData.length);
		assertEquals("changed bit 10 must be cleared", 0, javaData[1] & (1 << 2));

		Assume.assumeTrue("native DLL/build-id unavailable", nativeAvailable());
		byte[] nativeData = updateAfterTruncateRegrow("update-native", true);
		assertArrayEquals(javaData, nativeData);
		assertEquals("changed bit 10 must be cleared", 0, nativeData[1] & (1 << 2));
	}

	@Test
	public void nativeOpenDisposesHandleWhenPostOpenInitializationFails() throws Exception {
		Assume.assumeTrue("native DLL/build-id unavailable", nativeAvailable());
		System.setProperty(L0, "true");
		System.setProperty(B1, "true");
		File map = new File(dir, "cleanup.map");
		LocalManagedBufferFile old = managed("cleanup-old");
		LocalManagedBufferFile target = managed("cleanup-target");
		NativeChangeMapBackend backend = NativeChangeMapBackend.tryLoad();
		assertNotNull(backend);
		Field openReadField = NativeChangeMapBackend.class.getDeclaredField("openReadH");
		openReadField.setAccessible(true);
		MethodHandle originalOpenRead = (MethodHandle) openReadField.get(backend);
		try {
			ChangeMapFile writer = new ChangeMapFile(map, old, target);
			writer.bufferChanged(10, false);
			writer.close();

			lastOpenedHandle = 0;
			openReadField.set(backend, recordingOpenRead(originalOpenRead));
			File missing = new File(dir, "missing.map") {
				@Override
				public String getAbsolutePath() {
					return map.getAbsolutePath();
				}
			};
			assertTrue(error(() -> new ChangeMapFile(missing, target)).contains("missing.map"));
			assertTrue("native open must have succeeded", lastOpenedHandle != 0);
			try {
				backend.isValidFor(lastOpenedHandle, target.getFileId());
				fail("post-open failure leaked a live native handle");
			}
			catch (IllegalStateException e) {
				assertTrue(e.getMessage(), e.getMessage().endsWith("bad handle"));
			}
		}
		finally {
			openReadField.set(backend, originalOpenRead);
			if (lastOpenedHandle != 0) {
				try { backend.dispose(lastOpenedHandle); } catch (IOException ignored) { }
			}
			old.dispose();
			target.dispose();
		}
	}

	@Test
	public void cachedChangeMapBackendStillHonorsL0Switch() throws Exception {
		Assume.assumeTrue("native DLL/build-id unavailable", nativeAvailable());
		System.setProperty(L0, "true");
		NativeChangeMapBackend loaded = NativeChangeMapBackend.tryLoad();
		assertNotNull(loaded);
		assertSame(loaded, NativeChangeMapBackend.tryLoad());
		System.clearProperty(L0);
		assertNull(NativeChangeMapBackend.tryLoad());
		System.setProperty(L0, "true");
		assertSame(loaded, NativeChangeMapBackend.tryLoad());
	}

	@Test
	public void nativeManagedSaveWritesReadableChangeMap() throws Exception {
		Assume.assumeTrue("native DLL/build-id unavailable", nativeAvailable());
		System.setProperty(L0, "true");
		System.setProperty(B1, "true");
		LocalManagedBufferFile source = managed("save-source", true);
		BufferMgr mgr = new BufferMgr(source);
		try {
			DataBuffer b = mgr.createBuffer();
			b.put(0, new byte[SIZE]);
			int id = b.getId();
			mgr.releaseBuffer(b);
			mgr.save("B1 native save", null, ghidra.util.task.TaskMonitor.DUMMY);
			assertTrue(new File(dir, "save-source.map").isFile());
			LocalManagedBufferFile target = (LocalManagedBufferFile) fieldValue(mgr, "sourceFile");
			assertEquals(2, target.getVersion());
			LocalBufferFile savedMap = new LocalBufferFile(new File(dir, "save-source.map"), true);
			try {
				long mapTargetId = ((long) savedMap.getParameter("~MF.TargetIdHi") << 32) |
					(savedMap.getParameter("~MF.TargetIdLow") & 0xffffffffL);
				assertEquals(target.getFileId(), mapTargetId);
			}
			finally {
				savedMap.close();
			}
			ChangeMapFile reader = new ChangeMapFile(new File(dir, "save-source.map"), target);
			try {
				assertTrue(nativeHandle(reader) != 0);
				assertTrue(reader.isValidFor(target));
				assertTrue((reader.getModData()[id / 8] & (1 << (id % 8))) != 0);
			}
			finally {
				reader.close();
			}
		}
		finally {
			mgr.dispose();
		}
	}

	@Test
	public void backendCountsOnlyDataCallsAndPerHandle() throws Exception {
		Assume.assumeTrue("native DLL/build-id unavailable", nativeAvailable());
		System.setProperty(L0, "true");
		NativeBufferMgrBackend backend = NativeBufferMgrBackend.tryLoad();
		assertNotNull(backend);
		long first = backend.open(null, SIZE, 4096, 2);
		long second = backend.open(null, SIZE, 4096, 2);
		byte[] plane = new byte[backend.getBufferSize(first)];
		try {
			assertEquals(0, backend.handleCalls(first));
			assertEquals(0, backend.handleCalls(second));
			backend.getBufferSize(first);
			backend.getLockCount(first);
			assertEquals(0, backend.handleCalls(first));
			int id = backend.createBuffer(first, null);
			backend.releaseBuffer(first, id, plane, true, false);
			backend.getBuffer(first, id, plane);
			assertTrue(backend.handleCalls(first) >= 2);
			assertEquals(0, backend.handleCalls(second));
		}
		finally {
			backend.dispose(first);
			backend.dispose(second);
		}
	}

	@Test
	public void backendCountsTransactionAndSaveCallsButNotProbes() throws Exception {
		Assume.assumeTrue("native DLL/build-id unavailable", nativeAvailable());
		System.setProperty(L0, "true");
		File sourceFile = new File(dir, "counter-source.bf");
		LocalBufferFile source = new LocalBufferFile(sourceFile, SIZE);
		try {
			source.close();
		}
		finally {
			source.dispose();
		}
		NativeBufferMgrBackend backend = NativeBufferMgrBackend.tryLoad();
		assertNotNull(backend);
		long handle = backend.open(sourceFile.getAbsolutePath(), SIZE, 4096, 2);
		byte[] plane = new byte[backend.getBufferSize(handle)];
		try {
			assertEquals(0, backend.handleCalls(handle));
			backend.refreshBufferSize(handle);
			backend.getBufferSize(handle);
			backend.getLockCount(handle);
			backend.getMaxUndos(handle);
			backend.atCheckpoint(handle);
			backend.hasUndo(handle);
			backend.hasRedo(handle);
			backend.getUndoCount(handle);
			backend.getRedoCount(handle);
			backend.getModCount(handle);
			backend.isChanged(handle);
			backend.modifiedSinceSnapshot(handle);
			backend.canSave(handle);
			backend.getAllocatedCount(handle);
			backend.getFreeCount(handle);
			backend.getStatusInfo(handle);
			assertEquals("property probes", 0, backend.handleCalls(handle));

			backend.checkpoint(handle);
			assertEquals("checkpoint", 1, backend.handleCalls(handle));
			int id = backend.createBuffer(handle, null);
			backend.releaseBuffer(handle, id, plane, true, false);
			assertTrue(backend.undo(handle, true));
			assertEquals("undo", 4, backend.handleCalls(handle));
			assertTrue(backend.redo(handle));
			assertEquals("redo", 5, backend.handleCalls(handle));
			backend.clearCheckpoints(handle);
			assertEquals("clearCheckpoints", 6, backend.handleCalls(handle));
			backend.setMaxUndos(handle, 3);
			assertEquals("setMaxUndos", 7, backend.handleCalls(handle));
			backend.save(handle, new File(dir, "counter-save.bf").getAbsolutePath(),
				ghidra.util.task.TaskMonitor.DUMMY);
			assertEquals("save", 8, backend.handleCalls(handle));
			backend.saveAs(handle, new File(dir, "counter-save-as.bf").getAbsolutePath(),
				ghidra.util.task.TaskMonitor.DUMMY);
			assertEquals("saveAs", 9, backend.handleCalls(handle));
			backend.deleteBuffer(handle, id);
			assertEquals("delete", 10, backend.handleCalls(handle));
		}
		finally {
			backend.dispose(handle);
		}
	}

	private byte[] updateAfterTruncateRegrow(String tag, boolean nativeMode) throws Exception {
		System.setProperty(L0, Boolean.toString(nativeMode));
		System.setProperty(B1, Boolean.toString(nativeMode));
		File map = new File(dir, tag + ".map");
		LocalManagedBufferFile old = managedOpenForUpdate(tag + "-old");
		LocalManagedBufferFile target = managedOpenForUpdate(tag + "-target");
		try {
			ChangeMapFile writer = new ChangeMapFile(map, old, old);
			try {
				assertEquals(nativeMode, nativeHandle(writer) != 0);
				writer.bufferChanged(10, false);
			}
			finally {
				writer.close();
			}

			old.truncate(5);
			target.truncate(5);
			target.put(new DataBuffer(SIZE), 16);
			assertEquals(5, old.getIndexCount());
			assertEquals(17, target.getIndexCount());
			LocalBufferFile persisted = new LocalBufferFile(map, true);
			try {
				assertEquals(17, persisted.getParameter("~MF.IndexCnt"));
			}
			finally {
				persisted.close();
			}

			writer = new ChangeMapFile(map, old, target);
			try {
				assertEquals(nativeMode, nativeHandle(writer) != 0);
				writer.bufferChanged(10, true);
				return writer.getModData();
			}
			finally {
				writer.close();
			}
		}
		finally {
			old.dispose();
			target.dispose();
		}
	}

	private MethodHandle recordingOpenRead(MethodHandle delegate) throws ReflectiveOperationException {
		MethodType type = MethodType.methodType(int.class, MemorySegment.class, MemorySegment.class,
			long.class, int.class, MethodHandle.class);
		MethodHandle interceptor = MethodHandles.lookup()
			.findVirtual(getClass(), "openReadAndRecord", type).bindTo(this);
		return MethodHandles.insertArguments(interceptor, 4, delegate);
	}

	private int openReadAndRecord(MemorySegment out, MemorySegment path, long targetId,
			int targetCount, MethodHandle delegate) throws Throwable {
		int rc = (int) delegate.invokeWithArguments(out, path, targetId, targetCount);
		if (rc == 0) {
			lastOpenedHandle = out.get(ValueLayout.JAVA_LONG, 0);
		}
		return rc;
	}

	private Fixture fixture(String tag, boolean nativeMode) throws Exception {
		System.setProperty(L0, Boolean.toString(nativeMode));
		System.setProperty(B1, Boolean.toString(nativeMode));
		File map = new File(dir, tag + ".map");
		LocalManagedBufferFile old = managed(tag + "-old");
		LocalManagedBufferFile target = managed(tag + "-target");
		Fixture f = new Fixture(map, target);
		try {
			ChangeMapFile writer = new ChangeMapFile(map, old, target);
			assertEquals(nativeMode, nativeHandle(writer) != 0);
			for (int i = 0; i < 17; i++) {
				writer.bufferChanged(i, i % 3 == 0);
			}
			writer.bufferChanged(100, false);
			f.data = writer.getModData();
			assertTrue(writer.isValidFor(target));
			writer.close();
			f.bytes = Files.readAllBytes(map.toPath());
			LocalBufferFile raw = new LocalBufferFile(map, true);
			try {
				f.names = raw.getParameterNames();
				assertEquals(0x73D9A3BC, raw.getParameter("~MF.ModMapFile"));
				assertEquals(17, raw.getParameter("~MF.IndexCnt"));
			}
			finally {
				raw.close();
			}
			ChangeMapFile reader = new ChangeMapFile(map, target);
			try {
				assertEquals(nativeMode, nativeHandle(reader) != 0);
				assertArrayEquals(f.data, reader.getModData());
				assertTrue(reader.isValidFor(target));
			}
			finally {
				reader.close();
			}
			return f;
		}
		finally {
			old.dispose();
			target.dispose();
		}
	}

	/**
	 * Compare the complete persisted files, allowing only the GBF header's random fileId
	 * (little-endian i64 at byte offset 8) to differ. Any other byte difference fails.
	 */
	private void assertBytesDifferOnlyAtGbfFileId(byte[] expected, byte[] actual) {
		assertEquals(expected.length, actual.length);
		StringBuilder otherDifferences = new StringBuilder();
		boolean fileIdDiffers = false;
		for (int i = 0; i < expected.length; i++) {
			if (expected[i] != actual[i]) {
				if (i >= 8 && i < 16) {
					fileIdDiffers = true;
				}
				else {
					otherDifferences.append(i).append(',');
				}
			}
		}
		assertEquals("bytes outside the .gbf fileId field [8, 16) must match: " +
			otherDifferences, "", otherDifferences.toString());
		if (!java.util.Arrays.equals(expected, actual)) {
			assertTrue("raw files differ, but not in the .gbf fileId field", fileIdDiffers);
		}
		byte[] maskedExpected = expected.clone();
		byte[] maskedActual = actual.clone();
		java.util.Arrays.fill(maskedExpected, 8, 16, (byte) 0);
		java.util.Arrays.fill(maskedActual, 8, 16, (byte) 0);
		assertArrayEquals("full GBF bytes after masking only fileId at offset 8",
			maskedExpected, maskedActual);
	}

	private Fixture byteFixture(String tag, boolean nativeMode) throws Exception {
		System.setProperty(L0, Boolean.toString(nativeMode));
		System.setProperty(B1, Boolean.toString(nativeMode));
		File map = new File(dir, tag + ".map");
		LocalManagedBufferFile old = managedOpenForUpdate(tag + "-old");
		LocalManagedBufferFile target = managedOpenForUpdate(tag + "-target");
		long fileId = 0x0102030405060708L;
		old.setFileId(fileId);
		target.setFileId(fileId);
		Fixture f = new Fixture(map, target);
		f.oldFileId = old.getFileId();
		f.targetFileId = target.getFileId();
		f.version = old.getVersion();
		f.indexCount = old.getIndexCount();
		try {
			ChangeMapFile writer = new ChangeMapFile(map, old, target);
			try {
				assertEquals(nativeMode, nativeHandle(writer) != 0);
				for (int i = 0; i < 17; i++) {
					writer.bufferChanged(i, i % 3 == 0);
				}
				writer.bufferChanged(100, false);
				f.data = writer.getModData();
			}
			finally {
				writer.close();
			}
			f.bytes = Files.readAllBytes(map.toPath());
			return f;
		}
		finally {
			old.dispose();
			target.dispose();
		}
	}

	private LocalManagedBufferFile managed(String tag) throws Exception {
		return managed(tag, false);
	}

	private LocalManagedBufferFile managed(String tag, boolean versionUpdateEnabled) throws Exception {
		return managed(tag, versionUpdateEnabled, bufferFileManager(tag));
	}

	private LocalManagedBufferFile managed(String tag, boolean versionUpdateEnabled,
			BufferFileManager mgr) throws Exception {
		LocalManagedBufferFile result = managedOpenForUpdate(tag, mgr);
		result.close();
		return new LocalManagedBufferFile(mgr, versionUpdateEnabled, -1, 1);
	}

	private LocalManagedBufferFile managedOpenForUpdate(String tag) throws Exception {
		return managedOpenForUpdate(tag, bufferFileManager(tag));
	}

	private LocalManagedBufferFile managedOpenForUpdate(String tag, BufferFileManager mgr)
			throws Exception {
		LocalManagedBufferFile result = new LocalManagedBufferFile(SIZE, mgr, 1);
		result.setFileId(tag.hashCode() & 0x7fffffffL);
		for (int i = 0; i < 17; i++) {
			result.put(new DataBuffer(SIZE), i);
		}
		return result;
	}

	private BufferFileManager bufferFileManager(String tag) {
		return new DummyBufferFileMgr(dir, tag, false, false) {
			@Override
			public File getChangeMapFile() {
				return new File(dir, tag + ".map");
			}
		};
	}

	private File badFile() throws Exception {
		File file = new File(dir, "bad.map");
		LocalBufferFile raw = new LocalBufferFile(file, SIZE);
		try {
			raw.setParameter("~MF.ModMapFile", 0x73D9A3BD);
		}
		finally {
			raw.close();
		}
		return file;
	}

	private ChangeMapFile openRead(File map, LocalManagedBufferFile target, boolean nativeMode) throws IOException {
		System.setProperty(L0, Boolean.toString(nativeMode));
		System.setProperty(B1, Boolean.toString(nativeMode));
		return new ChangeMapFile(map, target);
	}

	private String error(Throwing action) throws Exception {
		try {
			action.run();
			fail("expected exception");
			return null;
		}
		catch (Exception e) {
			return e.getMessage();
		}
	}

	private String ioError(Throwing action) throws Exception {
		try {
			action.run();
		}
		catch (IOException e) {
			return e.getMessage();
		}
		fail("expected IOException");
		return null;
	}

	private boolean nativeAvailable() {
		System.setProperty(L0, "true");
		try {
			return Class.forName("db.buffers.NativeBufferMgrBackend")
				.getMethod("tryLoad").invoke(null) != null;
		}
		catch (Throwable t) {
			return false;
		}
	}

	private long nativeHandle(ChangeMapFile map) throws Exception {
		try {
			Field f = ChangeMapFile.class.getDeclaredField("nativeHandle");
			f.setAccessible(true);
			return ((Number) f.get(map)).longValue();
		}
		catch (NoSuchFieldException e) {
			return 0;
		}
	}

	private String impl(BufferMgr mgr) throws Exception {
		return String.valueOf(fieldValue(mgr, "impl"));
	}

	private long handleCalls(BufferMgr mgr) throws Exception {
		Object backend = fieldValue(mgr, "nativeMgr");
		if (backend == null) {
			return 0;
		}
		long handle = ((Number) fieldValue(mgr, "nativeHandle")).longValue();
		return ((Number) backend.getClass().getMethod("handleCalls", long.class).invoke(backend, handle))
			.longValue();
	}

	private boolean field(String name) throws Exception {
		return (boolean) fieldValue(null, name);
	}

	private Object fieldValue(Object target, String name) throws Exception {
		Field f = BufferMgr.class.getDeclaredField(name);
		f.setAccessible(true);
		return f.get(target);
	}

	private void resetLog(String name) throws Exception {
		Field f = BufferMgr.class.getDeclaredField(name);
		f.setAccessible(true);
		f.set(null, false);
	}

	private void restore(String key, String value) {
		if (value == null) {
			System.clearProperty(key);
		}
		else {
			System.setProperty(key, value);
		}
	}

	private interface Throwing {
		void run() throws Exception;
	}

	private static final class Fixture {
		final File map;
		final LocalManagedBufferFile target;
		byte[] bytes;
		byte[] data;
		String[] names;
		long oldFileId;
		long targetFileId;
		int version;
		int indexCount;

		Fixture(File map, LocalManagedBufferFile target) {
			this.map = map;
			this.target = target;
		}
	}
}

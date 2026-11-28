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
import java.lang.reflect.Proxy;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.NoSuchElementException;

import org.junit.After;
import org.junit.Assume;
import org.junit.Before;
import org.junit.Test;

import generic.test.AbstractGenericTest;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import utilities.util.FileUtilities;

/** B2 owner-aware RecoveryFile backend selection. */
public class RecoveryFileNativeTest extends AbstractGenericTest {
	private static final String L0 = "ghidra.db.nativeBufferMgr.enabled";
	private static final String B1 = "ghidra.db.nativeManaged.enabled";
	private static final String NATIVE_BUFFERS = "ghidra.db.nativeBuffers.enabled";
	private static final int SIZE = 1024;

	private File dir;
	private String oldL0;
	private String oldB1;
	private String oldNativeBuffers;

	@Before
	public void setUp() throws Exception {
		dir = createTempDirectory(getClass().getSimpleName());
		oldL0 = System.getProperty(L0);
		oldB1 = System.getProperty(B1);
		oldNativeBuffers = System.getProperty(NATIVE_BUFFERS);
	}

	@After
	public void tearDown() throws Exception {
		restore(L0, oldL0);
		restore(B1, oldB1);
		restore(NATIVE_BUFFERS, oldNativeBuffers);
		FileUtilities.deleteDir(dir);
	}

	@Test
	public void defaultAndB1OffUseJava() throws Exception {
		System.clearProperty(L0);
		System.clearProperty(B1);
		LocalBufferFile source = source("default");
		BufferMgr owner = new BufferMgr(source);
		try {
			assertFalse("both switches unset must select Java", owner.isNative());
			assertEquals("Java owner must have zero native handles", 0, nativeHandle(owner));
			assertEquals("Java source must have zero native handles", 0, nativeHandle(source));
			RecoveryFile recovery = new RecoveryFile(owner, source, new File(dir, "default.grf"), true);
			try {
				assertEquals(0, recovery.nativeHandle());
				assertFalse(recovery.isValid());
				recovery.setFreeIndexList(new int[0]);
			}
			finally {
				recovery.close();
			}
			assertFalse("same Java object stays invalid after close", recovery.isValid());
		}
		finally {
			owner.dispose();
			source.dispose();
		}
	}

	@Test
	public void dualOnUsesNative() throws Exception {
		Assume.assumeTrue("native DLL/build-id unavailable", nativeAvailable());
		System.setProperty(L0, "true");
		System.setProperty(B1, "true");
		LocalBufferFile source = source("native");
		BufferMgr owner = new BufferMgr(source);
		try {
			RecoveryFile recovery = new RecoveryFile(owner, source, new File(dir, "native.grf"), true);
			try {
				assertEquals(true, recovery.nativeHandle() != 0);
			}
			finally {
				recovery.close();
			}
		}
		finally {
			owner.dispose();
			source.dispose();
		}
	}

	@Test
	public void javaFallbackOwnerUsesJavaEvenWhenSourceIsNativeFileBacked() throws Exception {
		Assume.assumeTrue("native DLL/build-id unavailable", nativeAvailable());
		System.setProperty(L0, "true");
		System.setProperty(B1, "true");
		System.setProperty(NATIVE_BUFFERS, "true");
		NativeBufferBackend fileBackend = NativeBufferBackend.tryLoad();
		assertNotNull("native buffer-file backend unavailable", fileBackend);
		Field sharedBackend = LocalBufferFile.class.getDeclaredField("sharedNativeBackend");
		Field backendResolved = LocalBufferFile.class.getDeclaredField("sharedNativeBackendResolved");
		sharedBackend.setAccessible(true);
		backendResolved.setAccessible(true);
		Object previousBackend = sharedBackend.get(null);
		boolean previouslyResolved = backendResolved.getBoolean(null);
		sharedBackend.set(null, fileBackend);
		backendResolved.setBoolean(null, true);
		BufferFileManager files = new DummyBufferFileMgr(dir, "fallback", false, false);
		File realFile = files.getBufferFile(1);
		boolean[] hideRealFile = { false };
		LocalManagedBufferFile source = null;
		BufferMgr owner = null;
		try {
			source = new LocalManagedBufferFile(SIZE, files, 1) {
				@Override
				public File getFile() {
					return hideRealFile[0] ? new File(dir, "missing-native-source.bf") : realFile;
				}
			};
			assertTrue("source must open native before forcing owner fallback", source.isNativeBacked());
			hideRealFile[0] = true;
			owner = new BufferMgr(source);
			hideRealFile[0] = false;
			assertFalse(owner.isNative());
			assertTrue(source.isNativeBacked());
			RecoveryFile recovery = new RecoveryFile(owner, source, new File(dir, "fallback.grf"), true);
			try {
				assertEquals(0, recovery.nativeHandle());
				recovery.setFreeIndexList(new int[0]);
			}
			finally {
				recovery.close();
			}
		}
		finally {
			if (owner != null) {
				owner.dispose();
			}
			if (source != null) {
				source.dispose();
			}
			sharedBackend.set(null, previousBackend);
			backendResolved.setBoolean(null, previouslyResolved);
		}
	}

	@Test
	public void l0OnWithB1OffStillUsesJavaRecovery() throws Exception {
		System.setProperty(L0, "true");
		System.setProperty(B1, "false");
		LocalBufferFile source = source("l0-only");
		BufferMgr owner = new BufferMgr(source);
		try {
			assertTrue(owner.isNative());
			RecoveryFile recovery = new RecoveryFile(owner, source, new File(dir, "l0-only.grf"), true);
			try {
				assertEquals(0, recovery.nativeHandle());
				recovery.setFreeIndexList(new int[0]);
			}
			finally {
				recovery.close();
			}
		}
		finally {
			owner.dispose();
			source.dispose();
		}
	}

	@Test
	public void nativeCreateUpdateReadParametersCloseAndReopen() throws Exception {
		Assume.assumeTrue("native DLL/build-id unavailable", nativeAvailable());
		System.setProperty(L0, "true");
		System.setProperty(B1, "true");
		LocalBufferFile source = source("lifecycle");
		BufferMgr owner = new BufferMgr(source);
		File file = new File(dir, "lifecycle.grf");
		try {
			RecoveryFile writer = new RecoveryFile(owner, source, file, true);
			assertTrue(writer.nativeHandle() != 0);
			assertFalse("legacy create validity", writer.isValid());
			writer.setIndexCount(4);
			writer.setFreeIndexList(new int[] { 2 });
			writer.setParameter("discarded", 99);
			writer.clearParameters();
			writer.setParameter("zeta", 7);
			writer.setParameter("", 1);
			writer.setParameter("alpha", -3);
			writer.putBuffer(buffer(0, 1));
			writer.putBuffer(buffer(1, 2));
			writer.putBuffer(buffer(3, 3));
			assertArrayEquals(new int[] { 0, 1, 3 }, sorted(writer.getBufferIndexes()));
			assertArrayEquals(new String[] { "", "alpha", "zeta" },
				sorted(writer.getUserParameterNames()));
			assertEquals(1, writer.getParameter(""));
			writer.close();
			assertEquals(0, writer.nativeHandle());
			assertFalse("same native-bound Java facade stays invalid after close", writer.isValid());

			RecoveryFile reader = new RecoveryFile(owner, source, file);
			try {
				assertTrue(reader.nativeHandle() != 0);
				assertTrue(reader.isValid());
				assertEquals(source.getFileId(), reader.getSourceFileID());
				assertEquals(4, reader.getIndexCount());
				assertArrayEquals(new int[] { 2 }, reader.getFreeIndexList());
				assertArrayEquals(new int[] { 0, 1, 3 }, sorted(reader.getBufferIndexes()));
				assertArrayEquals(new String[] { "", "alpha", "zeta" },
					sorted(reader.getUserParameterNames()));
				assertData(reader.getBuffer(new DataBuffer(), 0), 0, 1);
				assertData(reader.getBuffer(new DataBuffer(), 1), 1, 2);
				assertData(reader.getBuffer(new DataBuffer(), 3), 3, 3);
				assertNull(reader.getBuffer(new DataBuffer(), 2));
				assertEquals(7, reader.getParameter("zeta"));
				try {
					reader.getParameter("missing");
					fail("missing parameter must throw");
				}
				catch (NoSuchElementException e) {
					assertEquals("missing", e.getMessage());
				}
			}
			finally {
				reader.close();
			}

			RecoveryFile update = new RecoveryFile(owner, source, file, false);
			try {
				assertTrue(update.nativeHandle() != 0);
				update.removeBuffer(1);
				update.putBuffer(buffer(2, 4));
				update.setParameter("alpha", 11);
			}
			finally {
				update.close();
			}

			RecoveryFile javaReader = new RecoveryFile(source, file);
			try {
				assertEquals(0, javaReader.nativeHandle());
				assertArrayEquals(new int[] { 0, 2, 3 }, sorted(javaReader.getBufferIndexes()));
				assertNull(javaReader.getBuffer(new DataBuffer(), 1));
				assertData(javaReader.getBuffer(new DataBuffer(), 2), 2, 4);
				assertEquals(11, javaReader.getParameter("alpha"));
			}
			finally {
				javaReader.close();
			}
		}
		finally {
			owner.dispose();
			source.dispose();
		}
	}

	@Test
	public void javaWrittenSnapshotIsReadByNativeAndNativeUpdateIsReadByJava() throws Exception {
		LocalBufferFile source = source("cross");
		File file = new File(dir, "cross.grf");
		System.clearProperty(L0);
		System.clearProperty(B1);
		RecoveryFile javaWriter = new RecoveryFile(source, file, true);
		javaWriter.setIndexCount(3);
		javaWriter.setFreeIndexList(new int[] { 2 });
		javaWriter.setParameter("fromJava", 17);
		javaWriter.putBuffer(buffer(1, 5));
		javaWriter.close();

		Assume.assumeTrue("native DLL/build-id unavailable", nativeAvailable());
		System.setProperty(L0, "true");
		System.setProperty(B1, "true");
		BufferMgr owner = new BufferMgr(source);
		try {
			RecoveryFile nativeReader = new RecoveryFile(owner, source, file);
			try {
				assertTrue(nativeReader.nativeHandle() != 0);
				assertData(nativeReader.getBuffer(new DataBuffer(), 1), 1, 5);
				assertEquals(17, nativeReader.getParameter("fromJava"));
			}
			finally {
				nativeReader.close();
			}
			RecoveryFile nativeWriter = new RecoveryFile(owner, source, file, false);
			try {
				assertTrue(nativeWriter.nativeHandle() != 0);
				nativeWriter.putBuffer(buffer(0, 6));
				nativeWriter.setParameter("fromNative", 23);
			}
			finally {
				nativeWriter.close();
			}

			System.clearProperty(L0);
			System.clearProperty(B1);
			RecoveryFile javaReader = new RecoveryFile(source, file);
			try {
				assertData(javaReader.getBuffer(new DataBuffer(), 0), 0, 6);
				assertData(javaReader.getBuffer(new DataBuffer(), 1), 1, 5);
				assertEquals(17, javaReader.getParameter("fromJava"));
				assertEquals(23, javaReader.getParameter("fromNative"));
			}
			finally {
				javaReader.close();
			}
		}
		finally {
			owner.dispose();
			source.dispose();
		}
	}

	@Test
	public void controlledBytesMatchAfterMaskingOnlyGbfFileIdAndTimestamp() throws Exception {
		LocalBufferFile source = source("bytes", 130);
		File javaFile = new File(dir, "bytes-java.grf");
		File nativeFile = new File(dir, "bytes-native.grf");
		System.clearProperty(L0);
		System.clearProperty(B1);
		writeByteFixture(source, javaFile);

		Assume.assumeTrue("native DLL/build-id unavailable", nativeAvailable());
		System.setProperty(L0, "true");
		System.setProperty(B1, "true");
		BufferMgr owner = new BufferMgr(source);
		try {
			RecoveryFile writer = new RecoveryFile(owner, source, nativeFile, true);
			writeFixtureContents(writer);
			writer.close();
		}
		finally {
			owner.dispose();
			source.dispose();
		}
		System.clearProperty(L0);
		System.clearProperty(B1);
		normalizeTimestamp(javaFile);
		normalizeTimestamp(nativeFile);
		assertStoredParametersEqual(javaFile, nativeFile);
		byte[] expected = Files.readAllBytes(javaFile.toPath());
		byte[] actual = Files.readAllBytes(nativeFile.toPath());
		assertEquals(expected.length, actual.length);
		for (int i = 0; i < expected.length; i++) {
			if (i >= 8 && i < 16) {
				continue;
			}
			assertEquals("byte " + i + " outside GBF fileId", expected[i], actual[i]);
		}
	}

	@Test
	public void validityTransitionsMatchLegacyJava() throws Exception {
		LocalBufferFile source = source("validity");
		File javaFile = new File(dir, "validity-java.grf");
		File nativeFile = new File(dir, "validity-native.grf");
		System.clearProperty(L0);
		System.clearProperty(B1);
		RecoveryFile javaWriter = new RecoveryFile(source, javaFile, true);
		assertFalse(javaWriter.isValid());
		javaWriter.setFreeIndexList(new int[0]);
		javaWriter.close();
		assertFalse(javaWriter.isValid());

		Assume.assumeTrue("native DLL/build-id unavailable", nativeAvailable());
		System.setProperty(L0, "true");
		System.setProperty(B1, "true");
		BufferMgr owner = new BufferMgr(source);
		try {
			RecoveryFile nativeWriter = new RecoveryFile(owner, source, nativeFile, true);
			try {
				assertEquals(javaWriter.isValid(), nativeWriter.isValid());
			}
			finally {
				nativeWriter.close();
			}
			assertEquals(javaWriter.isValid(), nativeWriter.isValid());

			RecoveryFile javaReader = new RecoveryFile(source, javaFile);
			RecoveryFile nativeReader = new RecoveryFile(owner, source, nativeFile);
			try {
				assertTrue(javaReader.isValid());
				assertEquals(javaReader.isValid(), nativeReader.isValid());
				assertEquals("Version file is read-only",
					ioMessage(() -> javaReader.putBuffer(buffer(0, 9))));
				assertEquals("Version file is read-only",
					ioMessage(() -> nativeReader.putBuffer(buffer(0, 9))));
				assertEquals(javaReader.isValid(), nativeReader.isValid());
			}
			finally {
				javaReader.close();
				nativeReader.close();
			}
		}
		finally {
			owner.dispose();
			source.dispose();
		}
	}

	@Test
	public void boundNativeApplySurvivesSwitchChangeAndMapsCancellation() throws Exception {
		Assume.assumeTrue("native DLL/build-id unavailable", nativeAvailable());
		System.setProperty(L0, "true");
		System.setProperty(B1, "true");
		LocalBufferFile source = source("bound-apply");
		BufferMgr owner = new BufferMgr(source);
		RecoveryFile recovery = null;
		try {
			File snapshot = new File(dir, "bound-apply.grf");
			recovery = new RecoveryFile(owner, source, snapshot, true);
			recovery.setFreeIndexList(new int[0]);
			recovery.close();
			recovery = new RecoveryFile(owner, source, snapshot);
			long recoveryHandle = recovery.nativeHandle();
			assertTrue(recoveryHandle != 0);
			Field handle = BufferMgr.class.getDeclaredField("nativeHandle");
			handle.setAccessible(true);
			long bmHandle = handle.getLong(owner);
			assertTrue(bmHandle != 0);
			NativeRecoveryBackend backend = NativeRecoveryBackend.tryLoad();
			TaskMonitor cancelled = (TaskMonitor) Proxy.newProxyInstance(
				TaskMonitor.class.getClassLoader(), new Class<?>[] { TaskMonitor.class },
				(proxy, method, args) -> "isCancelled".equals(method.getName()) ? true : null);
			System.clearProperty(B1);
			assertNull(NativeRecoveryBackend.tryLoad());
			try {
				recovery.apply(bmHandle, cancelled);
				fail("cancelled native apply must throw");
			}
			catch (CancelledException e) {
				assertEquals("cancelled", e.getMessage());
			}
			assertEquals(recoveryHandle, recovery.nativeHandle());
			assertEquals(1, backend.isValidFor(recoveryHandle, source.getFileId()) ? 1 : 0);
		}
		finally {
			if (recovery != null) {
				recovery.close();
			}
			owner.dispose();
			source.dispose();
		}
	}

	@Test
	public void overlongParameterNameMatchesJavaException() throws Exception {
		LocalBufferFile source = source("long-name");
		System.clearProperty(L0);
		System.clearProperty(B1);
		RecoveryFile javaFile = new RecoveryFile(source, new File(dir, "long-java.grf"), true);
		try {
			javaFile.setFreeIndexList(new int[0]);
			assertIllegalParameterName(() -> javaFile.setParameter("x".repeat(41), 1));
		}
		finally {
			javaFile.close();
		}
		Assume.assumeTrue("native DLL/build-id unavailable", nativeAvailable());
		System.setProperty(L0, "true");
		System.setProperty(B1, "true");
		BufferMgr owner = new BufferMgr(source);
		RecoveryFile nativeFile = new RecoveryFile(owner, source,
			new File(dir, "long-native.grf"), true);
		try {
			assertIllegalParameterName(() -> nativeFile.setParameter("x".repeat(41), 1));
		}
		finally {
			nativeFile.close();
			owner.dispose();
			source.dispose();
		}
	}

	private static void assertIllegalParameterName(Runnable action) {
		try {
			action.run();
			fail("expected IllegalArgumentException");
		}
		catch (IllegalArgumentException e) {
			assertEquals("Parameter name is too long", e.getMessage());
		}
	}

	@Test
	public void recoveryErrorsMatchJavaAndNative() throws Exception {
		LocalBufferFile source = source("errors");
		File fixture = new File(dir, "errors.grf");
		RecoveryFile writer = new RecoveryFile(source, fixture, true);
		writer.setIndexCount(3);
		writer.setFreeIndexList(new int[] { 2 });
		writer.putBuffer(buffer(1, 7));
		writer.close();

		File badMagic = copyFixture(fixture, "bad-magic.grf");
		setRawParameter(badMagic, "~RF.VersionFile", 0);
		assertEquals("Invalid recovery file", ioMessage(() -> new RecoveryFile(source, badMagic)));

		File invalid = copyFixture(fixture, "invalid.grf");
		setRawParameter(invalid, "~RF.OrigBufCnt", 0);
		assertEquals("Can not update invalid recovery file",
			ioMessage(() -> new RecoveryFile(source, invalid, false)));

		File missingMap = copyFixture(fixture, "missing-map.grf");
		removeRawParameter(missingMap, "~RF.MapIndex");
		assertEquals("Corrupt recovery file", ioMessage(() -> new RecoveryFile(source, missingMap)));

		Assume.assumeTrue("native DLL/build-id unavailable", nativeAvailable());
		System.setProperty(L0, "true");
		System.setProperty(B1, "true");
		BufferMgr owner = new BufferMgr(source);
		LocalBufferFile wrong = source("wrong");
		try {
			assertEquals("Invalid recovery file",
				ioMessage(() -> new RecoveryFile(owner, source, badMagic)));
			assertEquals("Can not update invalid recovery file",
				ioMessage(() -> new RecoveryFile(owner, source, invalid, false)));
			assertEquals("Corrupt recovery file",
				ioMessage(() -> new RecoveryFile(owner, source, missingMap)));
			assertEquals("Recovery file not associated with source file",
				ioMessage(() -> new RecoveryFile(owner, wrong, fixture, false)));
			assertTrue("failed Java open must release bad-magic fixture",
				Files.deleteIfExists(badMagic.toPath()));
			assertTrue("failed Java update open must release invalid fixture",
				Files.deleteIfExists(invalid.toPath()));
			assertTrue("failed Java parse must release corrupt fixture",
				Files.deleteIfExists(missingMap.toPath()));

			RecoveryFile readOnly = new RecoveryFile(owner, source, fixture);
			try {
				assertEquals("Version file is read-only",
					ioMessage(() -> readOnly.putBuffer(buffer(0, 8))));
			}
			finally {
				readOnly.close();
			}
			assertEquals("Version file is closed",
				ioMessage(() -> readOnly.putBuffer(buffer(0, 8))));
			assertEquals("Version file is closed",
				ioMessage(() -> readOnly.getBuffer(new DataBuffer(), 1)));
			assertEquals("Version file is closed", ioMessage(readOnly::getUserParameterNames));
			assertEquals("Version file is closed", ioMessage(() -> readOnly.getParameter("x")));
		}
		finally {
			owner.dispose();
			wrong.dispose();
			source.dispose();
		}
	}

	@Test(timeout = 10000)
	public void corruptFreeListIsRejectedWithoutLooping() throws Exception {
		File fixture = corruptFixture("free-loop", true);
		Assume.assumeTrue("native DLL/build-id unavailable", nativeAvailable());
		assertNativeCorruption(fixture, "Recovery file is corrupt - bad free list");
	}

	@Test(timeout = 10000)
	public void corruptBufferMapIsRejectedWithoutLooping() throws Exception {
		File fixture = corruptFixture("map-loop", false);
		Assume.assumeTrue("native DLL/build-id unavailable", nativeAvailable());
		assertNativeCorruption(fixture, "Recovery file is corrupt - bad buffer map");
	}

	@Test
	public void nativeCloseCancellationRetainsHandleAndSuccessfulCloseDisposesIt() throws Exception {
		Assume.assumeTrue("native DLL/build-id unavailable", nativeAvailable());
		System.setProperty(L0, "true");
		System.setProperty(B1, "true");
		LocalBufferFile source = source("close-retry");
		BufferMgr owner = new BufferMgr(source);
		try {
			RecoveryFile recovery = new RecoveryFile(owner, source, new File(dir, "close-retry.grf"), true);
			long handle = recovery.nativeHandle();
			NativeRecoveryBackend backend = NativeRecoveryBackend.tryLoad();
			TaskMonitor cancelled = (TaskMonitor) Proxy.newProxyInstance(
				TaskMonitor.class.getClassLoader(), new Class<?>[] { TaskMonitor.class },
				(proxy, method, args) -> "isCancelled".equals(method.getName()) ? true : null);
			try {
				backend.close(handle, cancelled);
				fail("cancelled native close must throw CancelledException");
			}
			catch (CancelledException e) {
				assertEquals("cancelled", e.getMessage());
			}
			assertEquals(handle, recovery.nativeHandle());
			recovery.close();
			assertEquals(0, recovery.nativeHandle());
			try {
				backend.isValidFor(handle, source.getFileId());
				fail("successful close must dispose the native handle");
			}
			catch (IllegalStateException e) {
				assertTrue(e.getMessage(), e.getMessage().endsWith("bad handle"));
			}
		}
		finally {
			owner.dispose();
			source.dispose();
		}
	}

	@Test
	public void nativeOpenDisposesHandleWhenPostOpenInitializationFails() throws Exception {
		Assume.assumeTrue("native DLL/build-id unavailable", nativeAvailable());
		System.setProperty(L0, "true");
		System.setProperty(B1, "true");
		LocalBufferFile source = source("cleanup");
		BufferMgr owner = new BufferMgr(source);
		File fixture = new File(dir, "cleanup.grf");
		RecoveryFile writer = new RecoveryFile(owner, source, fixture, true);
		writer.setIndexCount(3);
		writer.setFreeIndexList(new int[] { 2 });
		writer.close();
		NativeRecoveryBackend backend = NativeRecoveryBackend.tryLoad();
		Field field = NativeRecoveryBackend.class.getDeclaredField("openReadH");
		field.setAccessible(true);
		MethodHandle original = (MethodHandle) field.get(backend);
		long[] opened = { 0 };
		field.set(backend, recordingOpenRead(original, opened));
		Field enumeration = NativeRecoveryBackend.class.getDeclaredField("getFreeIndexListH");
		enumeration.setAccessible(true);
		MethodHandle originalEnumeration = (MethodHandle) enumeration.get(backend);
		enumeration.set(backend, MethodHandles.lookup().findStatic(RecoveryFileNativeTest.class,
			"failEnumeration", MethodType.methodType(int.class, long.class, MemorySegment.class,
				int.class, MemorySegment.class)));
		try {
			Throwable failure = null;
			try {
				new RecoveryFile(owner, source, fixture);
			}
			catch (Throwable t) {
				failure = t;
			}
			assertNotNull(failure);
			assertTrue("native open must have succeeded", opened[0] != 0);
			try {
				backend.isValidFor(opened[0], source.getFileId());
				fail("post-open failure leaked a live native handle");
			}
			catch (IllegalStateException e) {
				assertTrue(e.getMessage(), e.getMessage().endsWith("bad handle"));
			}
		}
		finally {
			field.set(backend, original);
			enumeration.set(backend, originalEnumeration);
			if (opened[0] != 0) {
				try { backend.dispose(opened[0]); } catch (IOException ignored) { }
			}
			owner.dispose();
			source.dispose();
		}
	}

	@Test
	public void cachedRecoveryBackendRechecksBothSwitches() throws Exception {
		Assume.assumeTrue("native DLL/build-id unavailable", nativeAvailable());
		System.setProperty(L0, "true");
		System.setProperty(B1, "true");
		NativeRecoveryBackend loaded = NativeRecoveryBackend.tryLoad();
		assertNotNull(loaded);
		assertSame(loaded, NativeRecoveryBackend.tryLoad());
		System.clearProperty(B1);
		assertNull(NativeRecoveryBackend.tryLoad());
		System.setProperty(B1, "true");
		assertSame(loaded, NativeRecoveryBackend.tryLoad());
		System.clearProperty(L0);
		assertNull(NativeRecoveryBackend.tryLoad());
	}

	@Test
	public void canRecoverRemainsDiskOnlyAcrossSwitchChanges() throws Exception {
		System.clearProperty(L0);
		System.clearProperty(B1);
		LocalBufferFile source = source("can-recover");
		try {
			File snapshot = new File(dir, "snapshotA.grf");
			RecoveryFile writer = new RecoveryFile(source, snapshot, true);
			writer.setIndexCount(3);
			writer.setFreeIndexList(new int[] { 2 });
			writer.close();
			assertTrue(RecoveryMgr.canRecover(source));
			System.setProperty(L0, "true");
			System.setProperty(B1, "true");
			assertTrue(RecoveryMgr.canRecover(source));
			System.clearProperty(B1);
			assertTrue(RecoveryMgr.canRecover(source));
		}
		finally {
			source.dispose();
		}
	}

	private static long nativeHandle(BufferMgr mgr) throws Exception {
		Field field = BufferMgr.class.getDeclaredField("nativeHandle");
		field.setAccessible(true);
		return field.getLong(mgr);
	}

	private static long nativeHandle(LocalBufferFile file) throws Exception {
		Field field = LocalBufferFile.class.getDeclaredField("nativeHandle");
		field.setAccessible(true);
		return field.getLong(file);
	}

	private LocalBufferFile source(String name) throws Exception {
		return source(name, 3);
	}

	private LocalBufferFile source(String name, int count) throws Exception {
		File file = new File(dir, name + ".bf");
		LocalBufferFile source = new LocalBufferFile(file, SIZE);
		for (int id = 0; id < count; id++) {
			source.put(new DataBuffer(SIZE), id);
		}
		source.close();
		return new LocalBufferFile(file, true);
	}

	private DataBuffer buffer(int id, int seed) {
		DataBuffer buffer = new DataBuffer(SIZE);
		buffer.setId(id);
		buffer.put(0, pattern(seed, SIZE));
		return buffer;
	}

	private byte[] pattern(int seed, int length) {
		byte[] data = new byte[length];
		for (int i = 0; i < data.length; i++) {
			data[i] = (byte) (i * 31 + seed);
		}
		return data;
	}

	private void assertData(DataBuffer buffer, int id, int seed) {
		assertNotNull(buffer);
		assertEquals(id, buffer.getId());
		assertArrayEquals(pattern(seed, SIZE), buffer.getData());
	}

	private int[] sorted(int[] values) {
		values = values.clone();
		Arrays.sort(values);
		return values;
	}

	private String[] sorted(String[] values) {
		values = values.clone();
		Arrays.sort(values);
		return values;
	}

	private void writeByteFixture(LocalBufferFile source, File file) throws Exception {
		RecoveryFile writer = new RecoveryFile(source, file, true);
		writeFixtureContents(writer);
		writer.close();
	}

	private void writeFixtureContents(RecoveryFile writer) throws Exception {
		writer.setIndexCount(130);
		int[] free = new int[33];
		for (int i = 0; i < free.length; i++) {
			free[i] = i * 4;
		}
		writer.setFreeIndexList(free);
		writer.setParameter("zeta", 7);
		writer.setParameter("", 1);
		writer.setParameter("alpha", -9);
		writer.setParameter("~RF.CustomReserved", 123);
		writer.setParameter(" 6", 6); // Java Hashtable collision with ~RF.BufferCount
		for (int id = 0; id < 130; id++) {
			if (id % 4 != 0) {
				writer.putBuffer(buffer(id, id + 1));
			}
		}
	}

	private void assertStoredParametersEqual(File expectedFile, File actualFile) throws Exception {
		LocalBufferFile expected = new LocalBufferFile(expectedFile, true);
		LocalBufferFile actual = new LocalBufferFile(actualFile, true);
		try {
			String[] expectedNames = expected.getParameterNames();
			String[] actualNames = actual.getParameterNames();
			for (String required : new String[] { " 6", "~RF.CustomReserved", "~RF.MapIndex",
				"~RF.FreeListIndex", "~RF.FreeListSize", "~RF.TimestampHi", "~RF.TimestampLow" }) {
				assertTrue("missing extra reserved or late standard key " + required,
					Arrays.asList(expectedNames).contains(required));
				assertTrue("missing extra reserved or late standard key " + required,
					Arrays.asList(actualNames).contains(required));
			}
			assertArrayEquals("extra reserved and late standard keys must use exact Java order",
				expectedNames, actualNames);
			for (String name : expectedNames) {
				assertEquals(name, expected.getParameter(name), actual.getParameter(name));
			}
		}
		finally {
			expected.close();
			actual.close();
		}
	}

	private void normalizeTimestamp(File file) throws Exception {
		LocalBufferFile raw = new LocalBufferFile(file, false);
		try {
			raw.setParameter("~RF.TimestampHi", 0);
			raw.setParameter("~RF.TimestampLow", 0);
		}
		finally {
			raw.close();
		}
	}

	private File copyFixture(File source, String name) throws Exception {
		File copy = new File(dir, name);
		Files.copy(source.toPath(), copy.toPath());
		return copy;
	}

	private void setRawParameter(File file, String name, int value) throws Exception {
		LocalBufferFile raw = new LocalBufferFile(file, false);
		try {
			raw.setParameter(name, value);
		}
		finally {
			raw.close();
		}
	}

	private void removeRawParameter(File file, String name) throws Exception {
		LocalBufferFile raw = new LocalBufferFile(file, false);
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

	private File corruptFixture(String name, boolean freeList) throws Exception {
		System.clearProperty(L0);
		System.clearProperty(B1);
		LocalBufferFile source = source(name);
		File file = new File(dir, name + ".grf");
		RecoveryFile writer = new RecoveryFile(source, file, true);
		writer.setIndexCount(3);
		writer.setFreeIndexList(new int[] { 2 });
		writer.putBuffer(buffer(1, 9));
		writer.close();
		LocalBufferFile raw = new LocalBufferFile(file, false);
		try {
			if (freeList) {
				int index = raw.getParameter("~RF.FreeListIndex");
				DataBuffer block = raw.get(new DataBuffer(), index);
				block.putInt(0, index);
				raw.put(block, index);
				raw.setParameter("~RF.FreeListSize", 2);
			}
			else {
				int index = raw.getParameter("~RF.MapIndex");
				DataBuffer block = new DataBuffer(SIZE);
				block.setId(index);
				block.putInt(0, index);
				for (int offset = 4; offset + 8 <= SIZE; offset += 8) {
					block.putInt(offset, 0);
					block.putInt(offset + 4, 0);
				}
				raw.put(block, index);
			}
		}
		finally {
			raw.close();
			source.dispose();
		}
		return file;
	}

	private void assertNativeCorruption(File file, String message) throws Exception {
		System.setProperty(L0, "true");
		System.setProperty(B1, "true");
		LocalBufferFile source = source("corrupt-source");
		BufferMgr owner = new BufferMgr(source);
		try {
			assertEquals(message, ioMessage(() -> new RecoveryFile(owner, source, file)));
		}
		finally {
			owner.dispose();
			source.dispose();
		}
	}

	private String ioMessage(IOAction action) throws Exception {
		try {
			action.run();
			fail("expected IOException");
			return null;
		}
		catch (IOException e) {
			return e.getMessage();
		}
	}

	private static MethodHandle recordingOpenRead(MethodHandle target, long[] opened)
			throws ReflectiveOperationException {
		MethodHandle recorder = MethodHandles.lookup().findStatic(RecoveryFileNativeTest.class,
			"recordOpenRead", MethodType.methodType(int.class, MethodHandle.class, long[].class,
				MemorySegment.class, MemorySegment.class));
		return recorder.bindTo(target).bindTo(opened);
	}

	private static int recordOpenRead(MethodHandle target, long[] opened, MemorySegment out,
			MemorySegment path) throws Throwable {
		int rc = (int) target.invokeExact(out, path);
		if (rc == 0) {
			opened[0] = out.get(ValueLayout.JAVA_LONG, 0);
		}
		return rc;
	}

	private static int failEnumeration(long handle, MemorySegment data, int capacity,
			MemorySegment count) throws IOException {
		throw new IOException("injected enumeration failure");
	}

	@FunctionalInterface
	private interface IOAction {
		void run() throws Exception;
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

	private static void restore(String key, String value) {
		if (value == null) {
			System.clearProperty(key);
		}
		else {
			System.setProperty(key, value);
		}
	}
}

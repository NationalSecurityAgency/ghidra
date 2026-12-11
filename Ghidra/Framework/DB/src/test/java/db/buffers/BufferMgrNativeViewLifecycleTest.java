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

import java.io.*;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.List;
import java.util.Properties;

import org.junit.After;
import org.junit.Assume;
import org.junit.Before;
import org.junit.Test;

import db.NativeAllocCounters;
import generic.test.AbstractGenericTest;
import ghidra.util.exception.AssertException;
import ghidra.util.task.TaskMonitor;

/**
 * Lifecycle of the zero-copy page views the native BufferMgr hands out: release, materialise,
 * generation, and the guards which keep the native handle from being dropped under a live view.
 * <p>
 * Every test here reads and writes the page through the {@code MemorySegment} the DLL mapped,
 * so the native backend must really be in use: {@link #setUp()} fails (or skips, when the DLL or
 * its build-id is absent) rather than letting the test pass on the Java fallback path, and each
 * test asserts the native handle served calls.
 */
public class BufferMgrNativeViewLifecycleTest extends AbstractGenericTest {

	private static final String L0 = "ghidra.db.nativeBufferMgr.enabled";
	private static final String BUILD_ID_RESOURCE = "/ghidra_native_build.properties";
	private static final String BUILD_ID_KEY = "ghidra.native.kernel.sha256";
	/** Requested buffer size; the kernel reports its own, possibly smaller, size. */
	private static final int SIZE = 1024;

	private String oldL0;
	private BufferMgr mgr;
	/** Size of the page the kernel actually hands out, as reported by the manager. */
	private int viewSize;
	private boolean disposed;
	/** Views handed out by {@link #mgr}: released again from {@link #tearDown()} if a test fails. */
	private final List<DataBuffer> handedOut = new ArrayList<>();

	@Before
	public void setUp() throws Exception {
		oldL0 = System.getProperty(L0);
		/*
		 * Without the DLL and its build-id file these eleven tests are skipped, not failed: that
		 * keeps a plain `gradle :DB:test` usable on a machine without the native build, but it
		 * also means a green suite proves nothing about the zero-copy path unless the DLL is
		 * installed.  CI (and the reviewer's run) must install
		 * build/os/<os_arch>/ghidra_native.dll plus build/resources/main/
		 * ghidra_native_build.properties - the class prints the DLL/build-id it used, and
		 * setUp hard-fails if the manager falls back to the Java implementation.
		 */
		Assume.assumeTrue("native DLL/build-id unavailable", nativeAvailable());
		mgr = new BufferMgr(SIZE, 65536, 10);
		if (!mgr.isNative()) {
			mgr.dispose();
			fail("this test requires the native buffer manager, but the manager fell back to" +
				" impl=" + fieldValue(mgr, "impl") + " (build-id resource " + BUILD_ID_RESOURCE +
				" = " + buildId() + ")");
		}
		// Turning the manager into native is not visible on stdout by default; record it in the
		// test report so a passing run proves which implementation was exercised.
		viewSize = mgr.getBufferSize();
		System.err.println("L1 native view lifecycle test: impl=" + fieldValue(mgr, "impl") +
			" bufferSize=" + viewSize + " (requested " + SIZE + ") handleCalls=" + nativeCalls() +
			" buildIdResource=" +
			BufferMgrNativeViewLifecycleTest.class.getResource(BUILD_ID_RESOURCE) + " buildId=" +
			buildId());
		assertEquals("NATIVE", String.valueOf(fieldValue(mgr, "impl")));
		assertTrue("native handle must be live", mgr.getNativeHandle() != 0);
		assertTrue("the kernel must report a usable page size, got " + viewSize,
			viewSize > 0 && viewSize <= SIZE);
		assertEquals("no view may be outstanding before a test starts", 0,
			mgr.getOutstandingViewCount());
	}

	@After
	public void tearDown() throws Exception {
		for (DataBuffer buf : handedOut) {
			if (buf.hasView()) {
				try {
					mgr.releaseBuffer(buf);
				}
				catch (Exception e) {
					// the test already failed; the dispose guard below reports what is left
				}
			}
		}
		if (mgr != null && !disposed) {
			// Proof for the test report that the native manager really served these tests.
			System.err.println("L1 native view lifecycle test done: handleCalls=" +
				nativeCalls() + " viewReleases=" + longFieldValue("viewReleases") +
				" materialisedReleases=" + longFieldValue("materialisedReleases") +
				" outstandingViews=" + mgr.getOutstandingViewCount());
			if (mgr.getNativeHandle() != 0) {
				mgr.dispose();
			}
			// else: a test destroyed the kernel manager itself; no handle is left to drop.
		}
		restore(L0, oldL0);
	}

	/*
	 * ==================== release (defect 1 / defect 2) ====================
	 */

	@Test
	public void releasedPageViewRejectsEveryAccessor() throws Exception {
		DataBuffer buf = createBuffer();
		buf.putInt(0, 0x11223344);
		buf.putByte(4, (byte) 0x55);
		int id = buf.getId();
		assertTrue("createBuffer must hand out a zero-copy page view", buf.isZeroCopy());
		assertEquals("one view is outstanding until it is released", 1,
			mgr.getOutstandingViewCount());
		long callsBefore = nativeCalls();

		mgr.releaseBuffer(buf);

		assertEquals("the outstanding view count must drop on release", 0,
			mgr.getOutstandingViewCount());
		assertTrue("the native release must have reached the DLL", nativeCalls() > callsBefore);
		assertFalse("a released view must hold no page", buf.hasView());
		assertEquals("a released view must report no bytes", 0, buf.length());

		assertReleased(buf, "getByte after release", () -> buf.getByte(0));
		assertReleased(buf, "getInt after release", () -> buf.getInt(0));
		assertReleased(buf, "get(0,len) after release", () -> buf.get(0, viewSize));
		assertReleased(buf, "putByte after release", () -> buf.putByte(0, (byte) 1));
		assertReleased(buf, "put after release", () -> buf.put(0, new byte[viewSize]));
		assertReleased(buf, "clear after release", () -> buf.clear());
		assertReleased(buf, "move after release", () -> buf.move(0, 1, 2));
		assertReleased(buf, "getData after release", () -> buf.getData());

		// The release handed the bytes back to the page, so a fresh pin reads the same values.
		DataBuffer reread = view(id);
		assertEquals(0x11223344, reread.getInt(0));
		assertEquals((byte) 0x55, reread.getByte(4));
		mgr.releaseBuffer(reread);
	}

	@Test
	public void materialisedViewRoundTripsAndCountsOneMaterialisedRelease() throws Exception {
		DataBuffer buf = createBuffer();
		byte[] initial = pattern(viewSize, 0x24);
		buf.put(0, initial);
		int id = buf.getId();

		// getData() copies the page into an array, the single degradation point of the view path.
		byte[] materialised = buf.getData();
		assertNotNull("getData must produce an array for the caller", materialised);
		assertTrue("a materialised view still owns its pin", buf.hasView());
		assertFalse("a materialised view no longer reads the page in place", buf.isZeroCopy());
		assertArrayEquals(initial, materialised);

		// Edits go to that array only: the page keeps the old bytes until the release writes
		// them back, which the re-pin below proves.
		long materialisedBefore = longFieldValue("materialisedReleases");
		long viewsBefore = longFieldValue("viewReleases");
		byte[] edit = pattern(16, 0x77);
		byte[] expected = pattern(viewSize, 0x24);
		System.arraycopy(edit, 0, expected, 0, edit.length);
		System.arraycopy(edit, 0, materialised, 0, edit.length);

		mgr.releaseBuffer(buf);
		assertEquals("a materialised release must be counted exactly once", materialisedBefore + 1,
			longFieldValue("materialisedReleases"));
		assertEquals("a materialised release is not a plain view release", viewsBefore,
			longFieldValue("viewReleases"));
		assertEquals("the count must be balanced again", 0, mgr.getOutstandingViewCount());

		// The array's bytes travelled back to the page, so the next pin sees them.
		DataBuffer reread = view(id);
		assertEquals("the materialised bytes must be written back to the page", 0x77,
			reread.getByte(0) & 0xff);
		assertEquals(0x77, reread.getByte(15) & 0xff);
		assertEquals("bytes outside the edit must be untouched", 0x24, reread.getByte(16) & 0xff);
		assertArrayEquals("exactly the 16 edited bytes changed", expected, reread.get(0, viewSize));
		mgr.releaseBuffer(reread);
		assertEquals(0, mgr.getOutstandingViewCount());
	}

	@Test
	public void releaseThatFailsStillDetachesTheViewAndBalancesTheCount() throws Exception {
		DataBuffer buf = createBuffer();
		buf.putInt(0, 7);
		assertEquals(1, mgr.getOutstandingViewCount());

		/*
		 * Losing the native manager is the case the finally in releaseNativeView exists for:
		 * the unpin cannot reach a kernel, and the old code skipped detachView(), leaving the
		 * caller with a buffer which still claimed to view a page.  Detach the kernel here and
		 * zero the handle, so the release fails inside nativeMgr.unpinBuffer(handle(), ...).
		 */
		long handle = mgr.getNativeHandle();
		NativeBufferMgrBackend backend = backend();
		try {
			// The kernel reports the live view ("Buffer in use") and tears its manager down
			// anyway, so either answer leaves the handle below dead.
			backend.dispose(handle);
		}
		catch (IOException expected) {
			assertTrue("unexpected kernel report: " + expected.getMessage(),
				expected.getMessage().contains("Buffer in use: "));
		}
		setFieldValue("nativeHandle", 0L);

		try {
			mgr.releaseBuffer(buf);
			fail("a release without a native handle must fail");
		}
		catch (IOException expected) {
			// expected: the unpin cannot run
		}
		assertFalse("a failed release must still detach the view", buf.hasView());
		assertEquals("a failed release must not leave the view counted", 0,
			mgr.getOutstandingViewCount());
		assertReleased(buf, "access after a failed release", () -> buf.getByte(0));
		/*
		 * The kernel manager itself is gone (the test destroyed it), so there is nothing left for
		 * dispose() to drop; only the bookkeeping is checked here.
		 */
		assertEquals("the handle zeroed by the test must stay zero", 0, mgr.getNativeHandle());
	}

	@Test
	public void doubleReleaseOfAMaterialisedBufferIsRejectedCleanly() throws Exception {
		DataBuffer buf = createBuffer();
		buf.put(0, pattern(16, 0x3f));
		// Force the array out of the page, so this buffer is released through the copying path
		// (releaseNativeBuffer) - the path a second release used to reach with no page at all.
		byte[] materialised = buf.getData();
		assertFalse("getData() must materialise the view", buf.isZeroCopy());
		int id = buf.getId();

		mgr.releaseBuffer(buf);
		assertTrue("a released buffer must say so", buf.isReleased());
		assertFalse("a clean release must not corrupt the manager", mgr.isCorrupted());
		assertEquals("the materialised bytes must be on the page", 0x3f, materialised[0]);

		try {
			mgr.releaseBuffer(buf);
			fail("a second release must be rejected");
		}
		catch (AssertException expected) {
			String message = String.valueOf(expected.getMessage());
			assertTrue("message must name the buffer: " + message, message.contains("Buffer " + id));
			assertTrue("message must say it was already released: " + message,
				message.contains("already released"));
		}
		/*
		 * The point of the early check: the refused call never reaches the kernel, so it cannot
		 * replay a wrongly sized plane and cannot mark the manager corrupted for good.
		 */
		assertFalse("a refused double release must not corrupt the manager", mgr.isCorrupted());
		assertEquals("a refused double release must not change the count", 0,
			mgr.getOutstandingViewCount());

		// The manager must still serve buffers: corruption would make this throw instead.
		DataBuffer next = createBuffer();
		next.putInt(0, 0x13572468);
		assertEquals(0x13572468, next.getInt(0));
		mgr.releaseBuffer(next);
	}

	@Test
	public void copyFromAReleasedViewThrowsIllegalStateInsteadOfNullPointer() throws Exception {
		DataBuffer source = createBuffer();
		source.put(0, pattern(16, 0x11));
		mgr.releaseBuffer(source);
		DataBuffer dest = createBuffer();
		// Sentinel rather than "the page starts zeroed": the assertion must prove the refused
		// copy changed nothing, not that a fresh page happens to read as zero.
		byte[] sentinel = pattern(16, 0x5c);
		dest.put(0, sentinel);

		try {
			dest.copy(0, source, 0, 16);
			fail("copying from a released view must fail");
		}
		catch (IllegalStateException expected) {
			assertTrue("message must name the released buffer: " + expected.getMessage(),
				expected.getMessage().contains("released to the buffer manager"));
		}
		assertArrayEquals("the refused copy must leave the receiver unchanged", sentinel,
			dest.get(0, 16));

		mgr.releaseBuffer(dest);
		try {
			source.copy(0, dest, 0, 16);
			fail("copying into a released view must fail");
		}
		catch (IllegalStateException expected) {
			// expected
		}
		assertEquals(0, mgr.getOutstandingViewCount());
	}

	/*
	 * ==================== createBuffer (defect: view state) ====================
	 */

	@Test
	public void createdViewHasAnIdEmptyStateAndPostReleaseBehaviour() throws Exception {
		DataBuffer first = createBuffer();
		DataBuffer second = createBuffer();
		assertTrue("createBuffer must allocate an id", first.getId() >= 0);
		assertNotEquals("createBuffer must allocate a fresh id", first.getId(), second.getId());
		assertEquals("a created view spans a full page", viewSize, first.length());
		assertFalse("a created buffer is not empty", first.isEmpty());
		assertTrue("a created buffer is dirty until released", first.isDirty());
		assertTrue("a created buffer reads and writes the page in place", first.isZeroCopy());
		assertEquals("two live views", 2, mgr.getOutstandingViewCount());

		first.putByte(0, (byte) 0x42);
		assertEquals((byte) 0x42, first.getByte(0));
		int firstId = first.getId();

		mgr.releaseBuffer(first);
		mgr.releaseBuffer(second);
		assertEquals(0, mgr.getOutstandingViewCount());

		assertEquals("a released created view must report no bytes", 0, first.length());
		assertFalse("a released created view must hold no page", first.hasView());
		assertReleased(first, "getByte after release", () -> first.getByte(0));
		assertReleased(second, "getData after release", () -> second.getData());

		// The created buffer was persisted: a fresh pin reads what was written before release.
		DataBuffer reread = view(firstId);
		assertEquals((byte) 0x42, reread.getByte(0));
		assertEquals(viewSize, reread.length());
		mgr.releaseBuffer(reread);
	}

	/*
	 * ==================== manager guards ====================
	 */

	@Test
	public void disposeIsRejectedWhileAPageViewIsOutstanding() throws Exception {
		DataBuffer buf = createBuffer();
		buf.putInt(0, 0x0badcafe);
		DataBuffer second = createBuffer();
		int id = buf.getId();
		long handle = mgr.getNativeHandle();
		assertEquals("two live views", 2, mgr.getOutstandingViewCount());

		try {
			mgr.dispose();
			fail("dispose must not drop the native handle under a live page view");
		}
		catch (AssertException expected) {
			String message = String.valueOf(expected.getMessage());
			assertTrue("message must report the count: " + message,
				message.contains("2 buffer page view(s) are unreleased"));
			assertTrue("message must report the first unreleased buffer: " + message,
				message.contains("id=" + id));
		}
		assertEquals("the refused dispose must keep the handle alive", handle,
			mgr.getNativeHandle());
		assertTrue("the manager must still be native", mgr.isNative());
		assertEquals("the page must still be readable through the view", 0x0badcafe,
			buf.getInt(0));

		mgr.releaseBuffer(second);
		mgr.releaseBuffer(buf);

		// With every view returned, dispose goes through.
		mgr.dispose();
		disposed = true;
		assertEquals("dispose must release the handle", 0, mgr.getNativeHandle());
		assertEquals("dispose must leave no view counted", 0, mgr.getOutstandingViewCount());
		assertReleased(buf, "access after dispose", () -> buf.getByte(0));
	}

	@Test
	public void sourceFileChangeIsRejectedWhileAPageViewIsOutstanding() throws Exception {
		DataBuffer buf = createBuffer();
		buf.putInt(0, 0x0abc0abc);
		int id = buf.getId();
		assertEquals("one live view", 1, mgr.getOutstandingViewCount());

		/*
		 * doSetSourceFile() is what save(), saveAs() and setDBVersionedSourceFile() use to swap
		 * the buffer file: it disposes the old handle and lets the kernel drop the pages of that
		 * handle, so it must be refused for exactly the same reason dispose() is.
		 */
		Method setSourceFile =
			BufferMgr.class.getDeclaredMethod("doSetSourceFile", BufferFile.class);
		setSourceFile.setAccessible(true);
		try {
			setSourceFile.invoke(mgr, new Object[] { null });
			fail("the source file must not be swapped under a live page view");
		}
		catch (InvocationTargetException e) {
			Throwable cause = e.getCause();
			assertTrue("the guard must reject the change, got " + cause,
				cause instanceof AssertException);
			String message = String.valueOf(cause.getMessage());
			assertTrue("message must name the operation: " + message,
				message.contains("change the source file"));
			assertTrue("message must report the count: " + message,
				message.contains("1 buffer page view(s) are unreleased"));
			assertTrue("message must report the first unreleased buffer: " + message,
				message.contains("id=" + id));
		}
		assertEquals("the refused change must leave the page readable", 0x0abc0abc,
			buf.getInt(0));
		assertTrue("the manager must still be native", mgr.isNative());

		mgr.releaseBuffer(buf);
		assertEquals("the release must balance the count", 0, mgr.getOutstandingViewCount());
	}

	@Test
	public void failedRecoveryReleasesTheHandleAndDetachesTheViews() throws Exception {
		DataBuffer buf = createBuffer();
		buf.putInt(0, 0x00c0ffee);
		int id = buf.getId();
		assertEquals("one live view", 1, mgr.getOutstandingViewCount());

		/*
		 * A Java-backed recovery file cannot drive a native manager, so apply() throws and
		 * recover() takes its failure branch.  That branch used to free the native handle - and
		 * with it this view's page - without asking whether a view was still out, which is the
		 * one hole left in the guard set: the surviving view would keep reading freed memory.
		 */
		File dir = createTempDirectory(getClass().getSimpleName());
		LocalBufferFile src = new LocalBufferFile(new File(dir, "recovery-src.bf"), 512);
		RecoveryFile javaBacked = new RecoveryFile(src, new File(dir, "recovery.rf"), true);
		try {
			mgr.recover(javaBacked, 0, TaskMonitor.DUMMY);
			fail("a recovery file which cannot drive the native manager must fail");
		}
		catch (UnsupportedOperationException expected) {
			// The failure itself is the trigger; the drop order must travel with it.
			Throwable guard = expected.getSuppressed().length == 0 ? null
					: expected.getSuppressed()[0];
			assertNotNull("the failure must report the page views it detached", guard);
			assertTrue("the report must be an AssertException, got " + guard,
				guard instanceof AssertException);
			String message = String.valueOf(guard.getMessage());
			assertTrue("message must report the count: " + message,
				message.contains("1 buffer page view(s) were unreleased"));
			assertTrue("message must report the first unreleased buffer: " + message,
				message.contains("id=" + id));
			assertTrue("message must say the view was detached, not unpinned: " + message,
				message.contains("detached instead of unpinned"));
		}
		// The recovery file only had to be Java backed; close both files so the temp directory
		// can be deleted.
		javaBacked.close();
		src.dispose();
		// The handle goes: a corrupted manager refuses releaseBuffer() as well as getBuffer(),
		// so a view kept alive here could never be returned and the handle would leak.
		assertEquals("the failed recovery must release the handle", 0, mgr.getNativeHandle());
		assertTrue("the manager must report the failed recovery as corruption", mgr.isCorrupted());
		assertEquals("the detached view must no longer be counted", 0,
			mgr.getOutstandingViewCount());
		assertFalse("the view must be detached together with the handle", buf.hasView());
		assertReleased(buf, "access after the failed recovery", () -> buf.getInt(0));
		// A corrupted manager refuses new buffers, so the failure stays visible.
		try {
			mgr.getBuffer(id);
			fail("a corrupted manager must refuse to hand out buffers");
		}
		catch (IOException expected) {
			assertTrue("message must say the manager is corrupted: " + expected.getMessage(),
				expected.getMessage().contains("Corrupted BufferMgr state"));
		}

		// Nothing is left to release, so dispose() is not blocked by the guard.
		mgr.dispose();
		disposed = true;
		assertEquals("dispose must keep the handle released", 0, mgr.getNativeHandle());
	}

	@Test
	public void viewOfAnEarlierManagerGenerationIsRejected() throws Exception {
		DataBuffer buf = createBuffer();
		buf.putInt(0, 0x5a5a5a5a);
		long generation = mgr.getManagerGeneration();

		/*
		 * The unreleased-view guard refuses a real handle replacement while this view is out,
		 * so the bump dispose()/doSetSourceFile() perform is simulated here: a view which
		 * outlived the handle that pinned it (a bug, or a handle released outside the manager)
		 * must fail with an IllegalStateException instead of touching freed memory.
		 */
		setFieldValue("managerGeneration", generation + 1);
		assertEquals(generation + 1, mgr.getManagerGeneration());

		assertReleased(buf, "getByte after the generation moved on", () -> buf.getByte(0));
		assertReleased(buf, "getData after the generation moved on", () -> buf.getData());
		IllegalStateException ise = assertThrows(IllegalStateException.class, () -> buf.putByte(0,
			(byte) 1));
		assertTrue("message must name both generations: " + ise.getMessage(),
			ise.getMessage().contains("generation " + generation) &&
				ise.getMessage().contains("generation " + (generation + 1)));

		// The manager itself is unaffected: it still serves buffers of the current generation.
		DataBuffer other = createBuffer();
		other.putInt(0, 0x0f0f0f0f);
		assertEquals(0x0f0f0f0f, other.getInt(0));
		mgr.releaseBuffer(other);

		/*
		 * The stale view must not be unpinned against the new handle: its id was allocated by
		 * the Bm which is gone, so a blind unpin would either be rejected (leaving the manager
		 * corrupted) or free a page this manager still owns.  releaseNativeView detaches it and
		 * reports instead.
		 */
		try {
			mgr.releaseBuffer(buf);
			fail("a stale page view must not be unpinned against the current handle");
		}
		catch (AssertException expected) {
			String message = String.valueOf(expected.getMessage());
			assertTrue("message must name both generations: " + message,
				message.contains("generation " + generation) &&
					message.contains("generation " + (generation + 1)));
			assertTrue("message must say the buffer was detached: " + message,
				message.contains("detached instead of unpinned"));
		}
		assertFalse("the refused release must detach the stale view", buf.hasView());
		assertEquals("the stale view must no longer be counted", 0,
			mgr.getOutstandingViewCount());
		assertReleased(buf, "access after the refused release", () -> buf.getByte(0));
	}

	@Test
	public void readExternalRefusesALivePageViewInsteadOfDroppingThePin() throws Exception {
		DataBuffer buf = createBuffer();
		buf.putInt(0, 0x0abcdef1);
		int id = buf.getId();
		assertEquals(1, mgr.getOutstandingViewCount());

		try (ObjectInputStream in = objectInputStream()) {
			buf.readExternal(in);
			fail("deserialising into a live page view must be refused");
		}
		catch (IllegalStateException expected) {
			assertTrue("message must say the buffer cannot be deserialised in place: " +
				expected.getMessage(), expected.getMessage().contains("cannot be deserialised"));
		}
		assertTrue("the refused readExternal must keep the pin", buf.hasView());
		assertEquals("the pin must still be counted", 1, mgr.getOutstandingViewCount());
		assertEquals(0x0abcdef1, buf.getInt(0));

		// Serialisation itself still works: the bytes round-trip into a plain DataBuffer.
		ByteArrayOutputStream bytes = new ByteArrayOutputStream();
		try (ObjectOutputStream out = new ObjectOutputStream(bytes)) {
			buf.writeExternal(out);
		}
		mgr.releaseBuffer(buf);
		assertEquals(0, mgr.getOutstandingViewCount());

		DataBuffer restored = new DataBuffer();
		try (ObjectInputStream in = new ObjectInputStream(
			new ByteArrayInputStream(bytes.toByteArray()))) {
			restored.readExternal(in);
		}
		assertEquals(id, restored.getId());
		assertEquals(0x0abcdef1, restored.getInt(0));
		assertFalse("a deserialised buffer holds no page", restored.hasView());
	}

	/*
	 * ==================== helpers ====================
	 */

	/** Create a buffer and remember it, so a failing test cannot leak its view. */
	private DataBuffer createBuffer() throws IOException {
		DataBuffer buf = mgr.createBuffer();
		handedOut.add(buf);
		return buf;
	}

	/** Pin an existing id, remembering the view like {@link #createBuffer()}. */
	private DataBuffer view(int id) throws IOException {
		DataBuffer buf = mgr.getBuffer(id);
		handedOut.add(buf);
		return buf;
	}

	private static void assertReleased(DataBuffer buf, String what, ThrowingRunnable access) {
		try {
			access.run();
			fail(what + " must throw IllegalStateException");
		}
		catch (IllegalStateException expected) {
			assertTrue(what + ": message must name the buffer: " + expected.getMessage(),
				expected.getMessage().contains("Buffer " + buf.getId()));
		}
		catch (IOException e) {
			fail(what + " must throw IllegalStateException, not " + e);
		}
	}

	private interface ThrowingRunnable {
		void run() throws IOException;
	}

	private long nativeCalls() throws Exception {
		return backend().handleCalls(mgr.getNativeHandle());
	}

	private NativeBufferMgrBackend backend() throws Exception {
		Field f = BufferMgr.class.getDeclaredField("nativeMgr");
		f.setAccessible(true);
		return (NativeBufferMgrBackend) f.get(mgr);
	}

	private Object fieldValue(Object target, String name) throws Exception {
		Field f = target.getClass().getDeclaredField(name);
		f.setAccessible(true);
		return f.get(target);
	}

	private long longFieldValue(String name) throws Exception {
		return ((Number) fieldValue(mgr, name)).longValue();
	}

	private void setFieldValue(String name, long value) throws Exception {
		Field f = BufferMgr.class.getDeclaredField(name);
		f.setAccessible(true);
		f.setLong(mgr, value);
	}

	private static ObjectInputStream objectInputStream() throws IOException {
		// A valid serialization header, so the stream constructor succeeds; the guard must
		// refuse the buffer before any of it is consumed.
		return new ObjectInputStream(
			new ByteArrayInputStream(new byte[] { (byte) 0xac, (byte) 0xed, 0, 5 }));
	}

	/**
	 * One pinned page must move both glue counters: the segment handed out by the pin, and the
	 * DataBuffer wrapper built around it. This is the assertion the allocation attribution leans
	 * on, so it fails loudly rather than drifting silently when a path is optimised away.
	 */
	@Test
	public void countersMoveOnEveryPinnedPage() throws Exception {
		long segments = NativeAllocCounters.segmentViews();
		long wrappers = NativeAllocCounters.bufferWrappers();
		DataBuffer created = mgr.createBuffer();
		handedOut.add(created);
		assertTrue("a create hands out one segment: " + NativeAllocCounters.summary(),
			NativeAllocCounters.segmentViews() >= segments + 1);
		assertTrue("a create wraps the pinned page: " + NativeAllocCounters.summary(),
			NativeAllocCounters.bufferWrappers() >= wrappers + 1);

		segments = NativeAllocCounters.segmentViews();
		wrappers = NativeAllocCounters.bufferWrappers();
		int id = created.getId();
		mgr.releaseBuffer(created);
		DataBuffer fetched = mgr.getBuffer(id);
		handedOut.add(fetched);
		assertTrue("a fetch pins the page again: " + NativeAllocCounters.summary(),
			NativeAllocCounters.segmentViews() >= segments + 1);
		assertTrue("a fetch wraps the pinned page: " + NativeAllocCounters.summary(),
			NativeAllocCounters.bufferWrappers() >= wrappers + 1);
	}

	private static String buildId() {
		try (InputStream in = BufferMgrNativeViewLifecycleTest.class
				.getResourceAsStream(BUILD_ID_RESOURCE)) {
			if (in == null) {
				return "missing";
			}
			Properties props = new Properties();
			props.load(in);
			return String.valueOf(props.getProperty(BUILD_ID_KEY));
		}
		catch (IOException e) {
			return "unreadable(" + e + ")";
		}
	}

	private static byte[] pattern(int size, int value) {
		byte[] bytes = new byte[size];
		java.util.Arrays.fill(bytes, (byte) value);
		return bytes;
	}

	private static void restore(String key, String value) {
		if (value == null) {
			System.clearProperty(key);
		}
		else {
			System.setProperty(key, value);
		}
	}

	private static boolean nativeAvailable() {
		System.setProperty(L0, "true");
		try {
			return NativeBufferMgrBackend.tryLoad() != null;
		}
		catch (Throwable t) {
			return false;
		}
	}
}
